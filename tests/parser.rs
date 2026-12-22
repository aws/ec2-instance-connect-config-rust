// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Key record parser: golden fixtures and properties that must hold for any
//! input.

mod common;

use common::fixture;
use ec2_instance_connect::parser::{Rejection, parse, parse_records};
use proptest::prelude::*;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk5Ov2dWV4GQCMSuRzAPp0MJyg1jqUZY6zY2o9bXnF6";

// ---- Golden fixtures ---------------------------------------------------------

fn golden(case: &str) -> Vec<u8> {
    std::fs::read(fixture(&format!("golden/signed/{case}"))).unwrap()
}

#[test]
fn golden_signed_blobs_parse() {
    // Each golden case, and which of its records are well formed.
    let cases: &[(&str, &[bool])] = &[
        ("valid-key", &[true]),
        ("invalid-instance", &[true]),
        ("expired-timestamp", &[true]),
        ("different-fingerprint", &[true]),
        ("missing-data", &[false, false, true, false]),
        ("mixed", &[true, true, true, true, true, false, true]),
    ];
    for (case, expected) in cases {
        let parsed: Vec<bool> = parse_records(&golden(case))
            .unwrap()
            .iter()
            .map(Result::is_ok)
            .collect();
        assert_eq!(&parsed, expected, "{case}");
    }
}

#[test]
fn golden_missing_data_rejections() {
    let all = parse_records(&golden("missing-data")).unwrap();
    assert_eq!(all[0], Err(Rejection::MissingTimestamp));
    assert_eq!(all[1], Err(Rejection::MissingInstance));
    assert_eq!(all[3], Err(Rejection::NoKeyLine));
}

#[test]
fn golden_signed_data_matches_the_record_as_written() {
    // The signed data must equal the unsigned input record byte for byte.
    let unsigned = std::fs::read(fixture("golden/input/valid-key/1")).unwrap();
    let record = parse(&golden("valid-key")).unwrap().remove(0);
    assert_eq!(record.signed_data, unsigned);
}

#[test]
fn golden_direct_inputs() {
    assert!(
        parse_records(&std::fs::read(fixture("golden/input/empty/direct")).unwrap())
            .unwrap()
            .is_empty()
    );
    // The invalid-signature case has a well-formed record; its signature is
    // rejected at verification, not here.
    let blob = std::fs::read(fixture("golden/input/invalid-signature/direct")).unwrap();
    let record = parse(&blob).unwrap().remove(0);
    assert_eq!(record.signature, b"this is not a valid signature");
}

#[test]
fn swapping_signatures_between_records_changes_what_each_covers() {
    // Two records differing only in timestamp. Each signed buffer covers only
    // its own record, so a signature moved from one to the other is checked
    // against different bytes and cannot verify.
    let a = format!("#Timestamp=1\n#Instance=i-abcd1234\n{KEY}\nsigA\n\n");
    let b = format!("#Timestamp=2\n#Instance=i-abcd1234\n{KEY}\nsigB\n\n");
    let swapped = format!(
        "#Timestamp=1\n#Instance=i-abcd1234\n{KEY}\nsigB\n\n#Timestamp=2\n#Instance=i-abcd1234\n{KEY}\nsigA\n\n"
    );
    let original = parse(format!("{a}{b}").as_bytes()).unwrap();
    let moved = parse(swapped.as_bytes()).unwrap();
    assert_eq!(original[0].signed_data, moved[0].signed_data);
    assert_ne!(original[0].signature, moved[0].signature);
    assert_ne!(original[0].signed_data, original[1].signed_data);
}

// ---- Properties ------------------------------------------------------------------

/// A header line: `#`, then printable ASCII without newlines. Chosen to avoid
/// accidentally producing a second `#Timestamp` or `#Instance`.
fn extra_header() -> impl Strategy<Value = String> {
    "#[A-SU-Za-z][A-Za-z0-9]{0,8}=[ -~]{0,40}".prop_filter("not a required header", |h| {
        !h.starts_with("#Instance=") && !h.starts_with("#User=")
    })
}

/// A record's headers: the two required ones at arbitrary positions among
/// zero or more extra headers.
fn headers() -> impl Strategy<Value = Vec<String>> {
    (
        prop::collection::vec(extra_header(), 0..10),
        0u64..=i64::MAX as u64,
        any::<prop::sample::Index>(),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(mut extra, ts, i, j)| {
            let at = i.index(extra.len() + 1);
            extra.insert(at, format!("#Timestamp={ts}"));
            let at = j.index(extra.len() + 1);
            extra.insert(at, "#Instance=i-abcd1234".to_owned());
            extra
        })
}

fn render(headers: &[String], signature: &str) -> String {
    format!("{}\n{KEY}\n{signature}\n\n", headers.join("\n"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = parse_records(&bytes);
    }

    #[test]
    fn never_panics_on_record_like_text(
        lines in prop::collection::vec("(#[A-Za-z]{0,6}=[ -~]{0,12}|ssh-[a-z]{0,6} [A-Za-z0-9+/=]{0,12}|[A-Za-z0-9+/= ]{0,12}|)", 0..40)
    ) {
        let _ = parse_records(lines.join("\n").as_bytes());
    }

    #[test]
    fn signed_data_is_the_ordered_concatenation(headers in headers()) {
        let parsed = parse(render(&headers, "c2ln").as_bytes()).unwrap();
        prop_assert_eq!(parsed.len(), 1);
        let expected = format!("{}\n{KEY}\n", headers.join("\n"));
        prop_assert_eq!(&parsed[0].signed_data, expected.as_bytes());
    }

    #[test]
    fn each_record_is_built_independently(first in headers(), second in headers()) {
        let blob = format!("{}{}", render(&first, "c2lnMQ=="), render(&second, "c2lnMg=="));
        let parsed = parse(blob.as_bytes()).unwrap();
        prop_assert_eq!(parsed.len(), 2);
        let expected_first = format!("{}\n{KEY}\n", first.join("\n"));
        let expected_second = format!("{}\n{KEY}\n", second.join("\n"));
        prop_assert_eq!(&parsed[0].signed_data, expected_first.as_bytes());
        prop_assert_eq!(&parsed[1].signed_data, expected_second.as_bytes());
    }
}
