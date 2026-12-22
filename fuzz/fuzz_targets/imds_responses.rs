// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the handlers for metadata response bodies with arbitrary bytes: the
//! instance ID, region, service domain, OCSP staple index and availability
//! zone. The first byte picks the handler; the rest is the body.
//!
//! From the repository root, run `fuzz/seed.sh` first, then
//! `cargo +nightly fuzz run imds_responses`.

#![no_main]

use ec2_instance_connect::constants::{MAX_OCSP_STAPLES, is_allowed_service_domain};
use ec2_instance_connect::ocsp::parse_index;
use ec2_instance_connect::validation::{
    parse_domain, parse_instance_id, parse_region, region_from_zone,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => {
            if let Ok(id) = parse_instance_id(&String::from_utf8_lossy(body)) {
                // `i-`, then 8 or 17 lowercase hex digits.
                let digits = id
                    .strip_prefix("i-")
                    .expect("an instance ID starts with i-");
                assert!(matches!(digits.len(), 8 | 17));
                assert!(
                    digits
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                );
            }
        }
        1 => {
            if let Ok(region) = parse_region(&String::from_utf8_lossy(body)) {
                // Only empty values and control characters are refused: the
                // region is used only in the expected signer name, which must
                // then match the certificate exactly.
                assert!(!region.is_empty() && !region.chars().any(char::is_control));
            }
        }
        2 => {
            if let Ok(domain) = parse_domain(&String::from_utf8_lossy(body)) {
                assert!(is_allowed_service_domain(&domain));
            }
        }
        3 => {
            if let Ok(names) = parse_index(body) {
                assert!(names.len() <= MAX_OCSP_STAPLES);
            }
        }
        _ => {
            let zone = String::from_utf8_lossy(body);
            if let Ok(region) = region_from_zone(&zone) {
                // Two or three lowercase words and a number, as in
                // `us-west-2`, at the start of the zone name.
                let parts: Vec<&str> = region.split('-').collect();
                let (number, words) = parts.split_last().expect("split gives a part");
                assert!(matches!(words.len(), 2 | 3));
                assert!(
                    words
                        .iter()
                        .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
                );
                assert!(!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()));
                // The zone letter, or a hyphen and a Local Zone name, follows
                // the region, so no digit of the region was dropped.
                let rest = zone
                    .strip_prefix(region.as_str())
                    .expect("the zone starts with its region");
                assert!(rest.starts_with(|c: char| c.is_ascii_lowercase() || c == '-'));
            }
        }
    }
});
