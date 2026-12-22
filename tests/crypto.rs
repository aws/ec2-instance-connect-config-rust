// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fingerprint selection and record verification against signed fixtures.

mod common;

use common::mock_imds::Fixture;
use common::{GOLDEN_FINGERPRINT, GOLDEN_INSTANCE_ID, fixture};
use ec2_instance_connect::constants::signer_common_name;
use ec2_instance_connect::crypto::{
    Expectations, RustCrypto, SignerKey, fingerprint, select_candidates, stdout_bytes,
    verify_candidates,
};
use ec2_instance_connect::error::Error;
use ec2_instance_connect::parser::{Rejection, parse, parse_records};
use proptest::prelude::*;

const ED25519_FP: &str = "SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk";
/// The OS user every test authenticates, unless it says otherwise.
const USER: &str = "ec2-user";
const RSA4096_FP: &str = "SHA256:eNVn1EME0Cb/KLWlQz1I47D+VUcq2oBK9qmStIlMHVg";
/// A well-formed DSA public key. The agent supports only RSA and Ed25519.
const DSA: &str = "ssh-dss AAAAB3NzaC1kc3MAAACBALmnaYcaE50nmGbVJZpfjEVYeHkpbyFouGEJxfsaaSQocDM9XrVRl/8hCNmjyoyUD2bwI5ipBQl3Wi4Jm7Vy23cF/Z79YS1KujcXmutnyXuYxUgmHisCZx3RvO1rBaB41l8Yva6VACVHJkvNlsUG6u57zCWKl4hoAWFdyJZH/b95AAAAFQCpt6z2TFl30m4I/mBd8o6lZT9PvQAAAIAXDusLGWXW3nc6ns/HN2OtKpHqfqAcwmzNRktlztljGw7KKvek6QV0l5n1Z2co+z2lPs7S0HLX8a8ozEcFscUHGB9a5QQkSNR5i2Pq2pLrrZLZ+ESf5KJDroljLq9cT3fEiVSG2Qd6gLR0/xfVpt4/yKWuay04YwGcVNobyQRqQgAAAIAByGNSFVUrJ0KFrvgJXJN6frnLHq60TqFs0gs7i/nNeYrX3FAuJJoyfZ3U4bjmgDT4jEPt2BoiZ/ctooVoAGO/NCIq4aNPX7pGmTOwqiTSm0jcKQVyh84ERO+o7HMea7hoZEBKLSgwaFjE2KRAEd0IotpiWUZ3JQKijovz8zJeOw==";

/// A fixed time after the expired records' timestamps and before the others',
/// so the tests do not depend on the clock.
fn now() -> i64 {
    1_800_000_000
}

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The signer public key for the golden set.
fn golden_signer() -> SignerKey {
    SignerKey::Rsa(read("pki/signer.spki.der"))
}

/// The signer public key for the records set.
fn signer() -> SignerKey {
    SignerKey::Rsa(read("records/pki/signer.spki.der"))
}

/// Parse, select and verify `blob` as the agent would, returning stdout.
fn run(blob: &[u8], fp: &str, now: i64, key: &SignerKey) -> Result<Vec<u8>, Error> {
    parse(blob)
        .and_then(|records| {
            let candidates = select_candidates(&RustCrypto, &records, fp)?;
            let expected = Expectations {
                instance_id: GOLDEN_INSTANCE_ID,
                username: USER,
                now,
                signer_public_key: key,
            };
            verify_candidates(&RustCrypto, &candidates, &expected)
        })
        .map(|keys| stdout_bytes(&keys))
}

/// Verify the records in `blob` that match `ED25519_FP`, returning how many
/// pass. Parsing and selection must succeed, so an `Err` comes from
/// verification.
fn verify(blob: &[u8], username: &str, now: i64, key: &SignerKey) -> Result<usize, Error> {
    let records = parse(blob).unwrap();
    let candidates = select_candidates(&RustCrypto, &records, ED25519_FP).unwrap();
    let expected = Expectations {
        instance_id: GOLDEN_INSTANCE_ID,
        username,
        now,
        signer_public_key: key,
    };
    verify_candidates(&RustCrypto, &candidates, &expected).map(|keys| keys.len())
}

// ---- Golden cases ----------------------------------------------------------------

#[test]
fn golden_cases_match_the_recorded_outputs() {
    let cases = [
        ("valid-key", "golden/signed/valid-key"),
        ("mixed", "golden/signed/mixed"),
        ("missing-data", "golden/signed/missing-data"),
        ("invalid-instance", "golden/signed/invalid-instance"),
        ("expired-timestamp", "golden/signed/expired-timestamp"),
        (
            "different-fingerprint",
            "golden/signed/different-fingerprint",
        ),
        ("empty", "golden/input/empty/direct"),
        ("invalid-signature", "golden/input/invalid-signature/direct"),
    ];
    for (name, blob) in cases {
        let expected = read(&format!("golden/expected/{name}"));
        let expected = match name {
            "different-fingerprint" | "empty" => Err(Error::NoMatchingKey),
            _ if expected.is_empty() => Err(Error::NoKeysVerified),
            _ => Ok(expected),
        };
        let result = run(&read(blob), GOLDEN_FINGERPRINT, now(), &golden_signer());
        assert_eq!(result, expected, "{name}");
    }
}

// ---- The records set --------------------------------------------------------------

#[test]
fn records_signer_is_named_for_the_mock_region_and_domain() {
    // So the records set can run end to end against the mock unchanged.
    let healthy = Fixture::healthy();
    let expected = signer_common_name(
        std::str::from_utf8(&healthy.region.body).unwrap(),
        std::str::from_utf8(&healthy.domain.body).unwrap(),
    );
    let manifest = String::from_utf8(read("records/pki/MANIFEST")).unwrap();
    assert!(
        manifest
            .lines()
            .any(|l| l == format!("signer_cn={expected}")),
        "records/pki/MANIFEST does not name {expected}"
    );
}

// ---- Key types -----------------------------------------------------------------------

#[test]
fn ed25519_key_is_conveyed_under_an_rsa_signature() {
    let stdout = run(
        &read("records/signed/ed25519"),
        ED25519_FP,
        now(),
        &signer(),
    )
    .unwrap();
    assert!(stdout.starts_with(b"ssh-ed25519 "));
}

#[test]
fn rsa_4096_key_is_conveyed() {
    let stdout = run(
        &read("records/signed/rsa-4096"),
        RSA4096_FP,
        now(),
        &signer(),
    )
    .unwrap();
    assert!(stdout.starts_with(b"ssh-rsa "));
}

// ---- #User: when a record names its user, it must be this one ---------------------------

fn verify_as(blob: &str, username: &str) -> Result<usize, Error> {
    verify(&read(blob), username, now(), &signer())
}

#[test]
fn user_header_on_every_record_verifies_each_record() {
    assert_eq!(verify_as("records/signed/user-multi", "ec2-user"), Ok(2));
}

#[test]
fn user_header_naming_another_user_is_rejected() {
    // The record says #User=root; sshd is authenticating ec2-user.
    assert_eq!(verify_as("records/signed/user-mismatch", "root"), Ok(1));
    assert_eq!(
        verify_as("records/signed/user-mismatch", "ec2-user"),
        Err(Error::NoKeysVerified)
    );
}

#[test]
fn user_header_must_match_byte_for_byte() {
    assert_eq!(verify_as("records/signed/user-mismatch", "root"), Ok(1));
    for near_miss in ["Root", "ROOT", "root ", " root", "roo", "root2"] {
        assert_eq!(
            verify_as("records/signed/user-mismatch", near_miss),
            Err(Error::NoKeysVerified),
            "{near_miss:?}"
        );
    }
}

#[test]
fn a_record_without_user_header_is_accepted_for_any_user() {
    assert_eq!(verify_as("records/signed/ed25519", "ec2-user"), Ok(1));
    assert_eq!(verify_as("records/signed/ed25519", "someone-else"), Ok(1));
}

#[test]
fn unrecognised_header_on_a_later_record_still_verifies() {
    let stdout = run(
        &read("records/signed/unknown-header"),
        ED25519_FP,
        now(),
        &signer(),
    )
    .unwrap();
    assert_eq!(stdout.iter().filter(|b| **b == b'\n').count(), 2);
}

// ---- Each check rejects on its own ------------------------------------------------------

#[test]
fn timestamp_must_be_strictly_later_than_now() {
    let blob = read("records/signed/ed25519");
    assert_eq!(verify(&blob, USER, 1_999_999_999, &signer()), Ok(1));
    for now in [2_000_000_000, 2_000_000_001] {
        assert_eq!(
            verify(&blob, USER, now, &signer()),
            Err(Error::NoKeysVerified),
            "{now}"
        );
    }
}

#[test]
fn instance_id_must_match_exactly() {
    // The record is for i-abcd1234 and is correctly signed.
    let records = parse(&read("records/signed/ed25519")).unwrap();
    let candidates = select_candidates(&RustCrypto, &records, ED25519_FP).unwrap();
    let key = signer();
    let control = Expectations {
        instance_id: GOLDEN_INSTANCE_ID,
        username: USER,
        now: now(),
        signer_public_key: &key,
    };
    assert_eq!(
        verify_candidates(&RustCrypto, &candidates, &control).map(|keys| keys.len()),
        Ok(1)
    );
    for instance_id in ["i-abcd1235", "i-abcd123", "i-abcd12345", "I-ABCD1234", ""] {
        let expected = Expectations {
            instance_id,
            username: USER,
            now: now(),
            signer_public_key: &key,
        };
        assert_eq!(
            verify_candidates(&RustCrypto, &candidates, &expected),
            Err(Error::NoKeysVerified),
            "{instance_id:?}"
        );
    }
}

#[test]
fn signature_does_not_verify_under_another_key() {
    let blob = read("records/signed/ed25519");
    assert_eq!(verify(&blob, USER, now(), &signer()), Ok(1));
    assert_eq!(
        verify(&blob, USER, now(), &golden_signer()),
        Err(Error::NoKeysVerified)
    );
}

#[test]
fn a_changed_signed_byte_fails_verification() {
    let blob = String::from_utf8(read("records/signed/ed25519")).unwrap();
    let tampered = blob.replace("role/myrole", "role/myrolf");
    assert_eq!(
        verify(tampered.as_bytes(), USER, now(), &signer()),
        Err(Error::NoKeysVerified)
    );
}

#[test]
fn a_signature_moved_from_another_record_is_rejected() {
    // Both records carry the same key; each is signed over its own bytes.
    let blob = String::from_utf8(read("records/signed/user-multi")).unwrap();
    let records: Vec<&str> = blob.split("\n\n").filter(|r| !r.is_empty()).collect();
    let (body0, sig0) = records[0].rsplit_once('\n').unwrap();
    let (body1, sig1) = records[1].rsplit_once('\n').unwrap();
    let swapped = format!("{body0}\n{sig1}\n\n{body1}\n{sig0}\n\n");
    let parsed = parse(swapped.as_bytes()).unwrap();
    assert_eq!(
        select_candidates(&RustCrypto, &parsed, ED25519_FP)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        verify(swapped.as_bytes(), USER, now(), &signer()),
        Err(Error::NoKeysVerified)
    );
    let original = format!("{body0}\n{sig0}\n\n{body1}\n{sig1}\n\n");
    assert_eq!(verify(original.as_bytes(), USER, now(), &signer()), Ok(2));
}

#[test]
fn signature_that_is_not_base64_or_the_wrong_length_is_rejected() {
    let blob = String::from_utf8(read("records/signed/ed25519")).unwrap();
    let (body, _) = blob.trim_end().rsplit_once('\n').unwrap();
    for signature in ["not base64!", "c2lnbmF0dXJl"] {
        let forged = format!("{body}\n{signature}\n");
        assert_eq!(
            verify(forged.as_bytes(), USER, now(), &signer()),
            Err(Error::NoKeysVerified),
            "{signature:?}"
        );
    }
    // A blank line in place of the signature ends the record early.
    assert_eq!(
        parse_records(format!("{body}\n\n").as_bytes()).unwrap(),
        [Err(Rejection::MissingSignature)]
    );
}

#[test]
fn fingerprint_matching_no_record_exits_0() {
    let records = parse(&read("records/signed/ed25519")).unwrap();
    assert_eq!(
        select_candidates(&RustCrypto, &records, ED25519_FP)
            .unwrap()
            .len(),
        1
    );
    let e = select_candidates(&RustCrypto, &records, RSA4096_FP)
        .map(|_| ())
        .unwrap_err();
    assert_eq!(e, Error::NoMatchingKey);
    assert_eq!(e.exit_code(), 0);
}

#[test]
fn a_key_with_no_fingerprint_makes_no_match_a_logged_failure() {
    let blob = String::from_utf8(read("records/signed/ed25519")).unwrap();
    let key = parse(blob.as_bytes()).unwrap()[0].key.clone();
    // A key cut short, and a well-formed key of an unsupported type.
    for unusable in [&key[..key.len() - 4], DSA] {
        let records = parse(blob.replace(&key, unusable).as_bytes()).unwrap();
        assert_eq!(records.len(), 1, "{unusable}");
        let e = select_candidates(&RustCrypto, &records, ED25519_FP)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(e, Error::NoKeysVerified, "{unusable}");
    }
}

#[test]
fn verified_key_is_logged_with_request_and_caller() {
    let records = parse(&read("records/signed/ed25519")).unwrap();
    let candidates = select_candidates(&RustCrypto, &records, ED25519_FP).unwrap();
    let key = signer();
    let expected = Expectations {
        instance_id: GOLDEN_INSTANCE_ID,
        username: USER,
        now: now(),
        signer_public_key: &key,
    };
    let keys = verify_candidates(&RustCrypto, &candidates, &expected).unwrap();
    assert_eq!(
        keys[0].request_id.as_deref(),
        Some("1234abcd-1234-abcd-1234abcd1234")
    );
    assert_eq!(
        keys[0].caller.as_deref(),
        Some("arn:aws:iam::123412341234:role/myrole")
    );
}

// ---- ECDSA P-384 record signatures -------------------------------------------------------

#[test]
fn p384_records_require_der_and_sha384_and_accept_both_s_values() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use p384::ecdsa::Signature;
    use x509_cert::der::Decode;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let spki =
        SubjectPublicKeyInfoOwned::from_der(&read("ecdsa/rsa-issuer/pki/signer.spki.der")).unwrap();
    let key = SignerKey::EcdsaP384(spki.subject_public_key.as_bytes().unwrap().to_vec());
    let blob = String::from_utf8(read("ecdsa/rsa-issuer/signed/keys")).unwrap();
    let (body, encoded) = blob.trim_end().rsplit_once('\n').unwrap();
    let der = STANDARD.decode(encoded).unwrap();
    let signature = Signature::from_der(&der).unwrap();
    let low = signature.normalize_s();
    // Negating the scalar modulo the group order gives the high value n - s.
    let high = Signature::from_scalars(low.r().to_bytes(), (-low.s()).to_bytes()).unwrap();
    let check = |bytes: &[u8]| {
        let record = format!("{body}\n{}\n\n", STANDARD.encode(bytes));
        verify(record.as_bytes(), USER, now(), &key)
    };
    assert_eq!(check(&der), Ok(1));
    assert_eq!(check(low.to_der().as_bytes()), Ok(1));
    assert_eq!(check(high.to_der().as_bytes()), Ok(1));

    let mut tampered = der.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut trailing = der.clone();
    trailing.push(0);
    for (name, bytes) in [
        ("changed signature", tampered),
        ("raw r and s", signature.to_bytes().to_vec()),
        ("truncated DER", der[..der.len() - 1].to_vec()),
        ("trailing byte", trailing),
    ] {
        assert_eq!(check(&bytes), Err(Error::NoKeysVerified), "{name}");
    }
    let altered = blob.replace("role/myrole", "role/myrolf");
    assert_eq!(
        verify(altered.as_bytes(), USER, now(), &key),
        Err(Error::NoKeysVerified)
    );

    let wrong_hash = read("ecdsa/rsa-issuer/signed/wrong-hash");
    assert_eq!(
        run(&wrong_hash, ED25519_FP, now(), &key),
        Err(Error::NoKeysVerified)
    );
    let mixed = [wrong_hash.as_slice(), blob.as_bytes()].concat();
    let expected_key = body.lines().last().unwrap();
    assert_eq!(
        run(&mixed, ED25519_FP, now(), &key).unwrap(),
        format!("{expected_key}\n").as_bytes()
    );
}

// ---- Fingerprints agree with ssh-keygen -------------------------------------------------

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn mpint(bytes: &[u8]) -> Vec<u8> {
    let trimmed: &[u8] = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
    let mut v = Vec::new();
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        v.push(0);
    }
    v.extend_from_slice(trimmed);
    v
}

/// An `authorized_keys` line for an Ed25519 key or a 2048-bit RSA key built
/// from `seed`.
fn key_line(ed25519: bool, seed: &[u8]) -> String {
    use base64::Engine;
    let mut blob = Vec::new();
    if ed25519 {
        ssh_string(&mut blob, b"ssh-ed25519");
        ssh_string(&mut blob, &seed[..32]);
    } else {
        let mut n = seed.to_vec();
        n[0] |= 0x80;
        *n.last_mut().unwrap() |= 1;
        ssh_string(&mut blob, b"ssh-rsa");
        ssh_string(&mut blob, &mpint(&[0x01, 0x00, 0x01]));
        ssh_string(&mut blob, &mpint(&n));
    }
    let kind = if ed25519 { "ssh-ed25519" } else { "ssh-rsa" };
    format!(
        "{kind} {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

/// Set in CI, where a missing `ssh-keygen` fails the comparison.
const REQUIRE_SSH_KEYGEN: &str = "EIC_REQUIRE_SSH_KEYGEN";

/// The fingerprint `ssh-keygen` reports for `line`: `None` if `ssh-keygen` is
/// not installed and `REQUIRE_SSH_KEYGEN` is not set, `Some(None)` if it
/// rejects the key. Panics if `ssh-keygen` cannot be run for any other reason.
fn ssh_keygen_fingerprint(line: &str) -> Option<Option<String>> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.pub");
    std::fs::write(&path, format!("{line}\n")).unwrap();
    let out = match std::process::Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(&path)
        .output()
    {
        Ok(out) => out,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os(REQUIRE_SSH_KEYGEN).is_none() =>
        {
            return None;
        }
        Err(e) => panic!("cannot run ssh-keygen: {e}"),
    };
    Some(out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    }))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn fingerprint_agrees_with_ssh_keygen(
        ed25519 in any::<bool>(),
        seed in prop::collection::vec(any::<u8>(), 256),
    ) {
        let line = key_line(ed25519, &seed);
        let Some(expected) = ssh_keygen_fingerprint(&line) else {
            eprintln!("skipping: ssh-keygen is not available");
            return Ok(());
        };
        prop_assert_eq!(fingerprint(&RustCrypto, &line), expected);
    }
}

/// An `ssh-rsa` line whose exponent and modulus are the given bytes, written
/// as they are.
fn rsa_line(exponent: &[u8], modulus: &[u8]) -> String {
    use base64::Engine;
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-rsa");
    ssh_string(&mut blob, exponent);
    ssh_string(&mut blob, modulus);
    format!(
        "ssh-rsa {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

#[test]
fn malformed_ssh_keys_have_no_fingerprint() {
    use base64::Engine;

    let exponent = [0x01, 0x00, 0x01];
    // A 2048-bit modulus. The leading zero byte keeps it positive.
    let modulus = [&[0x00][..], &[0xc3; 255], &[0xc1]].concat();
    assert!(fingerprint(&RustCrypto, &rsa_line(&exponent, &modulus)).is_some());
    // 16385 bits, in the 2049 bytes a 16384-bit modulus may take.
    let too_large = [&[0x01][..], &[0xc3; 2048]].concat();
    for (name, exponent, modulus) in [
        ("zero modulus", &exponent[..], &[][..]),
        ("zero exponent", &[][..], &modulus[..]),
        ("negative modulus", &exponent[..], &modulus[1..]),
        ("negative exponent", &[0x81, 0x00, 0x01][..], &modulus[..]),
        ("modulus above 16384 bits", &exponent[..], &too_large[..]),
    ] {
        let line = rsa_line(exponent, modulus);
        assert_eq!(fingerprint(&RustCrypto, &line), None, "{name}");
    }

    // An Ed25519 key whose length field claims one more byte than it holds.
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    blob.extend_from_slice(&33u32.to_be_bytes());
    blob.extend_from_slice(&[7; 32]);
    let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
    let line = format!("ssh-ed25519 {encoded}");
    assert_eq!(fingerprint(&RustCrypto, &line), None);
}
