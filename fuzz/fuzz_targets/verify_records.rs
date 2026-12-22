// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fuzz key record verification with arbitrary bytes: key fingerprints,
//! base64 signature decoding, and the instance, user, expiry and signature
//! checks.
//!
//! From the repository root, run `fuzz/seed.sh` first, then
//! `cargo +nightly fuzz run verify_records`.

#![no_main]

use std::sync::LazyLock;

use ec2_instance_connect::crypto::{
    Expectations, RustCrypto, SignerKey, fingerprint, select_candidates, verify_candidates,
};
use ec2_instance_connect::parser::parse;
use libfuzzer_sys::fuzz_target;
use x509_cert::der::Decode;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

/// The RSA and P-384 keys that signed the record seeds.
static SIGNERS: LazyLock<[SignerKey; 2]> = LazyLock::new(|| {
    let rsa = include_bytes!("../../tests/fixtures/records/pki/signer.spki.der");
    let ec = SubjectPublicKeyInfoOwned::from_der(include_bytes!(
        "../../tests/fixtures/ecdsa/rsa-issuer/pki/signer.spki.der"
    ))
    .unwrap();
    let point = ec.subject_public_key.as_bytes().unwrap();
    [
        SignerKey::Rsa(rsa.to_vec()),
        SignerKey::EcdsaP384(point.to_vec()),
    ]
});

/// No key hashes to 32 zero bytes, so no record can match this fingerprint.
const NO_MATCH: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fuzz_target!(|data: &[u8]| {
    let Ok(records) = parse(data) else {
        return;
    };
    assert!(select_candidates(&RustCrypto, &records, NO_MATCH).is_err());
    // Select candidates once per distinct fingerprint, then verify them with both signers.
    let mut fingerprints: Vec<String> = records
        .iter()
        .filter_map(|record| fingerprint(&RustCrypto, &record.key))
        .collect();
    fingerprints.sort_unstable();
    fingerprints.dedup();
    for fp in fingerprints {
        let Ok(candidates) = select_candidates(&RustCrypto, &records, &fp) else {
            continue;
        };
        for signer_public_key in SIGNERS.iter() {
            let expected = Expectations {
                instance_id: "i-abcd1234",
                username: "ec2-user",
                // Before the seeds' timestamps, so a valid record is not expired.
                now: 1_900_000_000,
                signer_public_key,
            };
            if let Ok(keys) = verify_candidates(&RustCrypto, &candidates, &expected) {
                assert!(keys.iter().all(|key| !key.key.contains('\n')));
            }
        }
    }
});
