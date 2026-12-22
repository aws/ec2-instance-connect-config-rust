// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fuzz OCSP staple parsing and verification with arbitrary bytes.
//!
//! From the repository root, run `fuzz/seed.sh` first, then
//! `cargo +nightly fuzz run verify_staple`.

#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use ec2_instance_connect::crypto::RustCrypto;
use ec2_instance_connect::ocsp::verify_staple;
use libfuzzer_sys::fuzz_target;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, UnixTime};

/// The generated signer certificate, its intermediate and the root, so
/// staples for the signer and for the intermediate can reach responder
/// authorisation and signature verification.
static CHAIN: LazyLock<Vec<CertificateDer<'static>>> = LazyLock::new(|| {
    CertificateDer::pem_slice_iter(include_bytes!("../../tests/fixtures/ocsp/chain.pem"))
        .collect::<Result<_, _>>()
        .unwrap()
});

/// An hour after the staples were generated, as the tests use, so a saved
/// input gives the same result on any later date.
static NOW: LazyLock<UnixTime> = LazyLock::new(|| {
    let generated: u64 = include_str!("../../tests/fixtures/ocsp/MANIFEST")
        .lines()
        .find_map(|line| line.strip_prefix("generated="))
        .and_then(|value| value.parse().ok())
        .expect("generated= in MANIFEST");
    UnixTime::since_unix_epoch(Duration::from_secs(generated + 3600))
});

fuzz_target!(|data: &[u8]| {
    // As a staple for the signer, then as one for the intermediate.
    let _ = verify_staple(&RustCrypto, data, &CHAIN[0], &CHAIN[1], *NOW);
    let _ = verify_staple(&RustCrypto, data, &CHAIN[1], &CHAIN[2], *NOW);
});
