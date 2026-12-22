// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fuzz signer chain parsing and validation with arbitrary bytes.
//!
//! From the repository root, run `fuzz/seed.sh` first, then
//! `cargo +nightly fuzz run validate_chain`.

#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use ec2_instance_connect::certificate::{TrustStore, validate_chain};
use ec2_instance_connect::crypto::RustCrypto;
use libfuzzer_sys::fuzz_target;
use rustls_pki_types::UnixTime;

/// A store holding one fixed root, so inputs can reach path validation.
static STORE: LazyLock<TrustStore> = LazyLock::new(|| {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/fixtures/records/pki/ca.crt"
    );
    TrustStore::from_paths(Some(std::path::Path::new(root)), None)
});

/// An hour after the newest fixture set with a seed chain was generated, when
/// every chain meant to be valid is valid. A saved input then gives the same
/// result on any later date.
static NOW: LazyLock<UnixTime> = LazyLock::new(|| {
    let generated = [
        include_str!("../../tests/fixtures/certs/MANIFEST"),
        include_str!("../../tests/fixtures/ocsp/MANIFEST"),
        include_str!("../../tests/fixtures/pipeline/pki/MANIFEST"),
        include_str!("../../tests/fixtures/pki/MANIFEST"),
        include_str!("../../tests/fixtures/records/pki/MANIFEST"),
    ]
    .iter()
    .map(|manifest| {
        manifest
            .lines()
            .find_map(|line| line.strip_prefix("generated="))
            .and_then(|value| value.parse::<u64>().ok())
            .expect("generated= in MANIFEST")
    })
    .max()
    .expect("at least one MANIFEST");
    UnixTime::since_unix_epoch(Duration::from_secs(generated + 3600))
});

fuzz_target!(|data: &[u8]| {
    let _ = validate_chain(
        &RustCrypto,
        data,
        "managed-ssh-signer.us-west-2.amazonaws.com",
        &STORE,
        *NOW,
    );
});
