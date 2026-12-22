// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared support for the integration tests.
//!
//! Test certificates, OCSP staples and signed blobs are committed under
//! `tests/fixtures`. The `live/` fixtures were captured. Regenerate the
//! synthetic fixtures with `tests/fixtures/generate.sh`.
//! [`mock_imds`] is a local instance metadata service for the tests.

#![allow(dead_code)]

pub mod mock_imds;

use std::path::{Path, PathBuf};
use std::time::Duration;

use rustls_pki_types::UnixTime;

/// Instance ID the golden cases are checked against.
pub const GOLDEN_INSTANCE_ID: &str = "i-abcd1234";
/// Signer common name the test certificate carries.
pub const GOLDEN_SIGNER_CN: &str = "unittest.managedssh.amazonaws.com";
/// Fingerprint of the key the golden expected outputs select.
pub const GOLDEN_FINGERPRINT: &str = "SHA256:F3e4S8/QjcVquqrvmyq9AWAhOxIXfpbpnmDVFdA0sPU";

/// Path to a file under `tests/fixtures`.
pub fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

/// An hour after the newest of the fixture `sets` was generated, when every
/// certificate and staple meant to be valid is valid. Each set's `MANIFEST`
/// records when it was generated.
pub fn fixture_time(sets: &[&str]) -> UnixTime {
    let generated = sets
        .iter()
        .map(|set| {
            std::fs::read_to_string(fixture(&format!("{set}/MANIFEST")))
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("generated="))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("generated= in {set}/MANIFEST"))
        })
        .max()
        .expect("at least one fixture set");
    UnixTime::since_unix_epoch(Duration::from_secs(generated + 3600))
}
