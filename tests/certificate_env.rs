// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! `SSL_CERT_FILE` and `SSL_CERT_DIR` must be ignored: an authentication
//! helper's trust anchors must not be settable through the environment.
//!
//! This test changes process environment variables, so it lives in its own
//! test binary with a single test; nothing else runs concurrently in this
//! process.

mod common;

use common::fixture;
use ec2_instance_connect::certificate::{TrustStore, validate_chain};
use ec2_instance_connect::crypto::RustCrypto;
use ec2_instance_connect::error::Error;
use rustls_pki_types::UnixTime;

#[test]
fn trust_store_environment_variables_are_ignored() {
    // Point both variables at a store holding the root of the records chain.
    let root = fixture("records/pki/ca.crt");
    let directory = tempfile::tempdir().unwrap();
    std::fs::copy(&root, directory.path().join("root.pem")).unwrap();
    // SAFETY: this test binary runs this single test, so no other thread reads
    // or writes the environment while it is changed.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &root);
        std::env::set_var("SSL_CERT_DIR", directory.path());
    }

    // The loader's environment-aware entry point would have used them.
    let from_environment = rustls_native_certs::load_native_certs();
    assert_eq!(
        from_environment.certs.len(),
        1,
        "the variables are in effect"
    );

    let chain = std::fs::read(fixture("records/pki/chain.pem")).unwrap();
    let result = validate_chain(
        &RustCrypto,
        &chain,
        "managed-ssh-signer.us-west-2.amazonaws.com",
        &TrustStore::platform(),
        UnixTime::now(),
    );
    assert_eq!(result.map(|_| ()), Err(Error::ChainValidation));
}
