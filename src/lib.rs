// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! EC2 Instance Connect on-instance agent.
//!
//! `sshd` runs the `eic_run_authorized_keys` binary as its
//! `AuthorizedKeysCommand`, once for each key a client offers. The agent
//! fetches the temporary keys published for that user from the Instance
//! Metadata Service, checks that AWS signed them, and prints those that pass
//! as `authorized_keys` lines on standard output. Messages go to the platform
//! log, or to standard error with `-verbose`.
//!
//! The agent is a library plus a small binary, so that tests can drive each
//! module, and the whole of [`run`], against a mock metadata service. The
//! binary prepares the process with the helpers in [`process`], calls [`run`],
//! writes standard output and exits.
//!
//! The library is not meant for use by other crates. Its public items exist
//! for the tests, and may change in any release.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod certificate;
pub mod constants;
pub mod crypto;
pub mod error;
pub mod imds;
pub mod logging;
pub mod ocsp;
pub mod parser;
pub mod process;
pub mod validation;

use std::ffi::OsString;

use rustls_pki_types::UnixTime;

use crate::certificate::{TrustStore, validate_chain};
use crate::constants::signer_common_name;
use crate::crypto::{
    Expectations, RustCrypto, match_keys, require_match, stdout_bytes, verify_candidates,
};
use crate::error::{Error, Result};
use crate::imds::ImdsClient;
use crate::logging::Sink;
use crate::ocsp::check_revocation;
use crate::parser::parse_records;
use crate::validation::{PlatformSignal, confirm_instance, parse_args};

/// Decide which keys to give `sshd`.
///
/// Returns the bytes to write to standard output: one `authorized_keys` line
/// for each verified key. On failure, returns the error to exit with, having
/// already logged its message if it has one, so the caller must not log it
/// again. The exception is [`Error::ProcessTimedOut`], which the process
/// timeout logs instead; any error found once the client's deadline has passed
/// is returned as that. A caller that armed that timeout with the client's
/// deadline passes the result to [`process::finish`]; any other caller handles
/// the error itself.
pub fn run(
    args: Vec<OsString>,
    imds: &mut ImdsClient,
    signal: &dyn PlatformSignal,
    trust_store: impl FnOnce() -> TrustStore,
    now: UnixTime,
    log: &mut dyn Sink,
) -> Result<Vec<u8>> {
    let result = match pipeline(args, imds, signal, trust_store, now, log) {
        Err(_) if imds.check_deadline().is_err() => Err(Error::ProcessTimedOut),
        result => result,
    };
    // The timeout thread fires at the same deadline and logs its own message.
    if let Err(error) = &result
        && *error != Error::ProcessTimedOut
        && let Some(message) = error.log_message()
    {
        log.log(&message);
    }
    result
}

fn pipeline(
    args: Vec<OsString>,
    imds: &mut ImdsClient,
    signal: &dyn PlatformSignal,
    trust_store: impl FnOnce() -> TrustStore,
    now: UnixTime,
    log: &mut dyn Sink,
) -> Result<Vec<u8>> {
    let crypto = RustCrypto;
    let args = parse_args(args)?;

    log.progress("Requesting a metadata token, the instance ID and the active keys");
    imds.acquire_token()?;
    let instance_id = imds.instance_id()?;
    confirm_instance(signal, &instance_id)?;
    let active_keys = imds.active_keys(&args.username)?;
    log.log(&format!(
        "Querying EC2 Instance Connect keys for matching fingerprint: {}",
        args.fingerprint
    ));

    // Match the offered key before any certificate work.
    let parsed = parse_records(&active_keys)?;
    let total = parsed.len();
    let rejected = parsed.iter().filter(|record| record.is_err()).count();
    let records: Vec<_> = parsed.into_iter().flatten().collect();
    let (candidates, unusable) = match_keys(&crypto, &records, &args.fingerprint);
    log.progress(&format!(
        "{} of {} records match the offered fingerprint, {} malformed or unsupported",
        candidates.len(),
        total,
        rejected + unusable
    ));
    // A no-match is logged when any record was malformed or unsupported.
    let candidates = require_match(candidates, rejected + unusable)?;

    let region = imds.region()?;
    let domain = imds.domain()?;
    let signer_name = signer_common_name(&region, &domain);
    let pem = imds.signer_chain()?;
    imds.check_deadline()?;
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        log.progress(
            "SSL_CERT_FILE and SSL_CERT_DIR are ignored; the platform trust store is used",
        );
    }
    let store = trust_store();
    log.progress(&format!(
        "Validating the signer chain against {} trust anchors",
        store.len()
    ));
    let chain = validate_chain(&crypto, &pem, &signer_name, &store, now)?;
    log.log(&chain.log_message);

    imds.check_deadline()?;
    log.progress("Checking OCSP staples for the validated path");
    check_revocation(imds, &crypto, &chain, now)?;

    imds.check_deadline()?;
    let expected = Expectations {
        instance_id: &instance_id,
        username: &args.username,
        // A time too large for the record format counts as the latest possible,
        // so every key is treated as expired.
        now: i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
        signer_public_key: &chain.signer_public_key,
    };
    let keys = verify_candidates(&crypto, &candidates, &expected)?;
    imds.check_deadline()?;

    // Log each key before it is written.
    for key in &keys {
        log.log(&key.log_message(&args.fingerprint));
    }
    imds.check_deadline()?;
    Ok(stdout_bytes(&keys))
}
