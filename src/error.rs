// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Every way the agent can fail, and what each failure does.
//!
//! Each [`Error`] variant has exactly one exit code ([`Error::exit_code`]) and
//! at most one fixed log message ([`Error::log_message`]), its `#[error]`
//! text. Every variant that exits non-zero has a message; only the "nothing
//! to do" paths that exit `0` may be silent. Values inserted into a message are
//! fixed text from the program, except a status number and a certificate's
//! name, which come from the metadata service. The name is checked for unsafe
//! characters first.
//!
//! The matches below have no catch-all arm, so a new variant does not compile
//! until its exit code and message are both decided.
//!
//! Exit codes:
//!
//! - `0`: a key was returned, or there is nothing to do.
//! - `1`: the arguments are invalid, or the signer certificate or its
//!   revocation status could not be verified.
//! - `124`: the run exceeded its time limit.
//! - `255`: the metadata service or its data is unusable, no key verified, or
//!   the agent could not run or reply safely.
//!
//! `sshd` discards the output of a command that exits non-zero, so every path
//! that returns a key exits `0`.

use crate::constants::PROCESS_TIMEOUT;

/// Exit code for a path that emitted keys or has nothing to do.
pub const EXIT_SUCCESS: i32 = 0;
/// Exit code for argument and verification failures.
pub const EXIT_FAILURE: i32 = 1;
/// Exit code when the process times out.
pub const EXIT_TIMEOUT: i32 = 124;
/// Exit code when the metadata service or its data is unusable, no key
/// verified, or the agent could not run or reply safely.
pub const EXIT_UNAVAILABLE: i32 = 255;

/// Every failure condition of the agent.
///
/// Each variant's `#[error]` text is the exact message logged for it, except
/// for `InvalidInstanceId`, a 404 `ActiveKeysUnavailable` and `NoMatchingKey`,
/// which are not logged. Variants carry only small values for messages and
/// tests, never a token, key or signature.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    // ---- exit 0: nothing to do ------------------------------------------
    #[error(
        "EC2 Instance Connect received a missing or malformed instance ID and will do nothing."
    )]
    InvalidInstanceId,

    #[error("EC2 Instance Connect was invoked on a non-instance and will do nothing.")]
    NotAnInstance,

    /// The active-keys endpoint returned a status other than 200. A 404, which
    /// is how both "no keys published" and "no such user" appear, is not logged.
    #[error(
        "EC2 Instance Connect could not get the active keys from Instance Metadata Service (status {status}) and will do nothing."
    )]
    ActiveKeysUnavailable { status: u16 },

    /// No record matches the offered key, and every record is well formed and
    /// holds a supported key. Not logged.
    #[error("EC2 Instance Connect found no key matching the fingerprint and will do nothing.")]
    NoMatchingKey,

    // ---- exit 1: argument and verification failures ---------------------
    #[error(
        "Unable to run EC2 Instance Connect: insufficient args provided. Please check your sshd configuration."
    )]
    ArgumentCount,

    /// Two arguments were given, but the username was empty.
    #[error("EC2 Instance Connect was invoked without a user to authorize and will do nothing.")]
    EmptyUsername,

    #[error("EC2 Instance Connect received an invalid username and will do nothing.")]
    InvalidUsername,

    #[error(
        "EC2 Instance Connect received an unsupported fingerprint format and will do nothing. Only SHA256 is supported; check the FingerprintHash setting in your sshd configuration."
    )]
    InvalidFingerprint,

    #[error(
        "EC2 Instance Connect encountered an unrecognized signer certificate. No keys have been trusted."
    )]
    SignerCommonNameMismatch,

    /// A certificate signature, OCSP response signature or OCSP `CertID` hash
    /// used an algorithm outside the supported set.
    #[error(
        "EC2 Instance Connect does not support the algorithm {algorithm} used to verify the signer certificate chain. Update the EC2 Instance Connect agent to the latest version. No keys have been trusted."
    )]
    UnsupportedAlgorithm { algorithm: String },

    #[error(
        "EC2 Instance Connect could not verify the signer trust chain. No keys have been trusted."
    )]
    ChainValidation,

    #[error(
        "EC2 Instance Connect could not verify certificate {common_name} has not been revoked. No keys have been trusted."
    )]
    Revocation { common_name: String },

    #[error(
        "EC2 Instance Connect failed to extract the public key from the signer certificate. No keys have been trusted."
    )]
    PublicKeyExtraction,

    // ---- exit 124: timeout ----------------------------------------------
    #[error(
        "EC2 Instance Connect timed out after {secs} seconds. No keys have been trusted.",
        secs = PROCESS_TIMEOUT.as_secs()
    )]
    ProcessTimedOut,

    // ---- exit 255: metadata unusable, nothing verified, or unsafe to go on --
    #[error("EC2 Instance Connect failed to establish trust with Instance Metadata Service")]
    ImdsUnreachable,

    #[error("EC2 Instance Connect failed to get a token to invoke Instance Metadata Service")]
    ImdsEmptyToken,

    /// A metadata request other than the token request failed: the service
    /// was unreachable, too slow, answered with a redirect, or answered with
    /// a status the agent does not accept for that endpoint.
    #[error(
        "EC2 Instance Connect could not read {path} from Instance Metadata Service: {reason}. No keys have been trusted."
    )]
    ImdsRequestFailed {
        path: &'static str,
        reason: &'static str,
    },

    /// A limit on what the agent reads from the metadata service was exceeded:
    /// a size, a count, or the number of requests. Data is never truncated.
    #[error(
        "EC2 Instance Connect stopped reading from Instance Metadata Service: {limit}. No keys have been trusted."
    )]
    ResponseLimitExceeded { limit: &'static str },

    /// A metadata response could not be parsed as a whole: an active-keys
    /// response with CRLF line endings, or a malformed staple index.
    #[error(
        "EC2 Instance Connect received a malformed response from Instance Metadata Service: {reason}. No keys have been trusted."
    )]
    MalformedResponse { reason: &'static str },

    #[error(
        "EC2 Instance Connect received an invalid region from Instance Metadata Service. No keys have been trusted."
    )]
    InvalidRegion,

    #[error("EC2 Instance Connect found an invalid domain and will do nothing.")]
    InvalidDomain,

    #[error(
        "EC2 Instance Connect found no verified key matching the fingerprint. No keys have been trusted."
    )]
    NoKeysVerified,

    /// The process timeout could not be started, so the agent stopped before
    /// doing anything rather than run without one.
    #[error(
        "EC2 Instance Connect could not start its {secs}-second timeout and will do nothing.",
        secs = PROCESS_TIMEOUT.as_secs()
    )]
    ProcessTimeoutNotStarted,

    /// Writing the verified keys to standard output failed. Part of the
    /// output may have been written; the exit code makes `sshd` discard it.
    #[error("EC2 Instance Connect could not write keys to sshd. No keys have been trusted.")]
    OutputFailed,
}

impl Error {
    /// The process exit code for this failure.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::InvalidInstanceId
            | Error::NotAnInstance
            | Error::ActiveKeysUnavailable { .. }
            | Error::NoMatchingKey => EXIT_SUCCESS,
            Error::ArgumentCount
            | Error::EmptyUsername
            | Error::InvalidUsername
            | Error::InvalidFingerprint
            | Error::SignerCommonNameMismatch
            | Error::UnsupportedAlgorithm { .. }
            | Error::ChainValidation
            | Error::Revocation { .. }
            | Error::PublicKeyExtraction => EXIT_FAILURE,
            Error::ProcessTimedOut => EXIT_TIMEOUT,
            Error::ImdsUnreachable
            | Error::ImdsEmptyToken
            | Error::ImdsRequestFailed { .. }
            | Error::ResponseLimitExceeded { .. }
            | Error::MalformedResponse { .. }
            | Error::InvalidRegion
            | Error::InvalidDomain
            | Error::NoKeysVerified
            | Error::ProcessTimeoutNotStarted
            | Error::OutputFailed => EXIT_UNAVAILABLE,
        }
    }

    /// The log message for this failure. Strings are exact: operators and
    /// support procedures match them.
    ///
    /// `None` only for a malformed instance ID, a 404 from the active-keys
    /// endpoint, and a key that matches no record in a response whose records
    /// are all well formed with supported keys. The 404 happens on logins that
    /// do not use EC2 Instance Connect; the last also happens for other keys a
    /// client offers.
    pub fn log_message(&self) -> Option<String> {
        match self {
            Error::InvalidInstanceId
            | Error::ActiveKeysUnavailable { status: 404 }
            | Error::NoMatchingKey => None,
            Error::NotAnInstance
            | Error::ActiveKeysUnavailable { .. }
            | Error::ArgumentCount
            | Error::EmptyUsername
            | Error::InvalidUsername
            | Error::InvalidFingerprint
            | Error::SignerCommonNameMismatch
            | Error::UnsupportedAlgorithm { .. }
            | Error::ChainValidation
            | Error::Revocation { .. }
            | Error::PublicKeyExtraction
            | Error::ProcessTimedOut
            | Error::ImdsUnreachable
            | Error::ImdsEmptyToken
            | Error::ImdsRequestFailed { .. }
            | Error::ResponseLimitExceeded { .. }
            | Error::MalformedResponse { .. }
            | Error::InvalidRegion
            | Error::InvalidDomain
            | Error::NoKeysVerified
            | Error::ProcessTimeoutNotStarted
            | Error::OutputFailed => Some(self.to_string()),
        }
    }
}

/// Result type used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    /// One row per variant: the variant, its exit code, and its exact log
    /// message. The compiler forces every new variant to have an exit code and
    /// a message, through the matches above; this table pins what they are.
    fn contract() -> Vec<(Error, i32, Option<&'static str>)> {
        vec![
            (Error::InvalidInstanceId, 0, None),
            (
                Error::NotAnInstance,
                0,
                Some("EC2 Instance Connect was invoked on a non-instance and will do nothing."),
            ),
            (Error::ActiveKeysUnavailable { status: 404 }, 0, None),
            (Error::NoMatchingKey, 0, None),
            (
                Error::ArgumentCount,
                1,
                Some(
                    "Unable to run EC2 Instance Connect: insufficient args provided. Please check your sshd configuration.",
                ),
            ),
            (
                Error::EmptyUsername,
                1,
                Some(
                    "EC2 Instance Connect was invoked without a user to authorize and will do nothing.",
                ),
            ),
            (
                Error::InvalidUsername,
                1,
                Some("EC2 Instance Connect received an invalid username and will do nothing."),
            ),
            (
                Error::InvalidFingerprint,
                1,
                Some(
                    "EC2 Instance Connect received an unsupported fingerprint format and will do nothing. Only SHA256 is supported; check the FingerprintHash setting in your sshd configuration.",
                ),
            ),
            (
                Error::SignerCommonNameMismatch,
                1,
                Some(
                    "EC2 Instance Connect encountered an unrecognized signer certificate. No keys have been trusted.",
                ),
            ),
            (
                Error::UnsupportedAlgorithm {
                    algorithm: "sha1WithRSAEncryption".into(),
                },
                1,
                Some(
                    "EC2 Instance Connect does not support the algorithm sha1WithRSAEncryption used to verify the signer certificate chain. Update the EC2 Instance Connect agent to the latest version. No keys have been trusted.",
                ),
            ),
            (
                Error::ChainValidation,
                1,
                Some(
                    "EC2 Instance Connect could not verify the signer trust chain. No keys have been trusted.",
                ),
            ),
            (
                Error::Revocation {
                    common_name: "managed-ssh-signer.us-west-2.amazonaws.com".into(),
                },
                1,
                Some(
                    "EC2 Instance Connect could not verify certificate managed-ssh-signer.us-west-2.amazonaws.com has not been revoked. No keys have been trusted.",
                ),
            ),
            (
                Error::PublicKeyExtraction,
                1,
                Some(
                    "EC2 Instance Connect failed to extract the public key from the signer certificate. No keys have been trusted.",
                ),
            ),
            (
                Error::ProcessTimedOut,
                124,
                Some("EC2 Instance Connect timed out after 5 seconds. No keys have been trusted."),
            ),
            (
                Error::ImdsUnreachable,
                255,
                Some(
                    "EC2 Instance Connect failed to establish trust with Instance Metadata Service",
                ),
            ),
            (
                Error::ImdsEmptyToken,
                255,
                Some(
                    "EC2 Instance Connect failed to get a token to invoke Instance Metadata Service",
                ),
            ),
            (
                Error::ImdsRequestFailed {
                    path: "/latest/meta-data/instance-id",
                    reason: "timed out",
                },
                255,
                Some(
                    "EC2 Instance Connect could not read /latest/meta-data/instance-id from Instance Metadata Service: timed out. No keys have been trusted.",
                ),
            ),
            (
                Error::ResponseLimitExceeded {
                    limit: "response too large",
                },
                255,
                Some(
                    "EC2 Instance Connect stopped reading from Instance Metadata Service: response too large. No keys have been trusted.",
                ),
            ),
            (
                Error::MalformedResponse {
                    reason: "carriage return",
                },
                255,
                Some(
                    "EC2 Instance Connect received a malformed response from Instance Metadata Service: carriage return. No keys have been trusted.",
                ),
            ),
            (
                Error::InvalidRegion,
                255,
                Some(
                    "EC2 Instance Connect received an invalid region from Instance Metadata Service. No keys have been trusted.",
                ),
            ),
            (
                Error::InvalidDomain,
                255,
                Some("EC2 Instance Connect found an invalid domain and will do nothing."),
            ),
            (
                Error::NoKeysVerified,
                255,
                Some(
                    "EC2 Instance Connect found no verified key matching the fingerprint. No keys have been trusted.",
                ),
            ),
            (
                Error::ProcessTimeoutNotStarted,
                255,
                Some(
                    "EC2 Instance Connect could not start its 5-second timeout and will do nothing.",
                ),
            ),
            (
                Error::OutputFailed,
                255,
                Some(
                    "EC2 Instance Connect could not write keys to sshd. No keys have been trusted.",
                ),
            ),
        ]
    }

    #[test]
    fn every_variant_has_the_contract_exit_code_and_message() {
        for (error, exit_code, message) in contract() {
            assert_eq!(error.exit_code(), exit_code, "exit code for {error:?}");
            assert_eq!(
                error.log_message().as_deref(),
                message,
                "message for {error:?}"
            );
        }
    }

    /// Number of variants in `Error`, kept by hand. Rust cannot count an enum's
    /// variants, so this is a reminder rather than a proof: when adding a
    /// variant, add its row to `contract()` and raise this number.
    const VARIANT_COUNT: usize = 24;

    #[test]
    fn contract_table_lists_each_variant_at_most_once() {
        // The discriminant identifies the variant regardless of its payload.
        let mut variants = std::collections::HashSet::new();
        for (error, _, _) in contract() {
            assert!(
                variants.insert(std::mem::discriminant(&error)),
                "a variant appears twice in the contract table: {error:?}"
            );
        }
        assert_eq!(
            variants.len(),
            VARIANT_COUNT,
            "contract table length differs from VARIANT_COUNT; update both"
        );
    }

    #[test]
    fn every_non_zero_exit_has_a_message() {
        for (error, exit_code, message) in contract() {
            if exit_code != 0 {
                assert!(message.is_some(), "no message for {error:?}");
            }
        }
    }

    #[test]
    fn the_timeout_message_names_the_timeout() {
        let secs = PROCESS_TIMEOUT.as_secs();
        assert!(
            Error::ProcessTimedOut
                .log_message()
                .unwrap()
                .contains(&format!("after {secs} seconds"))
        );
        assert!(
            Error::ProcessTimeoutNotStarted
                .log_message()
                .unwrap()
                .contains(&format!("{secs}-second"))
        );
    }

    #[test]
    fn active_keys_failures_other_than_404_are_logged() {
        assert_eq!(
            Error::ActiveKeysUnavailable { status: 404 }.log_message(),
            None
        );
        for status in [401, 403, 500, 503] {
            let error = Error::ActiveKeysUnavailable { status };
            assert_eq!(error.exit_code(), 0);
            assert_eq!(
                error.log_message(),
                Some(format!(
                    "EC2 Instance Connect could not get the active keys from Instance Metadata Service (status {status}) and will do nothing."
                ))
            );
        }
    }

    #[test]
    fn only_four_exit_codes_exist() {
        let mut codes: Vec<i32> = contract().into_iter().map(|(_, code, _)| code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes, vec![0, 1, 124, 255]);
    }

    /// No variant holds a token, key or signature, so none can reach a message;
    /// this only checks that no message text labels one.
    #[test]
    fn messages_contain_no_token_or_signature_label() {
        for (error, _, message) in contract() {
            let text = format!("{error} {}", message.unwrap_or_default()).to_lowercase();
            assert!(
                !text.contains("token:"),
                "message for {error:?} would leak a token"
            );
            assert!(
                !text.contains("signature:"),
                "message for {error:?} would leak a signature"
            );
        }
    }
}
