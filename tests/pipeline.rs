// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The whole pipeline, end to end, against the mock metadata service.
//!
//! Each test drives [`run`] the way the binary does, with a client for the
//! mock in place of the real metadata service, and checks the three things
//! `sshd` and operators observe: the bytes for standard output, the exit
//! code, and the log lines.
//!
//! Most tests use the `ocsp/` set: a signer chain whose leaf carries the
//! production common name for `us-west-2`, its root, OCSP staples for both
//! certificates on the path, and one signed key record. The `records/` set
//! covers the OS user a record names, and the `pipeline/` set the golden cases.

mod common;

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::mock_imds::{Endpoint, Failure, Fixture, MockImds};
use common::{GOLDEN_FINGERPRINT, fixture, fixture_time};
use ec2_instance_connect::certificate::TrustStore;
use ec2_instance_connect::constants::PROCESS_TIMEOUT;
use ec2_instance_connect::crypto::RustCrypto;
use ec2_instance_connect::error::{EXIT_SUCCESS, Error};
use ec2_instance_connect::imds::ImdsClient;
use ec2_instance_connect::logging::Sink;
use ec2_instance_connect::ocsp::StapleName;
use ec2_instance_connect::process::write_output;
use ec2_instance_connect::run;
use ec2_instance_connect::validation::{InstanceSignal, PlatformSignal};
use rustls_pki_types::{CertificateDer, UnixTime, pem::PemObject};

const USER: &str = "ec2-user";
/// Fingerprint of the key in `ocsp/signed-record`.
const FINGERPRINT: &str = "SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA/D62fjdgNsQ4WwT4WGN7T8eKt1f8ku8LXvds80HLRT";
/// Start of the trust anchor line every successful chain validation logs.
const ANCHOR_PREFIX: &str = "Signer chain validated to trust anchor ";
const OTHER_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const QUERYING: &str = "Querying EC2 Instance Connect keys for matching fingerprint: SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk";
const PROVIDING: &str = "Providing ssh key from EC2 Instance Connect with fingerprint: SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk, request-id: 1234abcd-1234-abcd-1234abcd1234, for IAM principal: arn:aws:iam::123412341234:role/myrole";

/// Collects what the pipeline logs.
#[derive(Default)]
struct Lines {
    log: Vec<String>,
    progress: Vec<String>,
}

impl Sink for Lines {
    fn log(&mut self, message: &str) {
        self.log.push(message.to_owned());
    }
    fn progress(&mut self, message: &str) {
        self.progress.push(message.to_owned());
    }
}

/// A platform signal with a fixed answer.
struct Signal(InstanceSignal);

impl PlatformSignal for Signal {
    fn check(&self, _instance_id: &str) -> InstanceSignal {
        self.0
    }
}

/// A platform signal that confirms any instance and records each ID it checks.
#[derive(Default)]
struct Recorder(std::cell::RefCell<Vec<String>>);

impl PlatformSignal for Recorder {
    fn check(&self, instance_id: &str) -> InstanceSignal {
        self.0.borrow_mut().push(instance_id.to_owned());
        InstanceSignal::Confirmed
    }
}

/// The certificates of `ocsp/chain.pem`: signer, intermediate, then root.
fn chain() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(fixture("ocsp/chain.pem"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn staple_name(certificate: &CertificateDer<'_>) -> String {
    StapleName::for_certificate(&RustCrypto, certificate)
        .as_str()
        .to_owned()
}

/// A metadata service serving the `ocsp/` set, with `leaf` and `ca` naming
/// the staples for the signer and the intermediate.
fn healthy(leaf: &str, ca: &str) -> Fixture {
    let certificates = chain();
    let staple = |path: String| Endpoint::ok(STANDARD.encode(fs::read(fixture(&path)).unwrap()));
    let (signer, intermediate) = (staple_name(&certificates[0]), staple_name(&certificates[1]));
    Fixture {
        signer_cert: Endpoint::ok(fs::read(fixture("ocsp/chain.pem")).unwrap()),
        ocsp_index: Endpoint::ok(format!("{signer}\n{intermediate}")),
        staples: HashMap::from([
            (signer, staple(format!("ocsp/staples/{leaf}"))),
            (intermediate, staple(format!("ocsp/ca-staples/{ca}"))),
        ]),
        active_keys: HashMap::from([(
            USER.to_owned(),
            Endpoint::ok(fs::read(fixture("ocsp/signed-record")).unwrap()),
        )]),
        ..Fixture::healthy()
    }
}

fn good() -> Fixture {
    healthy("issuer-by-name", "good")
}

fn store() -> TrustStore {
    TrustStore::from_paths(Some(&fixture("ocsp/store.pem")), None)
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// What one run produced.
struct Outcome {
    result: Result<Vec<u8>, Error>,
    log: Vec<String>,
    progress: Vec<String>,
    paths: Vec<String>,
    tokens: Vec<Option<String>>,
}

impl Outcome {
    fn exit_code(&self) -> i32 {
        match &self.result {
            Ok(_) => EXIT_SUCCESS,
            Err(e) => e.exit_code(),
        }
    }

    fn stdout(&self) -> &[u8] {
        self.result.as_deref().unwrap_or_default()
    }

    /// Log lines other than the trust anchor line, which records details of
    /// the fixture chain rather than behaviour.
    fn contract_log(&self) -> Vec<&str> {
        self.log
            .iter()
            .map(String::as_str)
            .filter(|l| !l.starts_with(ANCHOR_PREFIX))
            .collect()
    }
}

fn run_with(
    fixture: Fixture,
    arguments: &[&str],
    signal: InstanceSignal,
    trust_store: impl FnOnce() -> TrustStore,
    deadline: Instant,
) -> Outcome {
    let now = fixture_time(&["ocsp", "records/pki", "pipeline/pki"]);
    run_at(fixture, arguments, signal, trust_store, deadline, now)
}

fn run_at(
    fixture: Fixture,
    arguments: &[&str],
    signal: InstanceSignal,
    trust_store: impl FnOnce() -> TrustStore,
    deadline: Instant,
    now: UnixTime,
) -> Outcome {
    let mock = MockImds::start(fixture);
    let mut imds = ImdsClient::with_address(mock.address(), deadline);
    let mut lines = Lines::default();
    let result = run(
        args(arguments),
        &mut imds,
        &Signal(signal),
        trust_store,
        now,
        &mut lines,
    );
    Outcome {
        result,
        log: lines.log,
        progress: lines.progress,
        paths: mock.paths(),
        tokens: mock.requests().into_iter().map(|r| r.token).collect(),
    }
}

fn run_case(fixture: Fixture, arguments: &[&str]) -> Outcome {
    run_with(
        fixture,
        arguments,
        InstanceSignal::Confirmed,
        store,
        Instant::now() + PROCESS_TIMEOUT,
    )
}

fn never_built() -> TrustStore {
    panic!("the trust store must not be read on this path")
}

/// Check that `rejected` matched one record, validated the chain and fetched
/// every staple as `accepted` did, and that verification then rejected it.
fn assert_rejected_at_verification(rejected: &Outcome, accepted: &Outcome, paths: &[String]) {
    assert_eq!(accepted.exit_code(), 0, "log: {:?}", accepted.log);
    assert_eq!(rejected.result, Err(Error::NoKeysVerified));
    assert!(
        rejected.progress.iter().any(
            |p| p == "1 of 1 records match the offered fingerprint, 0 malformed or unsupported"
        ),
        "progress: {:?}",
        rejected.progress
    );
    assert_eq!(rejected.progress, accepted.progress);
    assert_eq!(rejected.paths, paths);
    assert!(
        accepted.log[1].starts_with(ANCHOR_PREFIX),
        "log: {:?}",
        accepted.log
    );
    assert_eq!(rejected.log[..2], accepted.log[..2]);
}

// ---- success ---------------------------------------------------------------

#[test]
fn a_verified_key_is_returned_with_exit_0() {
    let out = run_case(good(), &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 0);
    assert_eq!(out.stdout(), format!("{KEY}\n").as_bytes());
    assert_eq!(out.contract_log(), vec![QUERYING, PROVIDING]);
}

#[test]
fn the_trust_anchor_line_is_logged_on_success() {
    let out = run_case(good(), &[USER, FINGERPRINT]);
    let anchor: Vec<&String> = out
        .log
        .iter()
        .filter(|l| l.starts_with(ANCHOR_PREFIX))
        .collect();
    assert_eq!(anchor.len(), 1, "log: {:?}", out.log);
}

#[test]
fn verbose_mode_changes_neither_stdout_nor_exit_code() {
    let quiet = run_case(good(), &[USER, FINGERPRINT]);
    assert_eq!(quiet.exit_code(), 0);
    assert_eq!(quiet.stdout(), format!("{KEY}\n").as_bytes());
    let verbose = run_case(good(), &["-verbose", USER, FINGERPRINT]);
    assert_eq!(verbose.exit_code(), quiet.exit_code());
    assert_eq!(verbose.stdout(), quiet.stdout());
    assert_eq!(verbose.log, quiet.log);
    assert_eq!(verbose.progress, quiet.progress);
}

#[test]
fn requests_follow_the_documented_order() {
    let out = run_case(good(), &[USER, FINGERPRINT]);
    let certificates = chain();
    let expected = vec![
        "/latest/api/token".to_owned(),
        "/latest/meta-data/instance-id".to_owned(),
        format!("/latest/meta-data/managed-ssh-keys/active-keys/{USER}/"),
        "/latest/meta-data/placement/region".to_owned(),
        "/latest/meta-data/services/domain".to_owned(),
        "/latest/meta-data/managed-ssh-keys/signer-cert".to_owned(),
        "/latest/meta-data/managed-ssh-keys/signer-ocsp".to_owned(),
        format!(
            "/latest/meta-data/managed-ssh-keys/signer-ocsp/{}",
            staple_name(&certificates[0])
        ),
        format!(
            "/latest/meta-data/managed-ssh-keys/signer-ocsp/{}",
            staple_name(&certificates[1])
        ),
    ];
    assert_eq!(out.paths, expected);
}

#[test]
fn every_request_after_the_token_carries_it_whole() {
    let token = String::from_utf8(Fixture::healthy().token.body).unwrap();
    let out = run_case(good(), &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 0);
    assert_eq!(out.tokens.len(), out.paths.len());
    assert!(out.paths.len() > 7, "{:?}", out.paths);
    assert_eq!(out.tokens[0], None);
    assert!(
        out.tokens[1..]
            .iter()
            .all(|t| t.as_deref() == Some(token.as_str())),
        "{:?}",
        out.paths
    );
}

// ---- exit 0, nothing to do -------------------------------------------------

#[test]
fn no_active_keys_exits_0_silently_and_reads_no_certificates() {
    let mut fixture = good();
    fixture.active_keys.clear();
    let out = run_with(
        fixture,
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        never_built,
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(
        out.result,
        Err(Error::ActiveKeysUnavailable { status: 404 })
    );
    assert_eq!(out.exit_code(), 0);
    assert!(out.stdout().is_empty());
    assert!(out.log.is_empty(), "log: {:?}", out.log);
    assert_eq!(out.paths.len(), 3, "paths: {:?}", out.paths);
}

#[test]
fn a_malformed_instance_id_exits_0_silently() {
    let mut fixture = good();
    fixture.instance_id = Endpoint::ok("i-xyz");
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.result, Err(Error::InvalidInstanceId));
    assert_eq!(out.exit_code(), 0);
    assert!(out.log.is_empty(), "log: {:?}", out.log);
    assert_eq!(
        out.paths.len(),
        2,
        "nothing after the instance ID: {:?}",
        out.paths
    );
}

#[test]
fn a_non_instance_exits_0_with_its_message() {
    let out = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::NotAnInstance,
        never_built,
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(out.exit_code(), 0);
    assert_eq!(
        out.log,
        vec!["EC2 Instance Connect was invoked on a non-instance and will do nothing."]
    );
    assert_eq!(
        out.paths.len(),
        2,
        "nothing after the instance ID: {:?}",
        out.paths
    );
}

// ---- exit 1: arguments and verification ------------------------------------

#[test]
fn a_wrong_argument_count_exits_1_with_its_message() {
    let out = run_case(good(), &[USER]);
    assert_eq!(out.exit_code(), 1);
    assert_eq!(
        out.log,
        vec![
            "Unable to run EC2 Instance Connect: insufficient args provided. Please check your sshd configuration."
        ]
    );
    assert!(out.paths.is_empty());
}

#[test]
fn an_empty_username_exits_1_with_its_message() {
    let out = run_case(good(), &["", FINGERPRINT]);
    assert_eq!(out.exit_code(), 1);
    assert!(out.paths.is_empty());
    assert_eq!(
        out.log,
        vec!["EC2 Instance Connect was invoked without a user to authorize and will do nothing."]
    );
}

#[test]
fn an_invalid_username_exits_1_with_its_message() {
    let out = run_case(good(), &["bad/user", FINGERPRINT]);
    assert_eq!(out.exit_code(), 1);
    assert!(out.paths.is_empty());
    assert_eq!(
        out.log,
        vec!["EC2 Instance Connect received an invalid username and will do nothing."]
    );
}

#[test]
fn an_md5_fingerprint_exits_1_with_its_message() {
    let out = run_case(
        good(),
        &[USER, "MD5:78:cc:45:46:0f:88:73:17:f7:0d:f4:93:7d:33:f8:2e"],
    );
    assert_eq!(out.exit_code(), 1);
    assert!(out.paths.is_empty());
    assert_eq!(
        out.log,
        vec![
            "EC2 Instance Connect received an unsupported fingerprint format and will do nothing. Only SHA256 is supported; check the FingerprintHash setting in your sshd configuration."
        ]
    );
}

#[test]
fn a_signer_for_another_region_or_domain_exits_1_with_its_message() {
    for (region, domain) in [
        ("us-east-1", "amazonaws.com"),
        ("us-west-2", "amazonaws.com.cn"),
    ] {
        let mut fixture = good();
        fixture.region = Endpoint::ok(region);
        fixture.domain = Endpoint::ok(domain);
        let out = run_case(fixture, &[USER, FINGERPRINT]);
        assert_eq!(out.exit_code(), 1, "{domain}");
        assert_eq!(
            out.log,
            vec![
                QUERYING,
                "EC2 Instance Connect encountered an unrecognized signer certificate. No keys have been trusted."
            ]
        );
        assert!(out.stdout().is_empty());
    }
}

#[test]
fn an_untrusted_chain_exits_1_with_its_message() {
    let out = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        || TrustStore::from_paths(None, None),
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(out.exit_code(), 1);
    assert_eq!(
        out.log,
        vec![
            QUERYING,
            "EC2 Instance Connect could not verify the signer trust chain. No keys have been trusted."
        ]
    );
}

#[test]
fn a_revoked_intermediate_exits_1_with_its_message() {
    let out = run_case(healthy("issuer-by-name", "revoked"), &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 1);
    assert_eq!(
        out.contract_log(),
        vec![
            QUERYING,
            "EC2 Instance Connect could not verify certificate Intermediate ocsp has not been revoked. No keys have been trusted."
        ]
    );
    assert!(out.stdout().is_empty());
}

// ---- exit 124: timeout -----------------------------------------------------

#[test]
fn a_run_past_its_timeout_exits_124_and_leaves_the_message_to_the_timeout() {
    let out = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        never_built,
        Instant::now(),
    );
    assert_eq!(out.exit_code(), 124);
    assert!(out.log.is_empty(), "log: {:?}", out.log);
    assert!(out.paths.is_empty());
}

#[test]
fn a_key_is_rejected_from_its_expiry_at_the_time_run_is_given() {
    // The record expires at 2000000000; the chain and staples are valid then.
    let at = |secs| {
        run_at(
            good(),
            &[USER, FINGERPRINT],
            InstanceSignal::Confirmed,
            store,
            Instant::now() + PROCESS_TIMEOUT,
            UnixTime::since_unix_epoch(Duration::from_secs(secs)),
        )
    };
    let before = at(1_999_999_999);
    assert_eq!(before.result, Ok(format!("{KEY}\n").into_bytes()));
    let expired = at(2_000_000_000);
    assert_eq!(expired.result, Err(Error::NoKeysVerified));
    assert_eq!(expired.paths, before.paths);
}

/// A trust store that is ready only after `deadline`.
fn ready_after(
    deadline: Instant,
    store: impl FnOnce() -> TrustStore,
) -> impl FnOnce() -> TrustStore {
    move || {
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(50),
        );
        store()
    }
}

#[test]
fn a_deadline_reached_while_the_chain_validates_stops_before_the_staples() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let out = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        ready_after(deadline, store),
        deadline,
    );
    assert_eq!(out.result, Err(Error::ProcessTimedOut));
    assert_eq!(out.log.len(), 2, "log: {:?}", out.log);
    assert_eq!(out.log[0], QUERYING);
    assert!(out.log[1].starts_with(ANCHOR_PREFIX), "log: {:?}", out.log);
    assert_eq!(
        out.paths.last().map(String::as_str),
        Some("/latest/meta-data/managed-ssh-keys/signer-cert")
    );
    assert!(
        !out.progress
            .iter()
            .any(|p| p.starts_with("Checking OCSP staples")),
        "progress: {:?}",
        out.progress
    );
}

#[test]
fn an_error_found_after_the_deadline_is_left_to_the_timeout() {
    // A store without the chain's root fails validation.
    let wrong_root = || TrustStore::from_paths(Some(&fixture("records/pki/ca.crt")), None);
    let on_time = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        wrong_root,
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(on_time.result, Err(Error::ChainValidation));

    let deadline = Instant::now() + Duration::from_secs(3);
    let validated = std::cell::Cell::new(false);
    let late_root = || {
        validated.set(true);
        wrong_root()
    };
    let out = run_with(
        good(),
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        ready_after(deadline, late_root),
        deadline,
    );
    assert!(validated.get(), "the chain was never validated");
    assert_eq!(out.result, Err(Error::ProcessTimedOut));
    assert_eq!(out.log, vec![QUERYING]);
}

/// Collects pipeline logs and stalls on each key message until after `deadline`.
struct SlowAudit {
    lines: Lines,
    deadline: Instant,
}

impl Sink for SlowAudit {
    fn log(&mut self, message: &str) {
        if message.starts_with("Providing ssh key") {
            std::thread::sleep(
                self.deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(50),
            );
        }
        self.lines.log(message);
    }
    fn progress(&mut self, message: &str) {
        self.lines.progress(message);
    }
}

#[test]
fn a_key_logged_after_the_deadline_is_not_returned() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mock = MockImds::start(good());
    let mut imds = ImdsClient::with_address(mock.address(), deadline);
    let mut sink = SlowAudit {
        lines: Lines::default(),
        deadline,
    };
    let result = run(
        args(&[USER, FINGERPRINT]),
        &mut imds,
        &Signal(InstanceSignal::Confirmed),
        store,
        fixture_time(&["ocsp", "records/pki", "pipeline/pki"]),
        &mut sink,
    );
    assert_eq!(result, Err(Error::ProcessTimedOut));
    assert_eq!(sink.lines.log.last().map(String::as_str), Some(PROVIDING));
}

#[test]
fn the_platform_check_is_given_the_instance_id_from_the_metadata_service() {
    for id in ["i-abcd1234", "i-0123456789abcdef0"] {
        let mut fixture = good();
        fixture.instance_id = Endpoint::ok(id);
        let mock = MockImds::start(fixture);
        let mut imds = ImdsClient::with_address(mock.address(), Instant::now() + PROCESS_TIMEOUT);
        let signal = Recorder::default();
        let _ = run(
            args(&[USER, FINGERPRINT]),
            &mut imds,
            &signal,
            store,
            fixture_time(&["ocsp", "records/pki", "pipeline/pki"]),
            &mut Lines::default(),
        );
        assert_eq!(signal.0.into_inner(), [id]);
    }
}

// ---- matching the offered key ----------------------------------------------

/// The signed record, and a copy without its signature line, which the
/// parser rejects.
fn signed_and_malformed() -> (String, String) {
    let record = fs::read_to_string(fixture("ocsp/signed-record")).unwrap();
    let (body, _) = record.trim_end().rsplit_once('\n').unwrap();
    let malformed = format!("{body}\n");
    (record, malformed)
}

/// Run `fingerprint` against `active_keys`, which must stop before any
/// certificate work.
fn run_against(active_keys: String, fingerprint: &str) -> Outcome {
    let mut fixture = good();
    fixture
        .active_keys
        .insert(USER.to_owned(), Endpoint::ok(active_keys));
    run_with(
        fixture,
        &[USER, fingerprint],
        InstanceSignal::Confirmed,
        never_built,
        Instant::now() + PROCESS_TIMEOUT,
    )
}

const NO_VERIFIED_KEY: &str = "EC2 Instance Connect found no verified key matching the fingerprint. No keys have been trusted.";

fn assert_progress(out: &Outcome, line: &str) {
    assert!(
        out.progress.iter().any(|p| p == line),
        "progress: {:?}",
        out.progress
    );
}

#[test]
fn a_response_of_only_malformed_records_is_logged() {
    let (_, malformed) = signed_and_malformed();
    let out = run_against(malformed, FINGERPRINT);
    assert_eq!(out.result, Err(Error::NoKeysVerified));
    assert_eq!(out.log, vec![QUERYING, NO_VERIFIED_KEY]);
    assert_progress(
        &out,
        "0 of 1 records match the offered fingerprint, 1 malformed or unsupported",
    );
}

/// The signed record, and a copy with its key cut short. The copy's key line
/// is still `<keytype> <base64>`, so the parser keeps it.
fn signed_and_truncated() -> (String, String) {
    let record = fs::read_to_string(fixture("ocsp/signed-record")).unwrap();
    let truncated = record.replace(KEY, &KEY[..KEY.len() - 4]);
    (record, truncated)
}

#[test]
fn a_response_whose_only_key_does_not_decode_is_logged() {
    let (_, truncated) = signed_and_truncated();
    let out = run_against(truncated, FINGERPRINT);
    assert_eq!(out.result, Err(Error::NoKeysVerified));
    assert_eq!(out.log, vec![QUERYING, NO_VERIFIED_KEY]);
    assert_progress(
        &out,
        "0 of 1 records match the offered fingerprint, 1 malformed or unsupported",
    );
}

#[test]
fn a_key_that_does_not_decode_leaves_the_matching_record_verified() {
    let (record, truncated) = signed_and_truncated();
    let mut fixture = good();
    fixture.active_keys.insert(
        USER.to_owned(),
        Endpoint::ok(format!("{truncated}\n{record}")),
    );
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.result, Ok(format!("{KEY}\n").into_bytes()));
    assert_eq!(out.contract_log(), vec![QUERYING, PROVIDING]);
    assert_progress(
        &out,
        "1 of 2 records match the offered fingerprint, 1 malformed or unsupported",
    );
}

#[test]
fn an_unrelated_key_with_a_malformed_record_in_the_response_is_logged() {
    let (record, malformed) = signed_and_malformed();
    let out = run_against(format!("{record}{malformed}"), OTHER_FINGERPRINT);
    assert_eq!(out.result, Err(Error::NoKeysVerified));
    assert_eq!(out.log.len(), 2, "log: {:?}", out.log);
    assert_eq!(out.log[1], NO_VERIFIED_KEY);
    assert_progress(
        &out,
        "0 of 2 records match the offered fingerprint, 1 malformed or unsupported",
    );
}

#[test]
fn an_empty_response_is_not_logged_as_a_failure() {
    let out = run_against(String::new(), FINGERPRINT);
    assert_eq!(out.result, Err(Error::NoMatchingKey));
    assert_eq!(out.exit_code(), 0);
    assert_eq!(out.log, vec![QUERYING]);
    assert_progress(
        &out,
        "0 of 0 records match the offered fingerprint, 0 malformed or unsupported",
    );
}

#[test]
fn an_unrelated_key_exits_0_before_any_certificate_work_and_logs_no_failure() {
    let out = run_with(
        good(),
        &[USER, OTHER_FINGERPRINT],
        InstanceSignal::Confirmed,
        never_built,
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(out.result, Err(Error::NoMatchingKey));
    assert_eq!(out.exit_code(), 0);
    assert_eq!(
        out.log,
        vec![
            "Querying EC2 Instance Connect keys for matching fingerprint: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ]
    );
    assert!(
        out.progress.iter().any(
            |p| p == "0 of 1 records match the offered fingerprint, 0 malformed or unsupported"
        ),
        "progress: {:?}",
        out.progress
    );
    assert_eq!(out.paths.len(), 3, "paths: {:?}", out.paths);
}

// ---- exit 255: metadata service and configuration --------------------------

#[test]
fn a_failed_token_request_exits_255_with_its_message() {
    let mut fixture = good();
    fixture.token = Endpoint::ok("x").failing(Failure::Status(500));
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.paths, ["/latest/api/token"]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec!["EC2 Instance Connect failed to establish trust with Instance Metadata Service"]
    );
}

#[test]
fn an_unrecognised_domain_exits_255_with_its_message() {
    let mut fixture = good();
    fixture.domain = Endpoint::ok("example.com");
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec![
            QUERYING,
            "EC2 Instance Connect found an invalid domain and will do nothing."
        ]
    );
}

#[test]
fn an_unavailable_region_exits_255_naming_the_item() {
    let mut fixture = good();
    fixture.region = Endpoint::ok("").failing(Failure::Status(500));
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec![
            QUERYING,
            "EC2 Instance Connect could not read /latest/meta-data/placement/region from Instance Metadata Service: unexpected status. No keys have been trusted."
        ]
    );
}

#[test]
fn without_a_region_endpoint_the_region_comes_from_the_zone() {
    let mut fixture = good();
    fixture.region = Endpoint::ok("").failing(Failure::Status(404));
    fixture.availability_zone = Endpoint::ok("us-west-2a");
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 0);
    assert_eq!(out.stdout(), format!("{KEY}\n").as_bytes());
    assert!(
        out.paths
            .iter()
            .any(|p| p == "/latest/meta-data/placement/availability-zone"),
        "{:?}",
        out.paths
    );
}

#[test]
fn an_empty_region_exits_255_with_its_message() {
    let mut fixture = good();
    fixture.region = Endpoint::ok("");
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec![
            QUERYING,
            "EC2 Instance Connect received an invalid region from Instance Metadata Service. No keys have been trusted."
        ]
    );
}

#[test]
fn a_failed_signer_request_exits_255_naming_the_item() {
    let mut fixture = good();
    fixture.signer_cert = Endpoint::ok("").failing(Failure::Status(503));
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec![
            QUERYING,
            "EC2 Instance Connect could not read /latest/meta-data/managed-ssh-keys/signer-cert from Instance Metadata Service: unexpected status. No keys have been trusted."
        ]
    );
}

#[test]
fn a_record_with_a_changed_signature_exits_255() {
    let accepted = run_case(good(), &[USER, FINGERPRINT]);
    let record = fs::read_to_string(fixture("ocsp/signed-record")).unwrap();
    let (body, signature) = record.trim_end().rsplit_once('\n').unwrap();
    let mut bytes = STANDARD.decode(signature).unwrap();
    bytes[0] ^= 1;
    let mut fixture = good();
    fixture.active_keys.insert(
        USER.to_owned(),
        Endpoint::ok(format!("{body}\n{}\n\n", STANDARD.encode(bytes))),
    );
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_rejected_at_verification(&out, &accepted, &accepted.paths);
    assert_eq!(out.exit_code(), 255);
    assert!(out.stdout().is_empty());
    assert_eq!(out.contract_log(), vec![QUERYING, NO_VERIFIED_KEY]);
}

#[test]
fn a_record_for_another_instance_exits_255() {
    let accepted = run_case(good(), &[USER, FINGERPRINT]);
    let mut fixture = good();
    fixture.instance_id = Endpoint::ok("i-0123456789abcdef0");
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_rejected_at_verification(&out, &accepted, &accepted.paths);
    assert_eq!(out.exit_code(), 255);
    assert!(out.stdout().is_empty());
    assert_eq!(
        out.contract_log(),
        vec![
            QUERYING,
            "EC2 Instance Connect found no verified key matching the fingerprint. No keys have been trusted."
        ]
    );
}

#[test]
fn an_error_page_larger_than_the_cap_is_reported_as_a_status_failure() {
    // Seen from a metadata endpoint that answers 400 with an HTML page.
    let mut fixture = good();
    fixture.instance_id = Endpoint::ok("i-abcd1234").failing(Failure::StatusWithBody(400, 336));
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(out.exit_code(), 255);
    assert_eq!(
        out.log,
        vec![
            "EC2 Instance Connect could not read /latest/meta-data/instance-id from Instance Metadata Service: unexpected status. No keys have been trusted."
        ]
    );
}

#[test]
fn active_keys_refused_with_a_large_error_page_still_exits_0() {
    let mut fixture = good();
    fixture.active_keys.insert(
        USER.to_owned(),
        Endpoint::ok("").failing(Failure::StatusWithBody(404, 300 * 1024)),
    );
    let out = run_case(fixture, &[USER, FINGERPRINT]);
    assert_eq!(
        out.result,
        Err(Error::ActiveKeysUnavailable { status: 404 })
    );
    assert_eq!(
        out.paths,
        [
            "/latest/api/token".to_owned(),
            "/latest/meta-data/instance-id".to_owned(),
            format!("/latest/meta-data/managed-ssh-keys/active-keys/{USER}/"),
        ]
    );
    assert_eq!(out.exit_code(), 0);
    assert!(out.log.is_empty(), "log: {:?}", out.log);
}

#[test]
fn active_keys_failing_with_500_exits_0_and_logs_the_status() {
    let mut fixture = good();
    fixture.active_keys.insert(
        USER.to_owned(),
        Endpoint::ok("").failing(Failure::Status(500)),
    );
    let out = run_with(
        fixture,
        &[USER, FINGERPRINT],
        InstanceSignal::Confirmed,
        never_built,
        Instant::now() + PROCESS_TIMEOUT,
    );
    assert_eq!(out.exit_code(), 0);
    assert!(out.stdout().is_empty());
    assert_eq!(
        out.log,
        vec![
            "EC2 Instance Connect could not get the active keys from Instance Metadata Service (status 500) and will do nothing."
        ]
    );
    assert_eq!(out.paths.len(), 3, "paths: {:?}", out.paths);
}

// ---- The OS user a record names --------------------------------------------
//
// The `records/` set: signed by a signer with the production name, with
// records that carry `#User`.

/// A metadata service serving `blob` from the `records/` set as the active keys
/// of `user`.
fn records_fixture(blob: &str, user: &str) -> Fixture {
    signed_set("records", blob, user)
}

/// A metadata service serving fixture `set`: its chain, staples and index,
/// and `set/signed/<blob>` as the active keys for `user`.
fn signed_set(set: &str, blob: &str, user: &str) -> Fixture {
    let staples: HashMap<String, Endpoint> = fs::read_dir(fixture(&format!("{set}/pki/staples")))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                Endpoint::ok(STANDARD.encode(fs::read(e.path()).unwrap())),
            )
        })
        .collect();
    let mut index: Vec<&str> = staples.keys().map(String::as_str).collect();
    index.sort_unstable();
    Fixture {
        signer_cert: Endpoint::ok(fs::read(fixture(&format!("{set}/pki/chain.pem"))).unwrap()),
        ocsp_index: Endpoint::ok(index.join("\n")),
        active_keys: HashMap::from([(
            user.to_owned(),
            Endpoint::ok(fs::read(fixture(&format!("{set}/signed/{blob}"))).unwrap()),
        )]),
        staples,
        ..Fixture::healthy()
    }
}

fn run_records(blob: &str, user: &str) -> Outcome {
    run_with(
        records_fixture(blob, user),
        &[user, FINGERPRINT],
        InstanceSignal::Confirmed,
        || TrustStore::from_paths(Some(&fixture("records/pki/ca.crt")), None),
        Instant::now() + PROCESS_TIMEOUT,
    )
}

#[test]
fn records_naming_this_user_are_accepted() {
    let out = run_records("user-multi", USER);
    assert_eq!(out.exit_code(), 0, "log: {:?}", out.log);
    assert_eq!(out.stdout(), format!("{KEY}\n{KEY}\n").as_bytes());
}

/// A record issued for one OS user, served at another user's path: the replay
/// this check exists to stop.
#[test]
fn a_record_naming_another_user_is_rejected() {
    // The record says #User=root; it is served for, and sshd asks about, ec2-user.
    let accepted = run_records("user-mismatch", "root");
    let out = run_records("user-mismatch", USER);
    let paths: Vec<String> = accepted
        .paths
        .iter()
        .map(|p| p.replace("/active-keys/root/", &format!("/active-keys/{USER}/")))
        .collect();
    assert_rejected_at_verification(&out, &accepted, &paths);
    assert_eq!(out.exit_code(), 255);
    assert!(out.stdout().is_empty());
    assert_eq!(
        out.contract_log(),
        vec![
            QUERYING,
            "EC2 Instance Connect found no verified key matching the fingerprint. No keys have been trusted."
        ]
    );
}

#[test]
fn a_record_naming_the_user_exactly_is_accepted() {
    let out = run_records("user-mismatch", "root");
    assert_eq!(out.exit_code(), 0, "log: {:?}", out.log);
    assert_eq!(out.stdout(), format!("{KEY}\n").as_bytes());
}

#[test]
fn a_record_without_user_header_is_accepted() {
    let out = run_records("ed25519", USER);
    assert_eq!(out.exit_code(), 0, "log: {:?}", out.log);
    assert_eq!(out.stdout(), format!("{KEY}\n").as_bytes());
}

// ---- P-384 signers ---------------------------------------------------------

fn signer_profile_fixture(profile: &str, region: &str, domain: &str) -> Fixture {
    Fixture {
        region: Endpoint::ok(region),
        domain: Endpoint::ok(domain),
        ..signed_set(&format!("ecdsa/{profile}"), "keys", USER)
    }
}

fn run_signer_profile(f: Fixture, profile: &str, fingerprint: &str, now: UnixTime) -> Outcome {
    run_at(
        f,
        &[USER, fingerprint],
        InstanceSignal::Confirmed,
        || TrustStore::from_paths(Some(&fixture(&format!("ecdsa/{profile}/pki/ca.crt"))), None),
        Instant::now() + PROCESS_TIMEOUT,
        now,
    )
}

#[test]
fn p384_signer_under_an_rsa_issuer_provides_the_key_after_ocsp() {
    let mut f = signer_profile_fixture("rsa-issuer", "us-east-2", "amazonaws.com");
    let now = fixture_time(&["ecdsa"]);
    let out = run_signer_profile(f.clone(), "rsa-issuer", FINGERPRINT, now);
    assert_eq!(out.exit_code(), 0, "{:?}", out.log);
    assert_eq!(out.stdout(), format!("{KEY}\n").as_bytes());
    assert_eq!(out.contract_log(), [QUERYING, PROVIDING]);
    assert!(out.log[1].contains("chain: sha384WithRSAEncryption ECDSA P-384"));

    // Keep just one of the two required staples in the index, each in turn.
    let index = String::from_utf8(f.ocsp_index.body.clone()).unwrap();
    for kept in index.lines() {
        f.ocsp_index = Endpoint::ok(kept);
        let out = run_signer_profile(f.clone(), "rsa-issuer", FINGERPRINT, now);
        assert!(
            matches!(out.result, Err(Error::Revocation { .. })),
            "{kept}"
        );
        assert_eq!(out.exit_code(), 1);
        assert!(out.stdout().is_empty());
    }
}

#[test]
fn p384_signer_under_an_ec_issuer_checks_each_keys_expiry() {
    let f = signer_profile_fixture("ecdsa-issuer", "eu-west-1", "amazonaws.com");
    let rsa_input = fs::read_to_string(fixture("records/input/rsa-4096/1")).unwrap();
    let rsa_key = rsa_input.lines().last().unwrap();
    let rsa_fp = "SHA256:eNVn1EME0Cb/KLWlQz1I47D+VUcq2oBK9qmStIlMHVg";
    let before = UnixTime::since_unix_epoch(Duration::from_secs(1_999_999_999));
    let between = UnixTime::since_unix_epoch(Duration::from_secs(2_000_000_030));
    for (fp, key, now) in [
        (FINGERPRINT, KEY, before),
        (rsa_fp, rsa_key, before),
        (rsa_fp, rsa_key, between),
    ] {
        let out = run_signer_profile(f.clone(), "ecdsa-issuer", fp, now);
        assert_eq!(out.exit_code(), 0, "{:?}", out.log);
        assert_eq!(out.stdout(), format!("{key}\n").as_bytes());
        assert!(out.log[1].contains("chain: ecdsa-with-SHA384 ECDSA P-384"));
        assert_eq!(
            out.contract_log(),
            [
                QUERYING.replace(FINGERPRINT, fp),
                PROVIDING.replace(FINGERPRINT, fp)
            ]
        );
    }
    let out = run_signer_profile(f, "ecdsa-issuer", FINGERPRINT, between);
    assert_eq!(out.result, Err(Error::NoKeysVerified));
    assert_eq!(out.exit_code(), 255);
    assert!(out.stdout().is_empty());
}

// ---- The golden cases, end to end ------------------------------------------

#[test]
fn golden_cases_give_the_recorded_outputs_through_the_whole_pipeline() {
    for case in [
        "valid-key",
        "mixed",
        "missing-data",
        "invalid-instance",
        "expired-timestamp",
        "different-fingerprint",
    ] {
        let expected = fs::read(fixture(&format!("golden/expected/{case}"))).unwrap();
        let expected = match case {
            "different-fingerprint" => Err(Error::NoMatchingKey),
            _ if expected.is_empty() => Err(Error::NoKeysVerified),
            _ => Ok(expected),
        };
        let out = run_with(
            signed_set("pipeline", case, USER),
            &[USER, GOLDEN_FINGERPRINT],
            InstanceSignal::Confirmed,
            || TrustStore::from_paths(Some(&fixture("pipeline/pki/ca.crt")), None),
            Instant::now() + PROCESS_TIMEOUT,
        );
        assert_eq!(out.result, expected, "{case}: log {:?}", out.log);
    }
}

// ---- Writing the keys ------------------------------------------------------

/// A writer whose write or flush fails, after accepting `accept` bytes.
struct Broken {
    accept: usize,
    written: Vec<u8>,
    fail_flush: bool,
}

impl std::io::Write for Broken {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let room = self.accept - self.written.len();
        if room == 0 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        let n = room.min(buf.len());
        self.written.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail_flush {
            Err(std::io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn keys_are_written_whole() {
    let mut out = Broken {
        accept: usize::MAX,
        written: Vec::new(),
        fail_flush: false,
    };
    assert_eq!(write_output(&mut out, b"key one\nkey two\n"), Ok(()));
    assert_eq!(out.written, b"key one\nkey two\n");
}

#[test]
fn a_failed_write_is_output_failed_with_its_message() {
    let mut out = Broken {
        accept: 4,
        written: Vec::new(),
        fail_flush: false,
    };
    let error = write_output(&mut out, b"key one\n").unwrap_err();
    assert_eq!(error, Error::OutputFailed);
    assert_eq!(error.exit_code(), 255);
    assert_eq!(
        error.log_message().as_deref(),
        Some("EC2 Instance Connect could not write keys to sshd. No keys have been trusted.")
    );
}

#[test]
fn a_failed_flush_is_output_failed() {
    let mut out = Broken {
        accept: usize::MAX,
        written: Vec::new(),
        fail_flush: true,
    };
    assert_eq!(
        write_output(&mut out, b"key one\n"),
        Err(Error::OutputFailed)
    );
}
