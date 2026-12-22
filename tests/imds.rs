// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Metadata service access, instance identity, region and domain, driven
//! against the mock metadata service.
//!
//! The client-hardening tests here are security tests: each pins one rule the
//! HTTP client must follow. Do not relax one to get a dependency upgrade
//! through.

mod common;

use std::net::{SocketAddrV4, TcpListener};
use std::time::{Duration, Instant};

use common::mock_imds::{Endpoint, Failure, Fixture, MockImds, letters};
use ec2_instance_connect::constants::signer_common_name;
use ec2_instance_connect::constants::{
    IMDS_REQUEST_TIMEOUT, MAX_IMDS_REQUESTS, MAX_INSTANCE_ID_BYTES, MAX_OCSP_INDEX_BYTES,
    MAX_REGION_BYTES, MAX_TOKEN_BYTES, PROCESS_TIMEOUT,
};
use ec2_instance_connect::error::Error;
use ec2_instance_connect::imds::ImdsClient;
use ec2_instance_connect::ocsp::StapleName;

const USER: &str = "ec2-user";
const INSTANCE: &str = "i-abcd1234";
const TOKEN_PATH: &str = "/latest/api/token";
const INSTANCE_PATH: &str = "/latest/meta-data/instance-id";
const REGION_PATH: &str = "/latest/meta-data/placement/region";
const DOMAIN_PATH: &str = "/latest/meta-data/services/domain";
const ZONE_PATH: &str = "/latest/meta-data/placement/availability-zone";
const KEYS_PATH: &str = "/latest/meta-data/managed-ssh-keys/active-keys/ec2-user/";
/// A path no endpoint serves, used as a same-origin redirect target.
const REDIRECTED_PATH: &str = "/latest/meta-data/redirected";

fn fixture() -> Fixture {
    let mut f = Fixture::healthy();
    f.active_keys.insert(
        USER.into(),
        Endpoint::ok("#Timestamp=1\nssh-ed25519 AAAA\nsig\n"),
    );
    f
}

fn client(mock: &MockImds) -> ImdsClient {
    ImdsClient::with_address(mock.address(), Instant::now() + PROCESS_TIMEOUT)
}

fn with_token(mock: &MockImds) -> ImdsClient {
    let mut c = client(mock);
    c.acquire_token().expect("token");
    c
}

/// Read every item the agent reads before the signer chain, in its order,
/// stopping at the first failure.
fn read_all(c: &mut ImdsClient) -> Result<(), Error> {
    c.acquire_token()?;
    c.instance_id()?;
    c.active_keys(USER)?;
    c.region()?;
    c.domain()?;
    Ok(())
}

/// A loopback address with nothing listening on it.
fn closed_port() -> SocketAddrV4 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = match listener.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    drop(listener);
    addr
}

// ---- Token ------------------------------------------------------------------

#[test]
fn token_is_requested_with_put_and_a_five_second_ttl() {
    let mock = MockImds::start(fixture());
    with_token(&mock);
    let r = &mock.requests()[0];
    assert_eq!((r.method.as_str(), r.path.as_str()), ("PUT", TOKEN_PATH));
    assert_eq!(r.ttl.as_deref(), Some("5"));
}

#[test]
fn token_non_200_is_255() {
    for status in [401, 403, 404, 500, 503] {
        let mut f = fixture();
        f.token = f.token.failing(Failure::Status(status));
        let mock = MockImds::start(f);
        let e = client(&mock).acquire_token().unwrap_err();
        assert_eq!(e, Error::ImdsUnreachable, "status {status}");
        assert_eq!(e.exit_code(), 255);
        assert!(e.log_message().unwrap().contains("establish trust"));
    }
}

#[test]
fn token_empty_is_255() {
    let mut f = fixture();
    f.token = f.token.failing(Failure::EmptyBody);
    let mock = MockImds::start(f);
    let e = client(&mock).acquire_token().unwrap_err();
    assert_eq!(e, Error::ImdsEmptyToken);
    assert_eq!(e.exit_code(), 255);
    assert!(e.log_message().unwrap().contains("get a token"));
}

/// The token is sent as a header value, so a byte outside visible ASCII could
/// split or extend the header.
#[test]
fn token_with_a_space_or_control_byte_is_255() {
    for token in ["two words", "line\nX-Injected: 1", "tab\there", "caf\u{e9}"] {
        let mut f = fixture();
        f.token = Endpoint::ok(token);
        let mock = MockImds::start(f);
        assert_eq!(
            client(&mock).acquire_token(),
            Err(Error::ImdsUnreachable),
            "{token:?}"
        );
        assert_eq!(mock.paths(), [TOKEN_PATH], "{token:?}");
    }
}

#[test]
fn token_over_its_cap_is_255() {
    let mut f = fixture();
    f.token = f.token.failing(Failure::Oversized(MAX_TOKEN_BYTES + 1));
    let mock = MockImds::start(f);
    let e = client(&mock).acquire_token().unwrap_err();
    assert!(matches!(e, Error::ResponseLimitExceeded { .. }), "{e:?}");
    assert_eq!(e.exit_code(), 255);
}

#[test]
fn unreachable_metadata_service_is_255() {
    let mut c = ImdsClient::with_address(closed_port(), Instant::now() + PROCESS_TIMEOUT);
    assert_eq!(c.acquire_token(), Err(Error::ImdsUnreachable));
}

#[test]
fn slow_token_endpoint_times_out_after_the_request_timeout() {
    let mut f = fixture();
    f.token = f.token.failing(Failure::Delay(
        IMDS_REQUEST_TIMEOUT + Duration::from_secs(1),
    ));
    let mock = MockImds::start(f);
    let start = Instant::now();
    assert_eq!(client(&mock).acquire_token(), Err(Error::ImdsUnreachable));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= IMDS_REQUEST_TIMEOUT - Duration::from_millis(50)
            && elapsed < IMDS_REQUEST_TIMEOUT + Duration::from_millis(800),
        "{elapsed:?}"
    );
}

/// A reply that takes longer than Linux's 1-second resend of a dropped
/// connection request, but less than the request timeout, is accepted.
#[test]
fn a_reply_just_under_the_request_timeout_is_accepted() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Delay(
        IMDS_REQUEST_TIMEOUT - Duration::from_millis(500),
    ));
    let mock = MockImds::start(f);
    let mut c = with_token(&mock);
    assert!(c.instance_id().is_ok());
}

// ---- Every request carries the token; nothing is retried ----------------------

#[test]
fn every_request_after_the_token_carries_it() {
    let staple = StapleName::parse(b"AC998E2A7FB623421784E4C6491F5E14028BCC14").unwrap();
    let mut f = fixture();
    // A 404 from the region endpoint adds the zone request.
    f.region = f.region.failing(Failure::Status(404));
    f.staples
        .insert(staple.as_str().to_owned(), Endpoint::ok("c3RhcGxl"));
    let token = String::from_utf8(f.token.body.clone()).unwrap();
    assert_eq!(token.len(), 1024);
    let mock = MockImds::start(f);
    let mut c = client(&mock);
    read_all(&mut c).unwrap();
    c.signer_chain().unwrap();
    c.ocsp_index().unwrap();
    c.staple(&staple).unwrap();
    let requests = mock.requests();
    assert_eq!(requests.len(), 9, "{:?}", mock.paths());
    assert_eq!(requests[0].path, TOKEN_PATH);
    assert!(
        requests.iter().any(|r| r.path == ZONE_PATH),
        "{:?}",
        mock.paths()
    );
    assert!(
        requests[1..]
            .iter()
            .all(|r| r.token.as_deref() == Some(token.as_str())),
        "{:?}",
        mock.paths()
    );
}

#[test]
fn a_failed_request_is_not_retried() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Status(500));
    let mock = MockImds::start(f);
    let mut c = with_token(&mock);
    assert!(c.instance_id().is_err());
    assert_eq!(mock.paths(), [TOKEN_PATH, INSTANCE_PATH]);
}

#[test]
fn a_dropped_connection_is_not_retried() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Drop);
    let mock = MockImds::start(f);
    let mut c = with_token(&mock);
    let e = c.instance_id().unwrap_err();
    assert!(matches!(e, Error::ImdsRequestFailed { .. }), "{e:?}");
    assert_eq!(mock.paths(), [TOKEN_PATH, INSTANCE_PATH]);
}

#[test]
fn a_timed_out_request_is_not_retried() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Delay(
        IMDS_REQUEST_TIMEOUT + Duration::from_secs(1),
    ));
    let mock = MockImds::start(f);
    let mut c = with_token(&mock);
    let e = c.instance_id().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ImdsRequestFailed {
                reason: "timed out",
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(mock.paths(), [TOKEN_PATH, INSTANCE_PATH]);
}

// ---- Redirects are failures, never followed -------------------------------------

#[test]
fn a_redirect_on_any_endpoint_is_255_and_never_followed() {
    let target = MockImds::start(fixture());
    let locations = [
        REDIRECTED_PATH.to_owned(),
        format!("http://{}{INSTANCE_PATH}", target.address()),
        format!("http://127.0.0.1:{}/", target.address().port()),
    ];
    for location in &locations {
        for endpoint in ["token", "instance", "keys", "region", "domain"] {
            let mut f = fixture();
            let redirect = Failure::Redirect(location.clone());
            match endpoint {
                "token" => f.token = f.token.failing(redirect),
                "instance" => f.instance_id = f.instance_id.failing(redirect),
                "keys" => {
                    let ep = f.active_keys.remove(USER).unwrap();
                    f.active_keys.insert(USER.into(), ep.failing(redirect));
                }
                "region" => f.region = f.region.failing(redirect),
                _ => f.domain = f.domain.failing(redirect),
            }
            let mock = MockImds::start(f);
            let e = read_all(&mut client(&mock)).expect_err(endpoint);
            assert_eq!(e.exit_code(), 255, "{endpoint} -> {location}: {e:?}");
            assert!(
                mock.paths().iter().all(|p| p != REDIRECTED_PATH),
                "{endpoint} -> {location}: redirect followed"
            );
        }
    }
    assert!(
        target.requests().is_empty(),
        "redirect target was contacted"
    );
}

#[test]
fn a_3xx_without_location_is_255() {
    for status in [301, 302, 303, 307, 308] {
        let mut f = fixture();
        f.instance_id = f.instance_id.failing(Failure::Status(status));
        let mock = MockImds::start(f);
        let e = with_token(&mock).instance_id().unwrap_err();
        assert_eq!(e.exit_code(), 255, "status {status}: {e:?}");
    }
}

// ---- Header, encoding and body caps -------------------------------------------

#[test]
fn too_many_response_headers_is_255() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::ManyHeaders(40));
    let mock = MockImds::start(f);
    let e = with_token(&mock).instance_id().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ResponseLimitExceeded {
                limit: "too many response headers"
            }
        ),
        "{e:?}"
    );
}

#[test]
fn oversized_response_headers_are_255() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::LargeHeader(9 * 1024));
    let mock = MockImds::start(f);
    let e = with_token(&mock).instance_id().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ResponseLimitExceeded {
                limit: "response headers too large"
            }
        ),
        "{e:?}"
    );
}

#[test]
fn a_content_encoding_is_rejected() {
    for encoding in ["gzip", "deflate", "br"] {
        let mut f = fixture();
        f.instance_id = f
            .instance_id
            .failing(Failure::ContentEncoding(encoding.into()));
        let mock = MockImds::start(f);
        let e = with_token(&mock).instance_id().unwrap_err();
        assert_eq!(e.exit_code(), 255, "{encoding}: {e:?}");
    }
}

#[test]
fn a_body_over_its_cap_is_255_not_truncated() {
    let mut f = fixture();
    f.instance_id = f
        .instance_id
        .failing(Failure::Oversized(MAX_INSTANCE_ID_BYTES + 1));
    let mock = MockImds::start(f);
    let e = with_token(&mock).instance_id().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ResponseLimitExceeded {
                limit: "response too large"
            }
        ),
        "{e:?}"
    );
}

#[test]
fn a_chunked_body_over_its_cap_is_255() {
    let mut f = fixture();
    f.region = f.region.failing(Failure::Chunked(MAX_REGION_BYTES + 1));
    let mock = MockImds::start(f);
    let e = with_token(&mock).region().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ResponseLimitExceeded {
                limit: "response too large"
            }
        ),
        "{e:?}"
    );
}

#[test]
fn a_body_of_exactly_its_cap_is_accepted() {
    let served = letters(MAX_OCSP_INDEX_BYTES);
    let cases = [
        ("content-length", Endpoint::ok(served.clone())),
        (
            "chunked",
            Endpoint::default().failing(Failure::Chunked(MAX_OCSP_INDEX_BYTES)),
        ),
    ];
    for (encoding, endpoint) in cases {
        let mut f = fixture();
        f.ocsp_index = endpoint;
        let mock = MockImds::start(f);
        let body = with_token(&mock).ocsp_index().unwrap();
        assert_eq!(body.len(), MAX_OCSP_INDEX_BYTES, "{encoding}");
        assert!(
            body == served,
            "{encoding}: the body was not returned whole"
        );
    }
}

#[test]
fn a_chunked_body_within_its_cap_is_accepted() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Chunked(8));
    let mock = MockImds::start(f);
    // Eight letters are not an instance ID, but the body was read.
    assert_eq!(
        with_token(&mock).instance_id(),
        Err(Error::InvalidInstanceId)
    );
}

// ---- Request count and timeout -------------------------------------------------

#[test]
fn the_request_cap_is_never_exceeded() {
    let mock = MockImds::start(fixture());
    let mut c = with_token(&mock);
    for _ in 1..MAX_IMDS_REQUESTS {
        c.instance_id().unwrap();
    }
    assert_eq!(c.requests_made(), MAX_IMDS_REQUESTS);
    let e = c.instance_id().unwrap_err();
    assert!(
        matches!(
            e,
            Error::ResponseLimitExceeded {
                limit: "too many requests"
            }
        ),
        "{e:?}"
    );
    assert_eq!(mock.requests().len(), MAX_IMDS_REQUESTS);
}

#[test]
fn a_run_past_its_timeout_sends_nothing_and_exits_124() {
    let mock = MockImds::start(fixture());
    let mut c = ImdsClient::with_address(mock.address(), Instant::now());
    let e = c.acquire_token().unwrap_err();
    assert_eq!(e, Error::ProcessTimedOut);
    assert_eq!(e.exit_code(), 124);
    assert!(mock.requests().is_empty());
}

#[test]
fn the_timeout_bounds_a_slow_request() {
    let mut f = fixture();
    f.instance_id = f.instance_id.failing(Failure::Delay(
        IMDS_REQUEST_TIMEOUT + Duration::from_secs(1),
    ));
    let mock = MockImds::start(f);
    let mut c =
        ImdsClient::with_address(mock.address(), Instant::now() + Duration::from_millis(300));
    c.acquire_token().unwrap();
    let start = Instant::now();
    assert_eq!(c.instance_id(), Err(Error::ProcessTimedOut));
    assert!(
        start.elapsed() < Duration::from_millis(800),
        "{:?}",
        start.elapsed()
    );
}

// ---- Execution order and endpoints requested ------------------------------------

#[test]
fn without_a_region_endpoint_the_region_comes_from_the_zone() {
    let mut f = fixture();
    f.region = f.region.failing(Failure::Status(404));
    let mock = MockImds::start(f);
    let mut c = with_token(&mock);
    assert_eq!(c.region().unwrap(), "us-west-2");
    assert_eq!(mock.paths(), [TOKEN_PATH, REGION_PATH, ZONE_PATH]);
}

#[test]
fn only_a_404_from_the_region_endpoint_reads_the_zone() {
    for status in [403, 500, 503] {
        let mut f = fixture();
        f.region = f.region.failing(Failure::Status(status));
        let mock = MockImds::start(f);
        let e = with_token(&mock).region().unwrap_err();
        assert_eq!(
            e,
            Error::ImdsRequestFailed {
                path: REGION_PATH,
                reason: "unexpected status"
            }
        );
        assert_eq!(mock.paths(), [TOKEN_PATH, REGION_PATH], "status {status}");
    }
}

#[test]
fn a_missing_or_malformed_zone_is_255() {
    let mut f = fixture();
    f.region = f.region.failing(Failure::Status(404));
    f.availability_zone = f.availability_zone.failing(Failure::Status(404));
    let mock = MockImds::start(f);
    let e = with_token(&mock).region().unwrap_err();
    assert_eq!(
        e,
        Error::ImdsRequestFailed {
            path: ZONE_PATH,
            reason: "unexpected status"
        }
    );
    assert_eq!(e.exit_code(), 255);

    let mut f = fixture();
    f.region = f.region.failing(Failure::Status(404));
    f.availability_zone = Endpoint::ok("us-west-2");
    let mock = MockImds::start(f);
    let e = with_token(&mock).region().unwrap_err();
    assert_eq!(e, Error::InvalidRegion);
    assert_eq!(e.exit_code(), 255);
}

#[test]
fn region_and_domain_are_read_as_served() {
    let mock = MockImds::start(fixture());
    let mut c = with_token(&mock);
    assert_eq!(c.region().unwrap(), "us-west-2");
    assert_eq!(c.domain().unwrap(), "amazonaws.com");
    assert_eq!(mock.paths(), [TOKEN_PATH, REGION_PATH, DOMAIN_PATH]);
}

#[test]
fn zone_and_identity_document_are_not_requested_while_the_region_is_served() {
    // Run every path to completion or failure and check none asked for them.
    let fixtures = {
        let mut list = vec![fixture()];
        let mut f = fixture();
        f.instance_id = Endpoint::ok("not-an-id");
        list.push(f);
        let mut f = fixture();
        f.domain = Endpoint::ok("example.com");
        list.push(f);
        list
    };
    for f in fixtures {
        let mock = MockImds::start(f);
        let _ = read_all(&mut client(&mock));
        for path in mock.paths() {
            assert!(!path.contains("availability-zone"), "{path}");
            assert!(!path.contains("instance-identity"), "{path}");
        }
    }
}

// ---- Instance identity ------------------------------------------------------------

#[test]
fn invalid_instance_id_exits_0_silently() {
    for body in ["", "i-xyz", "i-ABCD1234", "i-0123456789abcdef01"] {
        let mut f = fixture();
        f.instance_id = Endpoint::ok(body);
        let mock = MockImds::start(f);
        let e = with_token(&mock).instance_id().unwrap_err();
        assert_eq!(e, Error::InvalidInstanceId, "{body:?}");
        assert_eq!(e.exit_code(), 0);
        assert_eq!(e.log_message(), None);
    }
}

#[test]
fn instance_id_first_line_and_trailing_whitespace() {
    let mut f = fixture();
    f.instance_id = Endpoint::ok("i-abcd1234  \nsecond line\n");
    let mock = MockImds::start(f);
    assert_eq!(with_token(&mock).instance_id().unwrap(), INSTANCE);
}

// ---- Active keys ------------------------------------------------------------------------

#[test]
fn active_keys_non_200_exits_0_and_only_404_is_silent() {
    for status in [403, 404, 500] {
        let mut f = fixture();
        f.active_keys.clear();
        f.active_keys.insert(
            USER.into(),
            Endpoint::ok("").failing(Failure::Status(status)),
        );
        let mock = MockImds::start(f);
        let e = with_token(&mock).active_keys(USER).unwrap_err();
        assert_eq!(e, Error::ActiveKeysUnavailable { status });
        assert_eq!(e.exit_code(), 0);
        assert_eq!(e.log_message().is_some(), status != 404, "status {status}");
    }
}

#[test]
fn active_keys_is_a_single_get() {
    let mock = MockImds::start(fixture());
    with_token(&mock).active_keys(USER).unwrap();
    let keys: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|r| r.path == KEYS_PATH)
        .collect();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].method, "GET");
}

// ---- Region and domain ------------------------------------------------------------------

#[test]
fn region_failures_are_255() {
    let failures = [
        Failure::Status(500),
        Failure::EmptyBody,
        Failure::Oversized(MAX_REGION_BYTES + 1),
    ];
    for failure in failures {
        let mut f = fixture();
        f.region = f.region.failing(failure.clone());
        let mock = MockImds::start(f);
        let e = with_token(&mock).region().unwrap_err();
        assert_eq!(e.exit_code(), 255, "{failure:?}: {e:?}");
    }
}

#[test]
fn unrecognised_domain_is_255() {
    let mut f = fixture();
    f.domain = Endpoint::ok("amazonaws.com.evil");
    let mock = MockImds::start(f);
    let e = with_token(&mock).domain().unwrap_err();
    assert_eq!(e, Error::InvalidDomain);
    assert_eq!(e.exit_code(), 255);
}

#[test]
fn every_partition_resolves() {
    let pairs = [
        ("us-east-1", "amazonaws.com"),
        ("us-gov-west-1", "amazonaws.com"),
        ("cn-north-1", "amazonaws.com.cn"),
        ("us-iso-east-1", "c2s.ic.gov"),
        ("us-isob-east-1", "sc2s.sgov.gov"),
        ("eu-isoe-west-1", "cloud.adc-e.uk"),
        ("us-isof-south-1", "csp.hci.ic.gov"),
        ("eusc-de-east-1", "amazonaws.eu"),
        ("ap-southeast-10", "amazonaws.com"),
    ];
    for (region, domain) in pairs {
        let mut f = fixture();
        f.region = Endpoint::ok(region);
        f.domain = Endpoint::ok(domain);
        let mock = MockImds::start(f);
        let mut c = with_token(&mock);
        let (r, d) = (c.region().unwrap(), c.domain().unwrap());
        assert_eq!(
            signer_common_name(&r, &d),
            format!("managed-ssh-signer.{region}.{domain}")
        );
    }
}

// ---- Signer certificate chain ---------------------------------------------------------

#[test]
fn signer_chain_is_returned_as_served() {
    let chain = std::fs::read(common::fixture("records/pki/chain.pem")).unwrap();
    let mut f = fixture();
    f.signer_cert = Endpoint::ok(chain.clone());
    let mock = MockImds::start(f);
    assert_eq!(with_token(&mock).signer_chain().unwrap(), chain);
}

#[test]
fn oversized_signer_chain_is_255() {
    let mut f = fixture();
    f.signer_cert = Endpoint::ok(vec![
        b'A';
        ec2_instance_connect::constants::MAX_SIGNER_CERT_BYTES
            + 1
    ]);
    let mock = MockImds::start(f);
    assert_eq!(
        with_token(&mock).signer_chain().unwrap_err().exit_code(),
        255
    );
}

#[test]
fn missing_signer_chain_is_255() {
    let mut f = fixture();
    f.signer_cert = Endpoint::default().failing(Failure::Status(404));
    let mock = MockImds::start(f);
    let error = with_token(&mock).signer_chain().unwrap_err();
    assert!(
        matches!(error, Error::ImdsRequestFailed { .. }),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 255);
}
