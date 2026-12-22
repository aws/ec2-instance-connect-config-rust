// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Self-tests for the mock metadata service used by the other test binaries.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;

use common::mock_imds::{Endpoint, Failure, Fixture, MockImds};

fn get(url: &str, path: &str, token: bool) -> (u16, String, Vec<u8>) {
    let addr = url.trim_start_matches("http://");
    let mut s = TcpStream::connect(addr).unwrap();
    let token_header = if token {
        "X-aws-ec2-metadata-token: t\r\n"
    } else {
        ""
    };
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: x\r\n{token_header}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body_start = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (status, text, buf[body_start..].to_vec())
}

#[test]
fn serves_healthy_scalars() {
    let m = MockImds::start(Fixture::healthy());
    let (status, _, body) = get(&m.base_url(), "/latest/meta-data/instance-id", true);
    assert_eq!(status, 200);
    assert_eq!(body, b"i-abcd1234");
    assert!(m.requests()[0].had_token);
}

#[test]
fn injects_each_failure_mode() {
    let mut f = Fixture::healthy();
    f.region = Endpoint::ok("us-west-2").failing(Failure::Status(503));
    f.domain = Endpoint::ok("amazonaws.com").failing(Failure::EmptyBody);
    f.instance_id = Endpoint::ok("i-abcd1234").failing(Failure::Oversized(100));
    f.signer_cert = Endpoint::ok("pem").failing(Failure::Redirect("http://127.0.0.1:1/x".into()));
    let m = MockImds::start(f);
    let u = m.base_url();
    assert_eq!(get(&u, "/latest/meta-data/placement/region", true).0, 503);
    let (status, _, body) = get(&u, "/latest/meta-data/services/domain", true);
    assert_eq!(status, 200);
    assert!(body.is_empty());
    let (status, _, body) = get(&u, "/latest/meta-data/instance-id", true);
    assert_eq!(status, 200);
    assert_eq!(body.len(), 100);
    let (status, text, _) = get(&u, "/latest/meta-data/managed-ssh-keys/signer-cert", true);
    assert_eq!(status, 307);
    assert!(text.contains("Location: http://127.0.0.1:1/x"));
}

#[test]
fn routes_staples_and_active_keys() {
    let mut f = Fixture::healthy();
    f.staples.insert("ABC".into(), Endpoint::ok("staple"));
    f.active_keys
        .insert("ec2-user".into(), Endpoint::ok("blob"));
    let m = MockImds::start(f);
    let u = m.base_url();
    assert_eq!(
        get(
            &u,
            "/latest/meta-data/managed-ssh-keys/signer-ocsp/ABC",
            true
        )
        .2,
        b"staple"
    );
    assert_eq!(
        get(
            &u,
            "/latest/meta-data/managed-ssh-keys/active-keys/ec2-user/",
            true
        )
        .2,
        b"blob"
    );
    assert_eq!(
        get(
            &u,
            "/latest/meta-data/managed-ssh-keys/active-keys/nobody/",
            true
        )
        .0,
        404
    );
    assert_eq!(get(&u, "/latest/meta-data/unknown", true).0, 404);
}
