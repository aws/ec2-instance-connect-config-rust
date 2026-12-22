// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Proxy environment variables must be ignored: a client honouring them would
//! send the metadata token to whatever address the variable names.
//!
//! The test re-runs this executable as a child, selects `child_reads_metadata`
//! by name, and sets the variables only there. The child reads the metadata
//! service at the address in `CHILD_VAR`. `child_reads_metadata` does nothing
//! when that variable is absent, so it passes as a no-op in a normal run.

mod common;

use std::net::SocketAddrV4;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::mock_imds::{Endpoint, Fixture, MockImds};
use ec2_instance_connect::constants::PROCESS_TIMEOUT;
use ec2_instance_connect::imds::ImdsClient;

const CHILD_VAR: &str = "EIC_PROXY_TEST_IMDS";
/// How long the test waits for its child before it kills it and fails.
const CHILD_LIMIT: Duration = Duration::from_secs(10);

const PROXY_VARIABLES: [&str; 8] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

#[test]
fn proxy_environment_variables_are_ignored() {
    let proxy = MockImds::start(Fixture::default());
    let proxy_url = format!("http://{}", proxy.address());
    let mut fixture = Fixture::healthy();
    fixture
        .active_keys
        .insert("ec2-user".into(), Endpoint::ok("blob"));
    let imds = MockImds::start(fixture);

    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "child_reads_metadata",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_VAR, imds.address().to_string())
        .stdout(Stdio::null());
    for name in PROXY_VARIABLES {
        let value = if name.eq_ignore_ascii_case("no_proxy") {
            "none"
        } else {
            proxy_url.as_str()
        };
        command.env(name, value);
    }
    let mut child = command.spawn().unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > CHILD_LIMIT {
            let _ = child.kill();
            panic!("child_reads_metadata still running after {CHILD_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    assert!(status.success(), "child_reads_metadata failed: {status}");
    assert!(
        proxy.requests().is_empty(),
        "proxy was contacted: {:?}",
        proxy.requests()
    );
    assert_eq!(imds.requests().len(), 5);
}

#[test]
fn child_reads_metadata() {
    let Some(address) = std::env::var_os(CHILD_VAR) else {
        return;
    };
    let address: SocketAddrV4 = address.to_str().unwrap().parse().unwrap();
    let mut client = ImdsClient::with_address(address, Instant::now() + PROCESS_TIMEOUT);
    client.acquire_token().unwrap();
    client.instance_id().unwrap();
    client.active_keys("ec2-user").unwrap();
    client.region().unwrap();
    client.domain().unwrap();
}
