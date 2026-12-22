// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! A minimal instance metadata service for tests.
//!
//! Serves every endpoint the agent uses from a declarative [`Fixture`], on a
//! loopback port chosen by the OS. Each endpoint can be given a failure mode:
//! a non-200 status, an empty or oversized body, a redirect, a delay, too many
//! or too large headers, a content encoding, a chunked body, or a dropped
//! connection.
//!
//! This is hand-written rather than taken from a mocking crate on purpose: the
//! crates that do this pull in an async runtime and dozens of transitive
//! dependencies, and GitHub reports advisories in transitive test dependencies
//! as if they were runtime dependencies.
//!
//! Tests point the agent at this server by its address.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// How an endpoint should misbehave, if at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Return this HTTP status with an empty body.
    Status(u16),
    /// Return this HTTP status with a body of this many `x` bytes.
    StatusWithBody(u16, usize),
    /// Return 200 with an empty body.
    EmptyBody,
    /// Return 200 with a body of this many `x` bytes.
    Oversized(usize),
    /// Return a 307 redirect to this location.
    Redirect(String),
    /// Wait this long before answering normally.
    Delay(Duration),
    /// Answer normally with this many extra headers.
    ManyHeaders(usize),
    /// Answer normally with one extra header of this many bytes.
    LargeHeader(usize),
    /// Answer normally with this `Content-Encoding` header.
    ContentEncoding(String),
    /// Answer with a chunked body of [`letters`] this long, in 16-byte chunks.
    Chunked(usize),
    /// Close the connection without answering.
    Drop,
}

/// One endpoint's configured response.
#[derive(Debug, Clone, Default)]
pub struct Endpoint {
    /// Body returned on success.
    pub body: Vec<u8>,
    /// Failure to inject, if any.
    pub failure: Option<Failure>,
}

impl Endpoint {
    /// A healthy endpoint returning `body`.
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            body: body.into(),
            failure: None,
        }
    }
    /// The same endpoint with a failure injected.
    pub fn failing(mut self, failure: Failure) -> Self {
        self.failure = Some(failure);
        self
    }
}

/// Everything the mock serves. Paths are relative, without the host.
#[derive(Debug, Clone, Default)]
pub struct Fixture {
    /// Token returned by `PUT /latest/api/token`.
    pub token: Endpoint,
    /// `/latest/meta-data/instance-id`
    pub instance_id: Endpoint,
    /// `/latest/meta-data/placement/region`
    pub region: Endpoint,
    /// `/latest/meta-data/services/domain`
    pub domain: Endpoint,
    /// `/latest/meta-data/managed-ssh-keys/signer-cert`
    pub signer_cert: Endpoint,
    /// `/latest/meta-data/managed-ssh-keys/signer-ocsp` index body.
    pub ocsp_index: Endpoint,
    /// Individual staples by fingerprint, served under `signer-ocsp/<fp>`.
    pub staples: HashMap<String, Endpoint>,
    /// Active keys by username, served under `active-keys/<user>/`.
    pub active_keys: HashMap<String, Endpoint>,
    /// `/latest/meta-data/placement/availability-zone`, read only when the
    /// region endpoint answers 404.
    pub availability_zone: Endpoint,
}

impl Fixture {
    /// A fixture with plausible healthy values for every scalar endpoint.
    pub fn healthy() -> Self {
        Self {
            // 1 KB, apart from the agent's cap, so a lower cap fails the tests.
            token: Endpoint::ok("t".repeat(1024)),
            instance_id: Endpoint::ok("i-abcd1234"),
            region: Endpoint::ok("us-west-2"),
            domain: Endpoint::ok("amazonaws.com"),
            availability_zone: Endpoint::ok("us-west-2a"),
            ..Default::default()
        }
    }
}

/// One request the mock received, for assertions about agent behaviour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Whether the request carried a metadata token header.
    pub had_token: bool,
    /// The metadata token the request carried, if any.
    pub token: Option<String>,
    /// Value of the token time-to-live header, if present.
    pub ttl: Option<String>,
}

/// A running mock server. Stops when dropped.
pub struct MockImds {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Recorded>>>,
    shutdown: Arc<Mutex<bool>>,
}

impl MockImds {
    /// Start serving `fixture` on a loopback port.
    pub fn start(fixture: Fixture) -> Self {
        Self::start_on(
            fixture,
            TcpListener::bind("127.0.0.1:0").expect("bind loopback"),
        )
    }

    /// Start serving `fixture` on `listener`.
    pub fn start_on(fixture: Fixture, listener: TcpListener) -> Self {
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(Mutex::new(false));
        let fixture = Arc::new(fixture);

        let (reqs, stop) = (Arc::clone(&requests), Arc::clone(&shutdown));
        thread::spawn(move || {
            loop {
                if *stop.lock().unwrap() {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let fixture = Arc::clone(&fixture);
                        let reqs = Arc::clone(&reqs);
                        thread::spawn(move || handle(stream, &fixture, &reqs));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        });

        Self {
            addr,
            requests,
            shutdown,
        }
    }

    /// Base URL to hand to the agent, for example `http://127.0.0.1:41234`.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Socket address of the mock, for [`ImdsClient::with_address`].
    ///
    /// [`ImdsClient::with_address`]: ec2_instance_connect::imds::ImdsClient::with_address
    pub fn address(&self) -> SocketAddrV4 {
        match self.addr {
            SocketAddr::V4(a) => a,
            SocketAddr::V6(_) => unreachable!("bound to 127.0.0.1"),
        }
    }

    /// Every request received so far, in order.
    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }

    /// Paths of every request received so far, in order.
    pub fn paths(&self) -> Vec<String> {
        self.requests().into_iter().map(|r| r.path).collect()
    }
}

impl Drop for MockImds {
    fn drop(&mut self) {
        *self.shutdown.lock().unwrap() = true;
    }
}

fn handle(mut stream: TcpStream, fixture: &Fixture, requests: &Mutex<Vec<Recorded>>) {
    // The listener is non-blocking. On macOS and the BSDs an accepted socket
    // inherits that, so reads would fail at once instead of waiting.
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();

    let mut had_token = false;
    let mut token = None;
    let mut ttl = None;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line == "\r\n" || line == "\n" || line.is_empty()
        {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("x-aws-ec2-metadata-token:") {
            had_token = true;
            token = line.split_once(':').map(|(_, v)| v.trim().to_owned());
        }
        if lower.starts_with("x-aws-ec2-metadata-token-ttl-seconds:") {
            ttl = line.split_once(':').map(|(_, v)| v.trim().to_owned());
        }
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    if content_length > 0 {
        let mut body = vec![0; content_length];
        let _ = reader.read_exact(&mut body);
    }

    requests.lock().unwrap().push(Recorded {
        method: method.clone(),
        path: path.clone(),
        had_token,
        token,
        ttl,
    });

    let endpoint = route(fixture, &method, &path);
    let response = match endpoint {
        None => http(404, b""),
        Some(ep) => match &ep.failure {
            None => http(200, &ep.body),
            Some(Failure::Status(code)) => http(*code, b""),
            Some(Failure::StatusWithBody(code, n)) => http(*code, &vec![b'x'; *n]),
            Some(Failure::EmptyBody) => http(200, b""),
            Some(Failure::Oversized(n)) => http(200, &vec![b'x'; *n]),
            Some(Failure::Redirect(to)) => {
                format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .into_bytes()
            }
            Some(Failure::Delay(d)) => {
                thread::sleep(*d);
                http(200, &ep.body)
            }
            Some(Failure::ManyHeaders(n)) => {
                let extra: String = (0..*n).map(|i| format!("X-Extra-{i}: v\r\n")).collect();
                http_with(200, &extra, &ep.body)
            }
            Some(Failure::LargeHeader(n)) => {
                http_with(200, &format!("X-Large: {}\r\n", "v".repeat(*n)), &ep.body)
            }
            Some(Failure::ContentEncoding(e)) => {
                http_with(200, &format!("Content-Encoding: {e}\r\n"), &ep.body)
            }
            Some(Failure::Chunked(n)) => chunked(*n),
            Some(Failure::Drop) => return,
        },
    };
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn route<'a>(fixture: &'a Fixture, method: &str, path: &str) -> Option<&'a Endpoint> {
    const PREFIX: &str = "/latest/meta-data/";
    if method == "PUT" && path == "/latest/api/token" {
        return Some(&fixture.token);
    }
    if method != "GET" {
        return None;
    }
    let rest = path.strip_prefix(PREFIX)?;
    match rest {
        "instance-id" => Some(&fixture.instance_id),
        "placement/region" => Some(&fixture.region),
        "placement/availability-zone" => Some(&fixture.availability_zone),
        "services/domain" => Some(&fixture.domain),
        "managed-ssh-keys/signer-cert" => Some(&fixture.signer_cert),
        "managed-ssh-keys/signer-ocsp" => Some(&fixture.ocsp_index),
        _ => {
            if let Some(fp) = rest.strip_prefix("managed-ssh-keys/signer-ocsp/") {
                return fixture.staples.get(fp);
            }
            if let Some(user) = rest
                .strip_prefix("managed-ssh-keys/active-keys/")
                .and_then(|u| u.strip_suffix('/'))
            {
                return fixture.active_keys.get(user);
            }
            None
        }
    }
}

/// `n` bytes of the lowercase alphabet, repeated.
pub fn letters(n: usize) -> Vec<u8> {
    (b'a'..=b'z').cycle().take(n).collect()
}

fn chunked(n: usize) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in letters(n).chunks(16) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn http(status: u16, body: &[u8]) -> Vec<u8> {
    http_with(status, "", body)
}

fn http_with(status: u16, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
