// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Instance metadata service access: token acquisition, requests, and
//! response limit enforcement.
//!
//! The session token is a credential, so the client:
//!
//! - connects only to a literal IP address, so no name is ever resolved;
//! - ignores proxy environment variables, and follows no redirects;
//! - never retries, and refuses compressed replies;
//! - caps headers, bodies and the number of requests;
//! - gives each request at most 3 seconds, and sends none after the process
//!   timeout.

use std::net::SocketAddrV4;
use std::time::Instant;

use ureq::Agent;
use zeroize::Zeroizing;

use crate::constants::{
    IMDS_ADDRESS, IMDS_HEADER_TOKEN, IMDS_HEADER_TOKEN_TTL, IMDS_PATH_ACTIVE_KEYS,
    IMDS_PATH_AVAILABILITY_ZONE, IMDS_PATH_INSTANCE_ID, IMDS_PATH_REGION, IMDS_PATH_SERVICE_DOMAIN,
    IMDS_PATH_SIGNER_CERT, IMDS_PATH_SIGNER_OCSP, IMDS_PATH_TOKEN, IMDS_REQUEST_TIMEOUT,
    IMDS_TOKEN_TTL, MAX_ACTIVE_KEYS_BYTES, MAX_IMDS_REQUESTS, MAX_INSTANCE_ID_BYTES,
    MAX_OCSP_INDEX_BYTES, MAX_OCSP_STAPLE_BYTES, MAX_REGION_BYTES, MAX_RESPONSE_HEADER_BYTES,
    MAX_RESPONSE_HEADERS, MAX_SERVICE_DOMAIN_BYTES, MAX_SIGNER_CERT_BYTES, MAX_TOKEN_BYTES,
};
use crate::error::{Error, Result};
use crate::ocsp::StapleName;
use crate::validation::{parse_domain, parse_instance_id, parse_region, region_from_zone};

/// A response's status and, for a 200 reply, its body.
#[derive(Debug)]
struct Reply {
    status: u16,
    body: Vec<u8>,
}

/// Why a request produced no usable reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The process timeout passed.
    ProcessTimedOut,
    /// A byte or count cap was exceeded.
    Limit(&'static str),
    /// Anything else: connection, request timeout, redirect, encoding.
    Request(&'static str),
}

/// Client for the instance metadata service.
pub struct ImdsClient {
    agent: Agent,
    base_url: String,
    deadline: Instant,
    token: Option<Zeroizing<String>>,
    requests: usize,
}

impl ImdsClient {
    /// A client for the real metadata service, bounded by `deadline`.
    pub fn new(deadline: Instant) -> Self {
        Self::with_address(IMDS_ADDRESS, deadline)
    }

    /// A client for the metadata service at `address`. Production code uses
    /// [`ImdsClient::new`]; tests point this at a local mock. Taking a socket
    /// address rather than a URL or host name means no name is ever resolved.
    pub fn with_address(address: SocketAddrV4, deadline: Instant) -> Self {
        let agent: Agent = Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
            .user_agent(concat!("ec2-instance-connect/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            agent,
            base_url: format!("http://{address}"),
            deadline,
            token: None,
            requests: 0,
        }
    }

    /// Fail with [`Error::ProcessTimedOut`] if the deadline has passed. The
    /// pipeline calls this between stages, so a run past its timeout stops
    /// without starting more work.
    pub fn check_deadline(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            Err(Error::ProcessTimedOut)
        } else {
            Ok(())
        }
    }

    /// Number of requests sent so far.
    pub fn requests_made(&self) -> usize {
        self.requests
    }

    /// Acquire a session token. Every later request carries it.
    pub fn acquire_token(&mut self) -> Result<()> {
        let ttl = IMDS_TOKEN_TTL.as_secs().to_string();
        let reply = self
            .send("PUT", IMDS_PATH_TOKEN, MAX_TOKEN_BYTES, Some(&ttl))
            .map_err(|failure| match failure {
                Failure::Request(_) => Error::ImdsUnreachable,
                other => request_error(other, IMDS_PATH_TOKEN),
            })?;
        if reply.status != 200 {
            return Err(Error::ImdsUnreachable);
        }
        let bytes = Zeroizing::new(reply.body);
        let token = std::str::from_utf8(&bytes).map_err(|_| Error::ImdsUnreachable)?;
        if token.is_empty() {
            return Err(Error::ImdsEmptyToken);
        }
        if !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::ImdsUnreachable);
        }
        self.token = Some(Zeroizing::new(token.to_owned()));
        Ok(())
    }

    /// Fetch and validate the instance ID.
    pub fn instance_id(&mut self) -> Result<String> {
        let reply = self.get_ok(IMDS_PATH_INSTANCE_ID, MAX_INSTANCE_ID_BYTES)?;
        parse_instance_id(&text(&reply.body))
    }

    /// Fetch the active-keys blob for `username`, which must already be
    /// validated. A 404 is not an error of the agent: it is how both "no keys
    /// published" and "no such user" appear.
    pub fn active_keys(&mut self, username: &str) -> Result<Vec<u8>> {
        let path = format!("{IMDS_PATH_ACTIVE_KEYS}{username}/");
        let reply = self
            .send("GET", &path, MAX_ACTIVE_KEYS_BYTES, None)
            .map_err(|f| request_error(f, IMDS_PATH_ACTIVE_KEYS))?;
        if reply.status != 200 {
            return Err(Error::ActiveKeysUnavailable {
                status: reply.status,
            });
        }
        Ok(reply.body)
    }

    /// Fetch the region. An instance launched before the region endpoint
    /// existed has none, so on a 404 the region comes from the availability
    /// zone instead.
    pub fn region(&mut self) -> Result<String> {
        let reply = self
            .send("GET", IMDS_PATH_REGION, MAX_REGION_BYTES, None)
            .map_err(|f| request_error(f, IMDS_PATH_REGION))?;
        match reply.status {
            200 => parse_region(&text(&reply.body)),
            404 => {
                let zone = self.get_ok(IMDS_PATH_AVAILABILITY_ZONE, MAX_REGION_BYTES)?;
                region_from_zone(&text(&zone.body))
            }
            _ => Err(Error::ImdsRequestFailed {
                path: IMDS_PATH_REGION,
                reason: "unexpected status",
            }),
        }
    }

    /// Fetch the service domain and require it to be a recognised partition.
    pub fn domain(&mut self) -> Result<String> {
        let reply = self.get_ok(IMDS_PATH_SERVICE_DOMAIN, MAX_SERVICE_DOMAIN_BYTES)?;
        parse_domain(&text(&reply.body))
    }

    /// Fetch the signer certificate chain, as PEM.
    pub fn signer_chain(&mut self) -> Result<Vec<u8>> {
        Ok(self
            .get_ok(IMDS_PATH_SIGNER_CERT, MAX_SIGNER_CERT_BYTES)?
            .body)
    }

    /// Fetch the OCSP staple index.
    pub fn ocsp_index(&mut self) -> Result<Vec<u8>> {
        Ok(self
            .get_ok(IMDS_PATH_SIGNER_OCSP, MAX_OCSP_INDEX_BYTES)?
            .body)
    }

    /// Fetch one OCSP staple, base64-encoded as the service publishes it.
    pub fn staple(&mut self, name: &StapleName) -> Result<Vec<u8>> {
        let path = format!("{IMDS_PATH_SIGNER_OCSP}/{}", name.as_str());
        Ok(self
            .get_ok_at(&path, IMDS_PATH_SIGNER_OCSP, MAX_OCSP_STAPLE_BYTES)?
            .body)
    }

    /// GET `path` and require status 200.
    fn get_ok(&mut self, path: &'static str, cap: usize) -> Result<Reply> {
        self.get_ok_at(path, path, cap)
    }

    /// GET `path` and require status 200, reporting failures against `label`.
    fn get_ok_at(&mut self, path: &str, label: &'static str, cap: usize) -> Result<Reply> {
        let reply = self
            .send("GET", path, cap, None)
            .map_err(|f| request_error(f, label))?;
        if reply.status != 200 {
            return Err(Error::ImdsRequestFailed {
                path: label,
                reason: "unexpected status",
            });
        }
        Ok(reply)
    }

    /// Send one request. Read the body of a 200 reply within its cap; any other
    /// reply returns its status with an empty body.
    fn send(
        &mut self,
        method: &str,
        path: &str,
        body_cap: usize,
        token_ttl: Option<&str>,
    ) -> std::result::Result<Reply, Failure> {
        if self.requests >= MAX_IMDS_REQUESTS {
            return Err(Failure::Limit("too many requests"));
        }
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(Failure::ProcessTimedOut)?;
        let timeout = remaining.min(IMDS_REQUEST_TIMEOUT);
        self.requests += 1;

        let url = format!("{}{path}", self.base_url);
        let result = if method == "PUT" {
            let request = self
                .agent
                .put(&url)
                .header(IMDS_HEADER_TOKEN_TTL, token_ttl.unwrap_or_default());
            request
                .config()
                .timeout_global(Some(timeout))
                .build()
                .send_empty()
        } else {
            let mut request = self.agent.get(&url);
            if let Some(token) = &self.token {
                request = request.header(IMDS_HEADER_TOKEN, token.as_str());
            }
            request
                .config()
                .timeout_global(Some(timeout))
                .build()
                .call()
        };

        let mut response = result.map_err(|e| self.classify(&e))?;

        // The client is configured to follow no redirects; a 3xx reply is a
        // failure in its own right, whatever the library does with it.
        if response.status().is_redirection() {
            return Err(Failure::Request("redirect not followed"));
        }

        if response.headers().len() > MAX_RESPONSE_HEADERS {
            return Err(Failure::Limit("too many response headers"));
        }
        if let Some(encoding) = response.headers().get("content-encoding")
            && !encoding.as_bytes().eq_ignore_ascii_case(b"identity")
        {
            return Err(Failure::Request("content encoding not accepted"));
        }

        let status = response.status().as_u16();
        if status != 200 {
            return Ok(Reply {
                status,
                body: Vec::new(),
            });
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(body_cap as u64)
            .read_to_vec()
            .map_err(|e| self.classify(&e))?;
        Ok(Reply { status, body })
    }

    fn classify(&self, error: &ureq::Error) -> Failure {
        match error {
            ureq::Error::BodyExceedsLimit(_) => Failure::Limit("response too large"),
            ureq::Error::LargeResponseHeader(..) => Failure::Limit("response headers too large"),
            ureq::Error::TooManyRedirects => Failure::Request("redirect not followed"),
            ureq::Error::Timeout(_) if Instant::now() >= self.deadline => Failure::ProcessTimedOut,
            ureq::Error::Timeout(_) => Failure::Request("timed out"),
            _ => Failure::Request("request failed"),
        }
    }
}

fn request_error(failure: Failure, path: &'static str) -> Error {
    match failure {
        Failure::ProcessTimedOut => Error::ProcessTimedOut,
        Failure::Limit(limit) => Error::ResponseLimitExceeded { limit },
        Failure::Request(reason) => Error::ImdsRequestFailed { path, reason },
    }
}

/// Response bodies from the metadata service are text. Invalid UTF-8 is
/// replaced rather than rejected here; each parser then rejects what it
/// cannot accept.
fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}
