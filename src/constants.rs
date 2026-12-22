// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fixed values: metadata service paths, the partition domain allowlist,
//! validation patterns, size and count caps, and timeouts.
//!
//! Byte limits apply while reading a response. Line and count limits apply
//! during parsing. Oversized input is rejected without truncation.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

// ---- Instance metadata service ---------------------------------------------

/// Address of the instance metadata service.
pub const IMDS_ADDRESS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 80);

/// `PUT` here to obtain a session token.
pub const IMDS_PATH_TOKEN: &str = "/latest/api/token";
/// Instance ID of this host.
pub const IMDS_PATH_INSTANCE_ID: &str = "/latest/meta-data/instance-id";
/// Region of this host.
pub const IMDS_PATH_REGION: &str = "/latest/meta-data/placement/region";
/// Availability zone, read only when the region endpoint returns 404.
pub const IMDS_PATH_AVAILABILITY_ZONE: &str = "/latest/meta-data/placement/availability-zone";
/// Partition service domain, for example `amazonaws.com`.
pub const IMDS_PATH_SERVICE_DOMAIN: &str = "/latest/meta-data/services/domain";
/// PEM bundle of the signer certificate chain.
pub const IMDS_PATH_SIGNER_CERT: &str = "/latest/meta-data/managed-ssh-keys/signer-cert";
/// Index of OCSP staples, one per certificate. A staple is fetched by its name,
/// the certificate's SHA-1 fingerprint.
pub const IMDS_PATH_SIGNER_OCSP: &str = "/latest/meta-data/managed-ssh-keys/signer-ocsp";
/// Active keys for a user; append the username and a trailing slash.
pub const IMDS_PATH_ACTIVE_KEYS: &str = "/latest/meta-data/managed-ssh-keys/active-keys/";

/// Request header carrying the token time-to-live on the token request.
pub const IMDS_HEADER_TOKEN_TTL: &str = "X-aws-ec2-metadata-token-ttl-seconds";
/// Request header carrying the session token on every other request.
pub const IMDS_HEADER_TOKEN: &str = "X-aws-ec2-metadata-token";

/// Token time-to-live: the same as the process timeout. The token is issued
/// after the process starts, so it outlives every request the process can
/// send.
pub const IMDS_TOKEN_TTL: Duration = PROCESS_TIMEOUT;
/// Timeout for each individual metadata request.
pub const IMDS_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the process timeout waits to open its log and write its message
/// before it exits anyway.
pub const TIMEOUT_LOG_GRACE: Duration = Duration::from_millis(100);
/// How long one run may take. The timeout then fires, and the process exits
/// 124 at most [`TIMEOUT_LOG_GRACE`] after that.
pub const PROCESS_TIMEOUT: Duration = Duration::from_secs(5);

/// Linux syslog tag. On macOS, `syslog(3)` uses the process name.
pub const LOG_TAG: &str = "ec2-instance-connect";
/// How far an OCSP response's production and update times may be in the
/// future, and its next update in the past, to allow for clock skew.
pub const OCSP_CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);
/// Length of a staple name: an uppercase hexadecimal SHA-1 fingerprint.
pub const STAPLE_NAME_LEN: usize = 40;

// ---- Response byte caps ------------------------------------------------------

/// Session token.
pub const MAX_TOKEN_BYTES: usize = 1024;
/// Instance ID.
pub const MAX_INSTANCE_ID_BYTES: usize = 64;
/// Region name.
pub const MAX_REGION_BYTES: usize = 64;
/// Service domain.
pub const MAX_SERVICE_DOMAIN_BYTES: usize = 128;
/// Signer certificate PEM bundle.
pub const MAX_SIGNER_CERT_BYTES: usize = 64 * 1024;
/// OCSP staple index.
pub const MAX_OCSP_INDEX_BYTES: usize = 4 * 1024;
/// A single base64 OCSP staple.
pub const MAX_OCSP_STAPLE_BYTES: usize = 32 * 1024;
/// The whole active-keys blob for one user.
pub const MAX_ACTIVE_KEYS_BYTES: usize = 256 * 1024;
/// Maximum bytes in a single line of the active-keys blob.
pub const MAX_LINE_BYTES: usize = 8 * 1024;
/// All response headers of one response, total.
pub const MAX_RESPONSE_HEADER_BYTES: usize = 8 * 1024;

// ---- Count caps ----------------------------------------------------------------

/// Certificates accepted in the supplied signer chain.
pub const MAX_CHAIN_CERTIFICATES: usize = 8;
/// OCSP staple index entries, and staples fetched: one per certificate in the
/// chain.
pub const MAX_OCSP_STAPLES: usize = MAX_CHAIN_CERTIFICATES;
/// Key records in one active-keys blob.
pub const MAX_KEY_RECORDS: usize = 512;
/// Header lines in one key record.
pub const MAX_RECORD_HEADER_LINES: usize = 32;
/// Response headers in one response.
pub const MAX_RESPONSE_HEADERS: usize = 32;
/// Metadata requests per invocation: seven fixed requests, one staple per
/// certificate, the availability zone when the region endpoint has none, and
/// one spare.
pub const MAX_IMDS_REQUESTS: usize = 7 + MAX_CHAIN_CERTIFICATES + 1 + 1;

// ---- Invariants between caps, checked at compile time -------------------------

const _: () = assert!(
    IMDS_TOKEN_TTL.as_secs() >= PROCESS_TIMEOUT.as_secs(),
    "token TTL must cover the process timeout so it cannot expire mid-invocation"
);
const _: () = assert!(
    IMDS_REQUEST_TIMEOUT.as_secs() < PROCESS_TIMEOUT.as_secs(),
    "a single request timeout must fit inside the process timeout"
);
const _: () = assert!(
    MAX_OCSP_STAPLES <= MAX_CHAIN_CERTIFICATES,
    "never fetch more staples than certificates"
);
const _: () = assert!(
    MAX_IMDS_REQUESTS == 17 && MAX_IMDS_REQUESTS > 7 + MAX_OCSP_STAPLES + 1,
    "request cap is seven fixed requests plus every staple and the availability zone with one slot spare"
);
const _: () = assert!(
    FINGERPRINT_LEN == FINGERPRINT_PREFIX.len() + 43,
    "a SHA256 fingerprint is the prefix plus 43 base64 characters"
);

// ---- Validation patterns -----------------------------------------------------

/// Instance ID format: `i-` followed by 8 or 17 lowercase hexadecimal digits.
pub const INSTANCE_ID_PATTERN: &str = "^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$";

/// Usernames the agent accepts.
pub const USERNAME_PATTERN: &str = r"(^[A-Za-z_][A-Za-z0-9\@\._-]{0,30}[A-Za-z0-9\$_-]?$)|(^[0-9]{1,32}[A-Za-z\@\._-][A-Za-z0-9\@\._-]*[A-Za-z0-9\$_-]?$)";
/// Minimum username length.
pub const USERNAME_MIN_LEN: usize = 1;
/// Maximum username length.
pub const USERNAME_MAX_LEN: usize = 32;

/// Required fingerprint prefix. Only SHA256 fingerprints are accepted.
pub const FINGERPRINT_PREFIX: &str = "SHA256:";
/// Exact length of a SHA256 fingerprint: the prefix plus 43 base64 characters.
pub const FINGERPRINT_LEN: usize = 50;

/// Trust store directory. Every file in it is read, following symlinks, so it
/// covers hashed per-certificate directories and directories that hold only
/// bundle files.
pub const TRUST_STORE_DIRECTORY: &str = "/etc/ssl/certs";

/// Trust store bundle on macOS: the system roots as PEM, installed with the OS
/// and owned by root.
pub const MACOS_TRUST_STORE_BUNDLE: &str = "/etc/ssl/cert.pem";

/// Trust store bundle files, in order of preference. The first that exists is
/// read as well as the directory: RHEL family, Debian family, then SUSE.
pub const TRUST_STORE_BUNDLES: [&str; 4] = [
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
    "/var/lib/ca-certificates/ca-bundle.pem",
];

/// Build the expected signer common name for a region and service domain.
pub fn signer_common_name(region: &str, domain: &str) -> String {
    format!("managed-ssh-signer.{region}.{domain}")
}

// ---- Partition service domains ---------------------------------------------

/// Service domains the agent accepts: those of the AWS partitions.
pub const SERVICE_DOMAINS: [&str; 7] = [
    "amazonaws.com",
    "amazonaws.com.cn",
    "amazonaws.eu",
    "c2s.ic.gov",
    "cloud.adc-e.uk",
    "csp.hci.ic.gov",
    "sc2s.sgov.gov",
];

/// Whether a service domain is in the allowlist. Exact, case-sensitive match.
pub fn is_allowed_service_domain(domain: &str) -> bool {
    SERVICE_DOMAINS.binary_search(&domain).is_ok()
}

// ---- Platform signal paths (Linux) -------------------------------------------

/// Hypervisor UUID. Begins with `ec2` on an EC2 instance.
pub const LINUX_HYPERVISOR_UUID_PATH: &str = "/sys/hypervisor/uuid";
/// DMI board asset tag. Equals the instance ID on Nitro instances.
pub const LINUX_BOARD_ASSET_TAG_PATH: &str = "/sys/devices/virtual/dmi/id/board_asset_tag";
/// Expected prefix of the hypervisor UUID.
pub const EC2_HYPERVISOR_UUID_PREFIX: &str = "ec2";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_domains_are_sorted_and_unique() {
        let mut sorted = SERVICE_DOMAINS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, SERVICE_DOMAINS.to_vec());
    }

    // One test per allowlist entry, so that a removed or misspelled domain names
    // itself in the failure.
    #[test]
    fn allows_aws_and_govcloud() {
        assert!(is_allowed_service_domain("amazonaws.com"));
    }
    #[test]
    fn allows_china() {
        assert!(is_allowed_service_domain("amazonaws.com.cn"));
    }
    #[test]
    fn allows_iso() {
        assert!(is_allowed_service_domain("c2s.ic.gov"));
    }
    #[test]
    fn allows_iso_b() {
        assert!(is_allowed_service_domain("sc2s.sgov.gov"));
    }
    #[test]
    fn allows_iso_e() {
        assert!(is_allowed_service_domain("cloud.adc-e.uk"));
    }
    #[test]
    fn allows_iso_f() {
        assert!(is_allowed_service_domain("csp.hci.ic.gov"));
    }
    #[test]
    fn allows_eusc() {
        assert!(is_allowed_service_domain("amazonaws.eu"));
    }

    #[test]
    fn rejects_near_misses() {
        for domain in [
            "",
            "amazonaws.com.",
            ".amazonaws.com",
            "AMAZONAWS.COM",
            "amazonaws.co",
            "evil.amazonaws.com",
            "amazonaws.com.evil",
            "amazon.com",
        ] {
            assert!(
                !is_allowed_service_domain(domain),
                "{domain:?} must be rejected"
            );
        }
    }

    #[test]
    fn signer_common_name_is_built_from_region_and_domain() {
        assert_eq!(
            signer_common_name("us-west-2", "amazonaws.com"),
            "managed-ssh-signer.us-west-2.amazonaws.com"
        );
        assert_eq!(
            signer_common_name("us-isob-east-1", "sc2s.sgov.gov"),
            "managed-ssh-signer.us-isob-east-1.sc2s.sgov.gov"
        );
    }

    #[test]
    fn active_keys_path_ends_with_slash_for_username_append() {
        assert!(IMDS_PATH_ACTIVE_KEYS.ends_with('/'));
    }
}
