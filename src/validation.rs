// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Argument, instance, region and domain validation, and sanitisation.
//!
//! The agent does not look the user up; `sshd` has already resolved the account.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use regex_lite::Regex;

use crate::constants::{
    EC2_HYPERVISOR_UUID_PREFIX, FINGERPRINT_LEN, FINGERPRINT_PREFIX, INSTANCE_ID_PATTERN,
    LINUX_BOARD_ASSET_TAG_PATH, LINUX_HYPERVISOR_UUID_PATH, MAX_INSTANCE_ID_BYTES,
    USERNAME_MAX_LEN, USERNAME_MIN_LEN, USERNAME_PATTERN, is_allowed_service_domain,
};
use crate::error::{Error, Result};

/// The command-line flag that routes diagnostics to stderr.
pub const VERBOSE_FLAG: &str = "-verbose";

static USERNAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(USERNAME_PATTERN).expect("username pattern compiles"));
static INSTANCE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(INSTANCE_ID_PATTERN).expect("instance ID pattern compiles"));

/// Validated command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Whether `-verbose` was given.
    pub verbose: bool,
    /// The login name `sshd` passed as `%u`.
    pub username: String,
    /// The SHA256 key fingerprint `sshd` passed as `%f`.
    pub fingerprint: String,
}

/// Whether the arguments ask for verbose mode. Read before full parsing, so
/// that argument errors are logged to the right place.
pub fn verbose_requested(args: &[OsString]) -> bool {
    args.first().is_some_and(|a| a == VERBOSE_FLAG)
}

/// Parse and validate the arguments after the program name.
///
/// Grammar: `[-verbose] <username> <fingerprint>`. The flag is recognised
/// only in first position; exactly two positional arguments must follow.
pub fn parse_args<I>(args: I) -> Result<Args>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().collect();
    let verbose = verbose_requested(&args);
    if verbose {
        args.remove(0);
    }

    let [username, fingerprint] =
        <[OsString; 2]>::try_from(args).map_err(|_| Error::ArgumentCount)?;

    if username.is_empty() {
        return Err(Error::EmptyUsername);
    }
    let username = username.into_string().map_err(|_| Error::InvalidUsername)?;
    validate_username(&username)?;

    let fingerprint = fingerprint
        .into_string()
        .map_err(|_| Error::InvalidFingerprint)?;
    validate_fingerprint(&fingerprint)?;

    Ok(Args {
        verbose,
        username,
        fingerprint,
    })
}

/// Validate a username: 1 to 32 characters, not `.` or `..`, not entirely
/// numeric, and matching the username pattern.
pub fn validate_username(username: &str) -> Result<()> {
    let len = username.len();
    let acceptable = (USERNAME_MIN_LEN..=USERNAME_MAX_LEN).contains(&len)
        && username != "."
        && username != ".."
        && !username.bytes().all(|b| b.is_ascii_digit())
        && USERNAME_RE.is_match(username);
    if acceptable {
        Ok(())
    } else {
        Err(Error::InvalidUsername)
    }
}

/// Validate a key fingerprint. Only the SHA256 form is accepted: the
/// `SHA256:` prefix followed by the unpadded base64 of a 32-byte digest, 43
/// characters. MD5 fingerprints are 51 characters, so the length alone tells
/// the two forms apart.
pub fn validate_fingerprint(fingerprint: &str) -> Result<()> {
    match fingerprint.strip_prefix(FINGERPRINT_PREFIX) {
        Some(hash)
            if fingerprint.len() == FINGERPRINT_LEN
                && STANDARD_NO_PAD
                    .decode(hash)
                    .is_ok_and(|digest| digest.len() == 32) =>
        {
            Ok(())
        }
        _ => Err(Error::InvalidFingerprint),
    }
}

/// Extract and validate the instance ID from the metadata response: the first
/// line, with trailing whitespace removed.
pub fn parse_instance_id(body: &str) -> Result<String> {
    let first = body.lines().next().unwrap_or("").trim_end();
    if INSTANCE_ID_RE.is_match(first) {
        Ok(first.to_owned())
    } else {
        Err(Error::InvalidInstanceId)
    }
}

/// Extract the region from the metadata response, without trailing whitespace.
pub fn parse_region(body: &str) -> Result<String> {
    let region = body.trim_end();
    if region.is_empty() || sanitize_for_log(region).is_none() {
        return Err(Error::InvalidRegion);
    }
    Ok(region.to_owned())
}

/// Derive the region from an availability zone, such as `us-west-2a`, or a
/// Local Zone, such as `us-west-2-lax-1a`.
pub fn region_from_zone(body: &str) -> Result<String> {
    fn word(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase())
    }
    fn number(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    /// Digits then one letter, such as `2a`: returns the digits.
    fn numbered(s: &str) -> Option<&str> {
        let (digits, letter) = s.split_at(s.bytes().take_while(u8::is_ascii_digit).count());
        (number(digits) && letter.len() == 1 && word(letter)).then_some(digits)
    }
    let zone = body.trim_end();
    let parts: Vec<&str> = zone.split('-').collect();
    for words in [2, 3] {
        if parts.len() < words + 1 || !parts[..words].iter().all(|p| word(p)) {
            continue;
        }
        let digits = match &parts[words..] {
            [last] => numbered(last),
            [digits, location, last]
                if number(digits) && word(location) && numbered(last).is_some() =>
            {
                Some(*digits)
            }
            _ => None,
        };
        if let Some(digits) = digits {
            return Ok(format!("{}-{digits}", parts[..words].join("-")));
        }
    }
    Err(Error::InvalidRegion)
}

/// Extract the service domain from the metadata response and require it to
/// be one of the partition domains the agent recognises.
pub fn parse_domain(body: &str) -> Result<String> {
    let domain = body.trim_end();
    if is_allowed_service_domain(domain) {
        Ok(domain.to_owned())
    } else {
        Err(Error::InvalidDomain)
    }
}

/// What the local platform says about whether this host is an EC2 instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceSignal {
    /// The platform confirms this host is an EC2 instance.
    Confirmed,
    /// The platform shows this host is not an EC2 instance.
    NotAnInstance,
    /// The platform offers no local signal either way.
    NoLocalSignal,
}

/// A source of local evidence that the host is an EC2 instance.
pub trait PlatformSignal {
    /// Check the local evidence for `instance_id`.
    fn check(&self, instance_id: &str) -> InstanceSignal;
}

/// Linux: the hypervisor UUID must start with `ec2`. When there is no UUID
/// file, the DMI board asset tag must equal the instance ID.
#[derive(Debug, Clone)]
pub struct LinuxSignal {
    root: PathBuf,
}

impl LinuxSignal {
    /// Read the identity files from the real filesystem.
    pub fn new() -> Self {
        Self::with_root("/")
    }

    /// Read the identity files under `root` instead of `/`. Used by tests.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }
}

impl Default for LinuxSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformSignal for LinuxSignal {
    fn check(&self, instance_id: &str) -> InstanceSignal {
        let uuid = self.path(LINUX_HYPERVISOR_UUID_PATH);
        if uuid.exists() {
            return match read_small(&uuid) {
                Some(bytes) if bytes.starts_with(EC2_HYPERVISOR_UUID_PREFIX.as_bytes()) => {
                    InstanceSignal::Confirmed
                }
                _ => InstanceSignal::NotAnInstance,
            };
        }
        let tag = self.path(LINUX_BOARD_ASSET_TAG_PATH);
        if tag.exists() {
            return match read_small(&tag) {
                Some(bytes)
                    if bytes.strip_suffix(b"\n").unwrap_or(&bytes) == instance_id.as_bytes() =>
                {
                    InstanceSignal::Confirmed
                }
                _ => InstanceSignal::NotAnInstance,
            };
        }
        InstanceSignal::NotAnInstance
    }
}

/// macOS exposes neither a hypervisor UUID nor a DMI asset tag, so there is no
/// local signal to read. This is a deliberate omission, not a skipped check:
/// on macOS the authorisation boundary is the signer certificate chain, its
/// OCSP staples and the key record signature.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLocalSignal;

impl PlatformSignal for NoLocalSignal {
    fn check(&self, _instance_id: &str) -> InstanceSignal {
        InstanceSignal::NoLocalSignal
    }
}

/// The platform signal for the operating system this binary was built for.
pub fn platform_signal() -> Box<dyn PlatformSignal> {
    if cfg!(target_os = "linux") {
        Box::new(LinuxSignal::new())
    } else {
        Box::new(NoLocalSignal)
    }
}

/// Require the platform not to contradict `instance_id`.
pub fn confirm_instance(signal: &dyn PlatformSignal, instance_id: &str) -> Result<()> {
    match signal.check(instance_id) {
        InstanceSignal::Confirmed | InstanceSignal::NoLocalSignal => Ok(()),
        InstanceSignal::NotAnInstance => Err(Error::NotAnInstance),
    }
}

/// Read at most the instance ID cap from `path`, or `None` on any error or if
/// the file is larger than that.
fn read_small(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_INSTANCE_ID_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_INSTANCE_ID_BYTES).then_some(bytes)
}

/// Return `value` if it is safe to write to a log, or `None` if it contains a
/// NUL byte, any other control character, or a terminal escape sequence.
///
/// Control characters cover the C0 range, DEL, and the C1 range, which
/// includes the 8-bit escape introducers some terminals honour.
pub fn sanitize_for_log(value: &str) -> Option<&str> {
    if value.chars().any(char::is_control) {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_region_is_derived_from_a_zone_or_local_zone() {
        for (zone, region) in [
            ("us-west-2a", "us-west-2"),
            ("us-gov-west-1b", "us-gov-west-1"),
            ("cn-north-1a", "cn-north-1"),
            ("eusc-de-east-1a", "eusc-de-east-1"),
            ("ap-southeast-12c", "ap-southeast-12"),
            ("us-west-2-lax-1a", "us-west-2"),
            ("us-west-2a\n", "us-west-2"),
        ] {
            assert_eq!(region_from_zone(zone), Ok(region.to_owned()), "{zone}");
        }
        for zone in [
            "",
            "us-west-2",
            "US-WEST-2A",
            "us-west-2a-",
            "a-b-c-d-1a",
            "us-west-2a b",
            "us-east-1-wl1-bos-wlz-1",
            "us-west-2-lax-1",
            "us-west-2ab",
            "us-west-2-lax-1ab",
        ] {
            assert_eq!(
                region_from_zone(zone),
                Err(Error::InvalidRegion),
                "{zone:?}"
            );
        }
    }

    const FP: &str = "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8";
    const MD5_FP: &str = "MD5:78:cc:45:46:0f:88:73:17:f7:0d:f4:93:7d:33:f8:2e";

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    // ---- Argument count and grammar -----------------------------------------

    #[test]
    fn two_positionals_parse() {
        let a = parse_args(args(&["ec2-user", FP])).unwrap();
        assert_eq!(a.username, "ec2-user");
        assert_eq!(a.fingerprint, FP);
        assert!(!a.verbose);
    }

    #[test]
    fn verbose_flag_is_recognised_first() {
        let a = parse_args(args(&["-verbose", "ec2-user", FP])).unwrap();
        assert!(a.verbose);
        assert_eq!(a.username, "ec2-user");
    }

    #[test]
    fn verbose_flag_elsewhere_is_a_positional() {
        assert_eq!(
            parse_args(args(&["ec2-user", FP, "-verbose"])),
            Err(Error::ArgumentCount)
        );
    }

    #[test]
    fn no_positionals_is_an_argument_count_error() {
        let e = parse_args(args(&[])).unwrap_err();
        assert_eq!(e, Error::ArgumentCount);
        assert_eq!(e.exit_code(), 1);
        assert!(e.log_message().unwrap().contains("insufficient args"));
    }

    #[test]
    fn one_positional_is_an_argument_count_error() {
        assert_eq!(parse_args(args(&["ec2-user"])), Err(Error::ArgumentCount));
        assert_eq!(
            parse_args(args(&["-verbose", "ec2-user"])),
            Err(Error::ArgumentCount)
        );
    }

    #[test]
    fn three_positionals_is_an_argument_count_error() {
        assert_eq!(
            parse_args(args(&["a", FP, "extra"])),
            Err(Error::ArgumentCount)
        );
    }

    #[test]
    fn empty_username_is_logged_as_a_login_without_a_user() {
        let e = parse_args(args(&["", FP])).unwrap_err();
        assert_eq!(e, Error::EmptyUsername);
        assert_eq!(e.exit_code(), 1);
        assert!(e.log_message().unwrap().contains("without a user"));
    }

    // ---- Username --------------------------------------------------------------

    #[test]
    fn accepts_ordinary_usernames() {
        for u in [
            "ec2-user",
            "ubuntu",
            "_svc",
            "a",
            "user.name",
            "u@d",
            "1abc",
            "name$",
        ] {
            assert_eq!(validate_username(u), Ok(()), "{u:?}");
        }
    }

    #[test]
    fn accepts_32_and_rejects_33_characters() {
        assert_eq!(validate_username(&"a".repeat(32)), Ok(()));
        assert_eq!(
            validate_username(&"a".repeat(33)),
            Err(Error::InvalidUsername)
        );
    }

    #[test]
    fn rejects_special_forms() {
        for u in [".", "..", "12345", "0"] {
            assert_eq!(validate_username(u), Err(Error::InvalidUsername), "{u:?}");
        }
    }

    #[test]
    fn rejects_metacharacters_separators_and_nul() {
        for u in [
            "a/b", "../etc", "a b", "a;b", "a|b", "a`b", "a$(b)", "a\0b", "a\nb", "-rf", "a\\b",
        ] {
            assert_eq!(validate_username(u), Err(Error::InvalidUsername), "{u:?}");
        }
    }

    #[test]
    fn invalid_username_exits_1_with_its_message() {
        let e = parse_args(args(&["a/b", FP])).unwrap_err();
        assert_eq!(e, Error::InvalidUsername);
        assert_eq!(e.exit_code(), 1);
        assert!(e.log_message().unwrap().contains("invalid username"));
    }

    // ---- Fingerprint -------------------------------------------------------------

    #[test]
    fn md5_fingerprint_is_invalid_with_a_message_naming_fingerprint_hash() {
        let e = parse_args(args(&["ec2-user", MD5_FP])).unwrap_err();
        assert_eq!(e, Error::InvalidFingerprint);
        assert_eq!(e.exit_code(), 1);
        assert!(e.log_message().unwrap().contains("FingerprintHash"));
    }

    #[test]
    fn wrong_prefix_or_length_is_an_invalid_fingerprint() {
        for f in [
            "sha256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8",
            "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ",
            "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8x",
            "li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8abcdefg",
        ] {
            assert_eq!(
                validate_fingerprint(f),
                Err(Error::InvalidFingerprint),
                "{f:?}"
            );
        }
    }

    #[test]
    fn a_fingerprint_hash_that_is_not_a_base64_digest_is_invalid() {
        assert_eq!(
            validate_fingerprint("SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8"),
            Ok(())
        );
        for f in [
            "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZR!8",
            "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZR\u{7}8",
            "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZR=8",
            // The last character sets bits a 32-byte digest does not have.
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
        ] {
            assert_eq!(
                validate_fingerprint(f),
                Err(Error::InvalidFingerprint),
                "{f:?}"
            );
        }
    }

    #[test]
    fn fingerprint_check_carries_no_state_between_calls() {
        // A host switching FingerprintHash from md5 back to sha256 recovers on
        // the next invocation: nothing from an earlier rejection persists.
        assert!(parse_args(args(&["ec2-user", MD5_FP])).is_err());
        assert!(parse_args(args(&["ec2-user", MD5_FP])).is_err());
        assert!(parse_args(args(&["ec2-user", FP])).is_ok());
    }

    // ---- Instance ID ---------------------------------------------------------------

    #[test]
    fn instance_id_accepts_both_real_lengths() {
        assert_eq!(parse_instance_id("i-abcd1234").unwrap(), "i-abcd1234");
        assert_eq!(
            parse_instance_id("i-0123456789abcdef0").unwrap(),
            "i-0123456789abcdef0"
        );
    }

    #[test]
    fn instance_id_rejects_every_other_length() {
        for n in (1..=40).filter(|n| *n != 8 && *n != 17) {
            let id = format!("i-{}", "a".repeat(n));
            assert_eq!(
                parse_instance_id(&id),
                Err(Error::InvalidInstanceId),
                "{id}"
            );
        }
    }

    #[test]
    fn instance_id_uses_first_line_and_trims_trailing_whitespace() {
        assert_eq!(parse_instance_id("i-abcd1234 \t\n").unwrap(), "i-abcd1234");
        assert_eq!(
            parse_instance_id("i-abcd1234\nignored").unwrap(),
            "i-abcd1234"
        );
    }

    #[test]
    fn instance_id_rejects_empty_uppercase_and_garbage() {
        for body in [
            "",
            "\n",
            "i-ABCD1234",
            "I-abcd1234",
            " i-abcd1234",
            "i-abcd123g",
        ] {
            assert_eq!(
                parse_instance_id(body),
                Err(Error::InvalidInstanceId),
                "{body:?}"
            );
        }
    }

    #[test]
    fn invalid_instance_id_exits_0_without_message() {
        assert_eq!(Error::InvalidInstanceId.exit_code(), 0);
        assert_eq!(Error::InvalidInstanceId.log_message(), None);
    }

    // ---- Region and domain -------------------------------------------------------

    #[test]
    fn region_forms_are_used_directly() {
        for r in [
            "us-west-2",
            "us-gov-west-1",
            "us-iso-east-1",
            "us-isob-east-1",
            "eu-isoe-west-1",
            "us-isof-south-1",
            "eusc-de-east-1",
            "ap-southeast-10",
            "cn-north-1",
        ] {
            assert_eq!(parse_region(r).unwrap(), r);
            assert_eq!(parse_region(&format!("{r}\n")).unwrap(), r);
        }
    }

    #[test]
    fn empty_or_unsafe_region_is_invalid() {
        for body in ["", "\n", "us-west-2\u{1b}[31m", "us\0west"] {
            assert_eq!(parse_region(body), Err(Error::InvalidRegion), "{body:?}");
        }
    }

    #[test]
    fn every_partition_domain_is_accepted() {
        for d in [
            "amazonaws.com",
            "amazonaws.com.cn",
            "c2s.ic.gov",
            "sc2s.sgov.gov",
            "cloud.adc-e.uk",
            "csp.hci.ic.gov",
            "amazonaws.eu",
        ] {
            assert_eq!(parse_domain(d).unwrap(), d);
        }
    }

    #[test]
    fn unrecognised_domain_is_an_invalid_domain() {
        let e = parse_domain("example.com").unwrap_err();
        assert_eq!(e, Error::InvalidDomain);
        assert_eq!(e.exit_code(), 255);
        assert!(e.log_message().unwrap().contains("invalid domain"));
    }

    // ---- Platform signal --------------------------------------------------------

    const ID: &str = "i-0123456789abcdef0";

    fn host(uuid: Option<&[u8]>, tag: Option<&[u8]>) -> (tempfile::TempDir, LinuxSignal) {
        let dir = tempfile::tempdir().unwrap();
        if let Some(bytes) = uuid {
            let p = dir.path().join("sys/hypervisor/uuid");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        }
        if let Some(bytes) = tag {
            let p = dir
                .path()
                .join("sys/devices/virtual/dmi/id/board_asset_tag");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        }
        let signal = LinuxSignal::with_root(dir.path());
        (dir, signal)
    }

    #[test]
    fn hypervisor_uuid_with_ec2_prefix_confirms() {
        let (_d, s) = host(Some(b"ec2e1916-9099-7caf-fd21-012345abcdef\n"), None);
        assert_eq!(s.check(ID), InstanceSignal::Confirmed);
    }

    #[test]
    fn hypervisor_uuid_without_prefix_is_not_an_instance() {
        let (_d, s) = host(
            Some(b"4d2e1916-9099-7caf-fd21-012345abcdef\n"),
            Some(ID.as_bytes()),
        );
        // The UUID decides when it exists; the asset tag is not consulted.
        assert_eq!(s.check(ID), InstanceSignal::NotAnInstance);
        assert_eq!(confirm_instance(&s, ID), Err(Error::NotAnInstance));
    }

    #[test]
    fn asset_tag_matching_confirms_with_or_without_newline() {
        let (_d, s) = host(None, Some(format!("{ID}\n").as_bytes()));
        assert_eq!(s.check(ID), InstanceSignal::Confirmed);
        let (_d, s) = host(None, Some(ID.as_bytes()));
        assert_eq!(s.check(ID), InstanceSignal::Confirmed);
    }

    #[test]
    fn asset_tag_mismatch_is_not_an_instance() {
        let (_d, s) = host(None, Some(b"i-ffffffffffffffff0\n"));
        assert_eq!(s.check(ID), InstanceSignal::NotAnInstance);
    }

    #[test]
    fn neither_file_is_not_an_instance_with_its_message() {
        let (_d, s) = host(None, None);
        let e = confirm_instance(&s, ID).unwrap_err();
        assert_eq!(e, Error::NotAnInstance);
        assert_eq!(e.exit_code(), 0);
        assert!(e.log_message().unwrap().contains("non-instance"));
    }

    #[test]
    fn oversized_identity_file_is_not_an_instance() {
        let (_d, s) = host(None, Some(&[b'i'; 1024]));
        assert_eq!(s.check(ID), InstanceSignal::NotAnInstance);
    }

    #[test]
    fn no_local_signal_is_accepted_by_design() {
        assert_eq!(NoLocalSignal.check(ID), InstanceSignal::NoLocalSignal);
        assert_eq!(confirm_instance(&NoLocalSignal, ID), Ok(()));
    }

    // ---- Log sanitisation -------------------------------------------------------

    #[test]
    fn sanitize_accepts_printable_text() {
        assert_eq!(
            sanitize_for_log("arn:aws:iam::123456789012:role/r"),
            Some("arn:aws:iam::123456789012:role/r")
        );
        assert_eq!(sanitize_for_log("caf\u{e9}"), Some("caf\u{e9}"));
    }

    #[test]
    fn sanitize_rejects_nul_controls_and_escapes() {
        for v in [
            "a\0b",
            "a\nb",
            "a\rb",
            "a\tb",
            "\u{1b}[2J",
            "a\u{7f}",
            "\u{9b}31m",
            "\u{85}",
        ] {
            assert_eq!(sanitize_for_log(v), None, "{v:?}");
        }
    }
}
