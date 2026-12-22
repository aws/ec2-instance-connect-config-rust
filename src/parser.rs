// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Active-keys record tokenisation and signed-data accumulation.
//!
//! The active-keys response is a sequence of records separated by blank lines:
//!
//! ```text
//! #Timestamp=<expiry, unix seconds>
//! #Instance=<instance id>
//! #Caller=<IAM principal>
//! #Request=<request id>
//! #User=<OS user>
//! <keytype> <base64>
//! <base64 signature, one line>
//! <blank line>
//! ```
//!
//! `#Timestamp` and `#Instance` are required. The other headers are optional.
//!
//! The signature covers every `#` line followed by the key line, each ending
//! in `\n`. Each record's signed data is therefore built from the header lines
//! exactly as received, in the order received, including headers this parser
//! does not recognise. Rebuilding it from parsed values would break
//! verification as soon as the service adds, drops or reorders a header.
//!
//! Records are parsed independently. A record that is malformed is rejected
//! on its own and parsing continues with the next one. A response that is
//! malformed as a whole, or exceeds a count cap, is rejected entirely.

use crate::constants::{MAX_KEY_RECORDS, MAX_LINE_BYTES, MAX_RECORD_HEADER_LINES};
use crate::error::{Error, Result};
use crate::validation::sanitize_for_log;

const TIMESTAMP: &[u8] = b"#Timestamp=";
const INSTANCE: &[u8] = b"#Instance=";
const CALLER: &[u8] = b"#Caller=";
const REQUEST: &[u8] = b"#Request=";
const USER: &[u8] = b"#User=";

/// One well-formed key record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// When the key expires, in seconds since the Unix epoch.
    pub timestamp: i64,
    /// The instance the key was issued for, as received.
    pub instance: Vec<u8>,
    /// The IAM principal that pushed the key, if present.
    pub caller: Option<Vec<u8>>,
    /// The request ID of the push, if present.
    pub request: Option<Vec<u8>>,
    /// The OS user the key was issued for, if present.
    pub user: Option<Vec<u8>>,
    /// The public key line, exactly `<keytype> <base64>`.
    pub key: String,
    /// The signature line, as received. Decoded during verification.
    pub signature: Vec<u8>,
    /// The bytes the signature covers: every header line, then the key line,
    /// each followed by `\n`.
    pub signed_data: Vec<u8>,
}

impl Record {
    /// The caller, if present and safe to write to a log.
    pub fn caller_for_log(&self) -> Option<&str> {
        loggable(self.caller.as_deref())
    }

    /// The request ID, if present and safe to write to a log.
    pub fn request_for_log(&self) -> Option<&str> {
        loggable(self.request.as_deref())
    }
}

fn loggable(value: Option<&[u8]>) -> Option<&str> {
    std::str::from_utf8(value?).ok().and_then(sanitize_for_log)
}

/// Why a single record was rejected. The rest of the response is still parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// There is no key line, or the line after the headers does not start
    /// with `ssh`. The record is skipped.
    NoKeyLine,
    /// The key line is not exactly `<keytype> <base64>`, for example because
    /// it carries a trailing comment.
    MalformedKeyLine,
    /// There is no signature line after the key line.
    MissingSignature,
    /// The signature spans more than one line.
    MultiLineSignature,
    /// The record has no `#Timestamp`.
    MissingTimestamp,
    /// The record has more than one `#Timestamp`.
    DuplicateTimestamp,
    /// `#Timestamp` is not a non-negative decimal number that fits in 64 bits.
    InvalidTimestamp,
    /// The record has no `#Instance`.
    MissingInstance,
    /// The record has more than one `#Instance`.
    DuplicateInstance,
    /// The record has more than one `#User`.
    DuplicateUser,
}

/// Parse every record in `blob`, in order. Each entry is the parsed record or
/// the reason it was rejected.
///
/// Returns an error if the response as a whole is unusable: it contains a
/// carriage return, a line longer than the line cap, more records than the
/// record cap, or a record with more header lines than the header cap.
pub fn parse_records(blob: &[u8]) -> Result<Vec<std::result::Result<Record, Rejection>>> {
    if blob.contains(&b'\r') {
        return Err(Error::MalformedResponse {
            reason: "carriage return",
        });
    }

    let lines: Vec<&[u8]> = blob.split(|b| *b == b'\n').collect();
    if lines.iter().any(|line| line.len() > MAX_LINE_BYTES) {
        return Err(Error::ResponseLimitExceeded {
            limit: "key record line too long",
        });
    }

    // A record is a run of non-blank lines. Splitting on blank lines handles
    // leading, trailing and repeated blank lines, and skipping a bad record to
    // the next blank line, in one step.
    let groups: Vec<&[&[u8]]> = lines
        .split(|line| line.is_empty())
        .filter(|group| !group.is_empty())
        .collect();
    if groups.len() > MAX_KEY_RECORDS {
        return Err(Error::ResponseLimitExceeded {
            limit: "too many key records",
        });
    }

    groups
        .into_iter()
        .map(|group| {
            let header_count = group.iter().take_while(|l| l.starts_with(b"#")).count();
            if header_count > MAX_RECORD_HEADER_LINES {
                return Err(Error::ResponseLimitExceeded {
                    limit: "too many header lines in a key record",
                });
            }
            Ok(parse_record(group, header_count))
        })
        .collect()
}

/// Parse `blob` and keep only the well-formed records.
pub fn parse(blob: &[u8]) -> Result<Vec<Record>> {
    Ok(parse_records(blob)?.into_iter().flatten().collect())
}

fn parse_record(lines: &[&[u8]], header_count: usize) -> std::result::Result<Record, Rejection> {
    let (headers, rest) = lines.split_at(header_count);

    let key_line = match rest.first() {
        Some(line) if line.starts_with(b"ssh") => *line,
        _ => return Err(Rejection::NoKeyLine),
    };
    let key = parse_key_line(key_line).ok_or(Rejection::MalformedKeyLine)?;
    let signature = match rest.len() {
        1 => return Err(Rejection::MissingSignature),
        2 => rest[1].to_vec(),
        _ => return Err(Rejection::MultiLineSignature),
    };

    let mut timestamp = None;
    let mut instance = None;
    let mut caller = None;
    let mut request = None;
    let mut user = None;
    for line in headers {
        if let Some(value) = line.strip_prefix(TIMESTAMP) {
            set_once(&mut timestamp, value, Rejection::DuplicateTimestamp)?;
        } else if let Some(value) = line.strip_prefix(INSTANCE) {
            set_once(&mut instance, value, Rejection::DuplicateInstance)?;
        } else if let Some(value) = line.strip_prefix(USER) {
            set_once(&mut user, value, Rejection::DuplicateUser)?;
        } else if let Some(value) = line.strip_prefix(CALLER) {
            caller = Some(value.to_vec());
        } else if let Some(value) = line.strip_prefix(REQUEST) {
            request = Some(value.to_vec());
        }
        // Any other header is not interpreted, but is still signed below.
    }

    let timestamp = parse_timestamp(&timestamp.ok_or(Rejection::MissingTimestamp)?)?;
    let instance = instance.ok_or(Rejection::MissingInstance)?;

    let mut signed_data = Vec::new();
    for line in headers.iter().chain(std::iter::once(&key_line)) {
        signed_data.extend_from_slice(line);
        signed_data.push(b'\n');
    }

    Ok(Record {
        timestamp,
        instance,
        caller,
        request,
        user,
        key,
        signature,
        signed_data,
    })
}

fn set_once(
    slot: &mut Option<Vec<u8>>,
    value: &[u8],
    duplicate: Rejection,
) -> std::result::Result<(), Rejection> {
    if slot.is_some() {
        return Err(duplicate);
    }
    *slot = Some(value.to_vec());
    Ok(())
}

/// A timestamp is one or more ASCII digits that fit in an `i64`. Signs,
/// spaces and other characters are rejected.
fn parse_timestamp(value: &[u8]) -> std::result::Result<i64, Rejection> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(Rejection::InvalidTimestamp);
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(Rejection::InvalidTimestamp)
}

/// Accept exactly `<keytype> <base64>`: one space, a key type of letters,
/// digits and `@._-`, and base64 with optional `=` padding. Anything else,
/// including a trailing comment, is rejected.
fn parse_key_line(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?;
    let (key_type, data) = text.split_once(' ')?;
    let type_ok = !key_type.is_empty()
        && key_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b));
    let body = data.trim_end_matches('=');
    let padding = data.len() - body.len();
    let data_ok = !body.is_empty()
        && padding <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    (type_ok && data_ok).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk5Ov2dWV4GQCMSuRzAPp0MJyg1jqUZY6zY2o9bXnF6";
    const SIG: &str = "c2lnbmF0dXJl";

    fn record(headers: &[&str]) -> String {
        let mut s = String::new();
        for h in headers {
            s.push_str(h);
            s.push('\n');
        }
        s.push_str(KEY);
        s.push('\n');
        s.push_str(SIG);
        s.push_str("\n\n");
        s
    }

    fn standard() -> String {
        record(&[
            "#Timestamp=2000000000",
            "#Instance=i-abcd1234",
            "#Caller=arn:aws:iam::123456789012:role/r",
            "#Request=1234abcd-1234-abcd-1234abcd1234",
        ])
    }

    fn one(blob: &str) -> std::result::Result<Record, Rejection> {
        let mut all = parse_records(blob.as_bytes()).unwrap();
        assert_eq!(all.len(), 1, "{blob:?}");
        all.remove(0)
    }

    // ---- A well-formed record ------------------------------------------------

    #[test]
    fn parses_every_field() {
        let r = one(&standard()).unwrap();
        assert_eq!(r.timestamp, 2_000_000_000);
        assert_eq!(r.instance, b"i-abcd1234");
        assert_eq!(
            r.caller.as_deref(),
            Some(&b"arn:aws:iam::123456789012:role/r"[..])
        );
        assert_eq!(
            r.request.as_deref(),
            Some(&b"1234abcd-1234-abcd-1234abcd1234"[..])
        );
        assert_eq!(r.user, None);
        assert_eq!(r.key, KEY);
        assert_eq!(r.signature, SIG.as_bytes());
    }

    #[test]
    fn signed_data_is_headers_then_key_each_ending_in_newline() {
        let r = one(&standard()).unwrap();
        let expected = format!(
            "#Timestamp=2000000000\n#Instance=i-abcd1234\n#Caller=arn:aws:iam::123456789012:role/r\n#Request=1234abcd-1234-abcd-1234abcd1234\n{KEY}\n"
        );
        assert_eq!(r.signed_data, expected.as_bytes());
    }

    // ---- Header set and order --------------------------------------------------

    #[test]
    fn unrecognised_header_is_signed_in_place() {
        let r = one(&record(&[
            "#Timestamp=2000000000",
            "#Future=value",
            "#Instance=i-abcd1234",
        ]))
        .unwrap();
        assert_eq!(
            r.signed_data,
            format!("#Timestamp=2000000000\n#Future=value\n#Instance=i-abcd1234\n{KEY}\n")
                .as_bytes()
        );
    }

    #[test]
    fn non_canonical_order_is_signed_as_received() {
        let r = one(&record(&[
            "#Request=r",
            "#Instance=i-abcd1234",
            "#Caller=c",
            "#Timestamp=2000000000",
        ]))
        .unwrap();
        assert!(
            r.signed_data
                .starts_with(b"#Request=r\n#Instance=i-abcd1234\n#Caller=c\n#Timestamp=")
        );
    }

    #[test]
    fn caller_and_request_are_each_optional() {
        let r = one(&record(&[
            "#Timestamp=2000000000",
            "#Instance=i-abcd1234",
            "#Caller=c",
        ]))
        .unwrap();
        assert_eq!(
            (r.caller.as_deref(), r.request.as_deref()),
            (Some(&b"c"[..]), None)
        );
        let r = one(&record(&[
            "#Timestamp=2000000000",
            "#Instance=i-abcd1234",
            "#Request=q",
        ]))
        .unwrap();
        assert_eq!(
            (r.caller.as_deref(), r.request.as_deref()),
            (None, Some(&b"q"[..]))
        );
    }

    #[test]
    fn user_is_optional_captured_and_signed_in_place() {
        let r = one(&record(&[
            "#Timestamp=2000000000",
            "#Instance=i-abcd1234",
            "#User=ec2-user",
            "#Caller=c",
        ]))
        .unwrap();
        assert_eq!(r.user.as_deref(), Some(&b"ec2-user"[..]));
        assert!(r.signed_data.windows(15).any(|w| w == b"#User=ec2-user\n"));
    }

    #[test]
    fn user_value_is_not_normalised() {
        let r = one(&record(&[
            "#Timestamp=1",
            "#Instance=i-abcd1234",
            "#User=EC2-User ",
        ]))
        .unwrap();
        assert_eq!(r.user.as_deref(), Some(&b"EC2-User "[..]));
    }

    // ---- Required and duplicate fields ------------------------------------------

    #[test]
    fn missing_timestamp_or_instance_is_rejected() {
        assert_eq!(
            one(&record(&["#Instance=i-abcd1234"])),
            Err(Rejection::MissingTimestamp)
        );
        assert_eq!(
            one(&record(&["#Timestamp=2000000000"])),
            Err(Rejection::MissingInstance)
        );
    }

    #[test]
    fn duplicate_timestamp_instance_or_user_is_rejected() {
        assert_eq!(
            one(&record(&[
                "#Timestamp=1",
                "#Timestamp=2",
                "#Instance=i-abcd1234"
            ])),
            Err(Rejection::DuplicateTimestamp)
        );
        assert_eq!(
            one(&record(&[
                "#Timestamp=1",
                "#Instance=i-abcd1234",
                "#Instance=i-abcd1234"
            ])),
            Err(Rejection::DuplicateInstance)
        );
        assert_eq!(
            one(&record(&[
                "#Timestamp=1",
                "#Instance=i-abcd1234",
                "#User=a",
                "#User=a"
            ])),
            Err(Rejection::DuplicateUser)
        );
    }

    #[test]
    fn timestamp_must_be_digits_fitting_i64() {
        for bad in [
            "",
            "abc",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.5",
            "9223372036854775808",
        ] {
            let blob = record(&[&format!("#Timestamp={bad}"), "#Instance=i-abcd1234"]);
            assert_eq!(one(&blob), Err(Rejection::InvalidTimestamp), "{bad:?}");
        }
        let blob = record(&["#Timestamp=9223372036854775807", "#Instance=i-abcd1234"]);
        assert_eq!(one(&blob).unwrap().timestamp, i64::MAX);
        let blob = record(&["#Timestamp=0000000001", "#Instance=i-abcd1234"]);
        assert_eq!(one(&blob).unwrap().timestamp, 1);
    }

    // ---- Key line ------------------------------------------------------------------

    #[test]
    fn key_line_not_starting_with_ssh_is_skipped() {
        let blob = "#Timestamp=1\n#Instance=i-abcd1234\nnot-a-key AAAA\nsig\n\n";
        assert_eq!(one(blob), Err(Rejection::NoKeyLine));
        // Headers only, then the signature where the key should be.
        let blob = "#Timestamp=1\n#Instance=i-abcd1234\nc2ln\n\n";
        assert_eq!(one(blob), Err(Rejection::NoKeyLine));
        let blob = "#Timestamp=1\n#Instance=i-abcd1234\n\n";
        assert_eq!(one(blob), Err(Rejection::NoKeyLine));
    }

    #[test]
    fn key_line_with_comment_or_extra_fields_is_rejected() {
        for key in [
            "ssh-rsa AAAA user@host",
            "ssh-rsa  AAAA",
            "ssh-rsa\tAAAA",
            "ssh-rsa AAAA ",
            "ssh-rsa",
            "ssh-rsa ",
            "ssh-rsa AA*A",
            "ssh-rsa AAAA===",
            "ssh-r$a AAAA",
        ] {
            let blob = format!("#Timestamp=1\n#Instance=i-abcd1234\n{key}\nsig\n\n");
            assert_eq!(one(&blob), Err(Rejection::MalformedKeyLine), "{key:?}");
        }
    }

    #[test]
    fn key_line_accepts_padding() {
        let blob = "#Timestamp=1\n#Instance=i-abcd1234\nssh-rsa AAAA==\nsig\n\n";
        assert_eq!(one(blob).unwrap().key, "ssh-rsa AAAA==");
    }

    // ---- Signature -------------------------------------------------------------------

    #[test]
    fn single_line_signature_is_accepted_with_or_without_trailing_blank_lines() {
        for tail in ["", "\n", "\n\n", "\n\n\n\n"] {
            let blob = format!("#Timestamp=1\n#Instance=i-abcd1234\n{KEY}\n{SIG}{tail}");
            assert_eq!(one(&blob).unwrap().signature, SIG.as_bytes(), "{tail:?}");
        }
    }

    #[test]
    fn multi_line_signature_is_rejected() {
        let blob = format!("#Timestamp=1\n#Instance=i-abcd1234\n{KEY}\nc2ln\nbmF0dXJl\n\n");
        assert_eq!(one(&blob), Err(Rejection::MultiLineSignature));
    }

    #[test]
    fn missing_signature_is_rejected() {
        let blob = format!("#Timestamp=1\n#Instance=i-abcd1234\n{KEY}\n\n");
        assert_eq!(one(&blob), Err(Rejection::MissingSignature));
        let blob = format!("#Timestamp=1\n#Instance=i-abcd1234\n{KEY}");
        assert_eq!(one(&blob), Err(Rejection::MissingSignature));
    }

    // ---- Framing -----------------------------------------------------------------------

    #[test]
    fn empty_response_has_no_records() {
        assert!(parse_records(b"").unwrap().is_empty());
        assert!(parse_records(b"\n\n\n").unwrap().is_empty());
    }

    #[test]
    fn blank_lines_in_any_position_are_tolerated() {
        let r = standard();
        for blob in [
            format!("\n{r}"),
            format!("\n\n\n{r}\n\n\n{r}"),
            format!("{r}{r}\n\n"),
            r.trim_end().to_owned(),
        ] {
            let records = parse(blob.as_bytes()).unwrap();
            assert!(!records.is_empty(), "{blob:?}");
            assert!(records.iter().all(|x| x == &records[0]));
        }
    }

    #[test]
    fn crlf_rejects_the_whole_response() {
        let blob = standard().replace('\n', "\r\n");
        assert_eq!(
            parse_records(blob.as_bytes()),
            Err(Error::MalformedResponse {
                reason: "carriage return"
            })
        );
        let e = parse_records(b"#Timestamp=1\r\n").unwrap_err();
        assert_eq!(e.exit_code(), 255);
    }

    #[test]
    fn a_bad_record_does_not_affect_its_neighbours() {
        let good = standard();
        let blob = format!("{good}#Timestamp=1\nnot-a-key\nsig\n\n{good}");
        let all = parse_records(blob.as_bytes()).unwrap();
        assert_eq!(all.len(), 3);
        assert!(all[0].is_ok() && all[2].is_ok());
        assert_eq!(all[1], Err(Rejection::NoKeyLine));
        assert_eq!(all[0], all[2]);
    }

    #[test]
    fn records_carry_no_state_between_them() {
        let first = record(&[
            "#Timestamp=1",
            "#Instance=i-abcd1234",
            "#User=a",
            "#Caller=c",
        ]);
        let second = record(&["#Timestamp=2", "#Instance=i-abcd1234"]);
        let all = parse(format!("{first}{second}").as_bytes()).unwrap();
        assert_eq!(all[1].user, None);
        assert_eq!(all[1].caller, None);
        assert_eq!(
            all[1].signed_data,
            format!("#Timestamp=2\n#Instance=i-abcd1234\n{KEY}\n").as_bytes()
        );
    }

    #[test]
    fn user_on_some_records_is_decided_per_record() {
        let with = record(&["#Timestamp=1", "#Instance=i-abcd1234", "#User=a"]);
        let without = record(&["#Timestamp=1", "#Instance=i-abcd1234"]);
        let all = parse(format!("{without}{with}{without}").as_bytes()).unwrap();
        let users: Vec<_> = all.iter().map(|r| r.user.as_deref()).collect();
        assert_eq!(users, [None, Some(&b"a"[..]), None]);
    }

    // ---- Caps -------------------------------------------------------------------------

    #[test]
    fn record_count_cap() {
        let r = standard();
        assert_eq!(
            parse(r.repeat(MAX_KEY_RECORDS).as_bytes()).unwrap().len(),
            MAX_KEY_RECORDS
        );
        assert_eq!(
            parse(r.repeat(MAX_KEY_RECORDS + 1).as_bytes()),
            Err(Error::ResponseLimitExceeded {
                limit: "too many key records"
            })
        );
    }

    #[test]
    fn header_count_cap() {
        let mut headers = vec!["#Timestamp=1".to_owned(), "#Instance=i-abcd1234".to_owned()];
        while headers.len() < MAX_RECORD_HEADER_LINES {
            headers.push(format!("#X{}=v", headers.len()));
        }
        let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        assert!(one(&record(&refs)).is_ok());
        headers.push("#Extra=v".into());
        let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        assert_eq!(
            parse_records(record(&refs).as_bytes()),
            Err(Error::ResponseLimitExceeded {
                limit: "too many header lines in a key record"
            })
        );
    }

    #[test]
    fn line_length_cap() {
        let at_cap = format!("#X={}", "v".repeat(MAX_LINE_BYTES - 3));
        assert!(one(&record(&["#Timestamp=1", "#Instance=i-abcd1234", &at_cap])).is_ok());
        let over = format!("#X={}", "v".repeat(MAX_LINE_BYTES - 2));
        assert_eq!(
            parse_records(record(&["#Timestamp=1", "#Instance=i-abcd1234", &over]).as_bytes()),
            Err(Error::ResponseLimitExceeded {
                limit: "key record line too long"
            })
        );
    }

    // ---- Logging -------------------------------------------------------------------------

    #[test]
    fn invalid_utf8_header_is_signed_but_not_logged() {
        let mut blob = b"#Timestamp=1\n#Instance=i-abcd1234\n#Caller=\xff\xfe\n".to_vec();
        blob.extend_from_slice(format!("{KEY}\n{SIG}\n").as_bytes());
        let r = parse(&blob).unwrap().remove(0);
        assert!(r.signed_data.windows(10).any(|w| w == b"#Caller=\xff\xfe"));
        assert_eq!(r.caller_for_log(), None);
    }

    #[test]
    fn control_characters_are_not_logged() {
        let r = one(&record(&[
            "#Timestamp=1",
            "#Instance=i-abcd1234",
            "#Request=a\u{1b}[2Jb",
        ]))
        .unwrap();
        assert_eq!(r.request_for_log(), None);
        let r = one(&standard()).unwrap();
        assert_eq!(r.caller_for_log(), Some("arn:aws:iam::123456789012:role/r"));
    }
}
