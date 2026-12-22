// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSP staple verification for the validated signer chain.
//!
//! The metadata service publishes one OCSP response, a "staple", per
//! certificate it supplies, named by the certificate's SHA-1 fingerprint.
//! Every certificate on the validated path except the trust anchor must have a
//! staple that passes every check below; otherwise no key is trusted. Every
//! name in the staple index must be that of a supplied certificate.
//!
//! For each staple:
//!
//! 1. The response is successful and of the basic type, its signature
//!    algorithm is supported, and it carries no critical extension.
//! 2. The signer is authorised: either the covered certificate's issuer, or a
//!    delegated responder whose certificate is embedded in the response. A
//!    delegated responder must be issued directly by that same issuer, be
//!    within its validity period, carry the OCSP signing extended key usage,
//!    carry `id-pkix-ocsp-nocheck`, allow digital signatures where it has a key
//!    usage extension, and not be a CA.
//! 3. The signature verifies over the response data exactly as received.
//! 4. The response has exactly one entry, and it identifies the covered
//!    certificate by its complete certificate ID, computed with the hash
//!    algorithm the entry states.
//! 5. That entry says `good`, and the response is current: produced and
//!    updated no later than now, and with a next update no earlier than now,
//!    within a fixed clock skew. A response without a next update is rejected.
//!
//! Parsing is done by `x509-ocsp`, which does not verify anything. Certificate
//! and signature checks are done by `rustls-webpki` with the algorithms from
//! [`CryptoProvider::signature_algorithms`].

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use webpki::{EndEntityCert, KeyUsage as ExtendedKeyUsage};
use x509_cert::Certificate;
use x509_cert::der::asn1::{GeneralizedTime, ObjectIdentifier};
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader, Tag, Tagged};
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId,
    SingleResponse,
};

use crate::certificate::{ValidatedChain, algorithm_name, common_name, contents};
use crate::constants::{MAX_OCSP_STAPLES, OCSP_CLOCK_SKEW, STAPLE_NAME_LEN};
use crate::crypto::CryptoProvider;
use crate::error::{Error, Result};
use crate::imds::ImdsClient;
use crate::validation::sanitize_for_log;

const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_PKIX_OCSP_NOCHECK: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

/// `id-kp-OCSPSigning`, 1.3.6.1.5.5.7.3.9, as the DER contents of the OID.
const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];

/// The name of a staple: the uppercase hexadecimal SHA-1 fingerprint of the
/// certificate it covers. Only valid names can be constructed, so a name is
/// always safe to put in a request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StapleName(String);

impl StapleName {
    /// Parse an index entry: exactly 40 characters from `0-9` and `A-F`.
    pub fn parse(entry: &[u8]) -> Option<Self> {
        let valid = entry.len() == STAPLE_NAME_LEN
            && entry
                .iter()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b));
        valid.then(|| Self(String::from_utf8_lossy(entry).into_owned()))
    }

    /// The name of the staple covering `certificate`.
    pub fn for_certificate(crypto: &dyn CryptoProvider, certificate: &[u8]) -> Self {
        Self(
            crypto
                .sha1(certificate)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect(),
        )
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Parse the staple index: one name per line, with an optional final newline.
/// An empty index is valid here; it fails later, when a certificate has no
/// staple. Any malformed or repeated entry rejects the whole index.
pub fn parse_index(body: &[u8]) -> Result<Vec<StapleName>> {
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in body.split(|&b| b == b'\n') {
        if names.len() == MAX_OCSP_STAPLES {
            return Err(Error::ResponseLimitExceeded {
                limit: "too many staple index entries",
            });
        }
        let name = StapleName::parse(entry).ok_or(Error::MalformedResponse {
            reason: "invalid staple index entry",
        })?;
        if names.contains(&name) {
            return Err(Error::MalformedResponse {
                reason: "repeated staple index entry",
            });
        }
        names.push(name);
    }
    Ok(names)
}

/// Who signed a staple that verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Responder {
    /// The covered certificate's issuer, identified by name.
    IssuerByName,
    /// The covered certificate's issuer, identified by key hash.
    IssuerByKey,
    /// A delegated responder whose certificate is embedded in the response.
    Delegated,
}

/// Why a staple was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The staple is not a well-formed OCSP response.
    Malformed,
    /// The response status is not `successful`.
    NotSuccessful,
    /// The response is not of the basic type.
    NotBasic,
    /// The response data is not in its unique DER encoding.
    NotDer,
    /// The signature algorithm of the response or of a delegated responder's
    /// certificate, or the hash algorithm of the entry for the certificate,
    /// is not supported. Carries its name.
    UnsupportedAlgorithm(String),
    /// The response or one of its entries carries a critical extension. None
    /// is understood, so none may be critical.
    CriticalExtension,
    /// The responder is not the issuer and no embedded certificate matches it.
    NoResponderCertificate,
    /// The embedded responder certificate is not issued directly by the
    /// certificate's issuer, is outside its validity period, lacks the OCSP
    /// signing extended key usage, or is a CA.
    ResponderNotAuthorised,
    /// The responder certificate lacks `id-pkix-ocsp-nocheck`.
    ResponderLacksNoCheck,
    /// The responder certificate's key usage forbids digital signatures.
    ResponderCannotSign,
    /// The signature does not verify.
    BadSignature,
    /// The response does not have exactly one entry.
    NotOneEntry,
    /// The entry does not identify the certificate.
    NoMatchingEntry,
    /// The certificate is revoked.
    Revoked,
    /// The responder does not know the certificate.
    Unknown,
    /// The response was produced or updated in the future.
    NotYetValid,
    /// The response's next update has passed, or comes before its this
    /// update.
    Expired,
    /// The response has no next update.
    NoNextUpdate,
}

/// Check every certificate on the validated path against its staple, fetching
/// the index and then only the staples the path needs.
pub fn check_revocation(
    client: &mut ImdsClient,
    crypto: &dyn CryptoProvider,
    chain: &ValidatedChain,
    now: UnixTime,
) -> Result<()> {
    let index = parse_index(&client.ocsp_index()?)?;
    verify_path(crypto, chain, &index, |name| client.staple(name), now)
}

/// Check every certificate on the validated path. `fetch` returns the base64
/// staple for a name in `index`, and is called only for names the path needs.
/// An index naming a certificate that was not supplied is rejected first.
pub fn verify_path(
    crypto: &dyn CryptoProvider,
    chain: &ValidatedChain,
    index: &[StapleName],
    mut fetch: impl FnMut(&StapleName) -> Result<Vec<u8>>,
    now: UnixTime,
) -> Result<()> {
    let supplied: Vec<StapleName> = chain
        .supplied
        .iter()
        .map(|certificate| StapleName::for_certificate(crypto, certificate))
        .collect();
    if index.iter().any(|name| !supplied.contains(name)) {
        return Err(Error::MalformedResponse {
            reason: "staple index names a certificate that was not supplied",
        });
    }
    for (position, certificate) in chain.path.iter().enumerate() {
        let issuer = chain.path.get(position + 1).unwrap_or(&chain.anchor);
        let revocation = || Error::Revocation {
            common_name: display_name(certificate),
        };
        let name = StapleName::for_certificate(crypto, certificate);
        if !index.contains(&name) {
            return Err(revocation());
        }
        let encoded = fetch(&name)?;
        let encoded = encoded.strip_suffix(b"\n").unwrap_or(&encoded);
        let staple = STANDARD.decode(encoded).map_err(|_| revocation())?;
        match verify_staple(crypto, &staple, certificate, issuer, now) {
            Ok(_) => {}
            Err(Rejection::UnsupportedAlgorithm(algorithm)) => {
                return Err(Error::UnsupportedAlgorithm { algorithm });
            }
            Err(_) => return Err(revocation()),
        }
    }
    Ok(())
}

/// Verify one DER-encoded staple for `certificate`, issued by `issuer`.
pub fn verify_staple(
    crypto: &dyn CryptoProvider,
    staple: &[u8],
    certificate: &CertificateDer<'_>,
    issuer: &CertificateDer<'_>,
    now: UnixTime,
) -> std::result::Result<Responder, Rejection> {
    let algorithms = crypto.signature_algorithms();

    let response = OcspResponse::from_der(staple).map_err(|_| Rejection::Malformed)?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(Rejection::NotSuccessful);
    }
    let bytes = response.response_bytes.ok_or(Rejection::Malformed)?;
    if bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err(Rejection::NotBasic);
    }
    let basic_der = bytes.response.as_bytes();
    let basic = BasicOcspResponse::from_der(basic_der).map_err(|_| Rejection::Malformed)?;
    let received = Received::split(basic_der).ok_or(Rejection::Malformed)?;
    let reencoded = basic
        .tbs_response_data
        .to_der()
        .map_err(|_| Rejection::Malformed)?;
    if reencoded != received.response_data {
        return Err(Rejection::NotDer);
    }

    let signature_id = contents(&basic.signature_algorithm);
    if !algorithms
        .iter()
        .any(|a| a.signature_alg_id().as_ref() == signature_id.as_slice())
    {
        return Err(Rejection::UnsupportedAlgorithm(algorithm_name(
            &basic.signature_algorithm,
            None,
        )));
    }
    let data = &basic.tbs_response_data;
    let entry_extensions = data
        .responses
        .iter()
        .flat_map(|r| r.single_extensions.iter());
    if data
        .response_extensions
        .iter()
        .chain(entry_extensions)
        .flatten()
        .any(|e| e.critical)
    {
        return Err(Rejection::CriticalExtension);
    }

    let subject = Certificate::from_der(certificate).map_err(|_| Rejection::Malformed)?;
    let issuer_cert = Certificate::from_der(issuer).map_err(|_| Rejection::Malformed)?;
    let issuer_key = issuer_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();

    let (responder, responder_der) = match &data.responder_id {
        ResponderId::ByName(name) if *name == issuer_cert.tbs_certificate.subject => {
            (Responder::IssuerByName, issuer.as_ref())
        }
        ResponderId::ByKey(hash) if hash.as_bytes() == crypto.sha1(issuer_key) => {
            (Responder::IssuerByKey, issuer.as_ref())
        }
        id => {
            let embedded = basic.certs.as_deref().unwrap_or_default();
            let position = embedded
                .iter()
                .position(|cert| identifies(crypto, id, cert))
                .ok_or(Rejection::NoResponderCertificate)?;
            let der = *received
                .certificates
                .get(position)
                .ok_or(Rejection::Malformed)?;
            let issuer_key = &issuer_cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm;
            authorise_delegate(
                algorithms,
                der,
                &embedded[position],
                issuer,
                issuer_key,
                now,
            )?;
            (Responder::Delegated, der)
        }
    };

    let responder_cert = Certificate::from_der(responder_der).map_err(|_| Rejection::Malformed)?;
    let key_algorithm = &responder_cert
        .tbs_certificate
        .subject_public_key_info
        .algorithm;
    let algorithm = find_algorithm(algorithms, &basic.signature_algorithm, key_algorithm)?;
    let signature = basic.signature.as_bytes().ok_or(Rejection::BadSignature)?;
    let responder_der = CertificateDer::from(responder_der);
    EndEntityCert::try_from(&responder_der)
        .map_err(|_| Rejection::Malformed)?
        .verify_signature(algorithm, received.response_data, signature)
        .map_err(|_| Rejection::BadSignature)?;

    let [entry] = data.responses.as_slice() else {
        return Err(Rejection::NotOneEntry);
    };
    check_entry(crypto, entry, &subject, &issuer_cert)?;
    match entry.cert_status {
        CertStatus::Good(_) => {}
        CertStatus::Revoked(_) => return Err(Rejection::Revoked),
        CertStatus::Unknown(_) => return Err(Rejection::Unknown),
    }

    let next_update = entry.next_update.ok_or(Rejection::NoNextUpdate)?;
    check_times(
        seconds(data.produced_at.into()),
        seconds(entry.this_update.into()),
        seconds(next_update.into()),
        now.as_secs(),
    )?;
    Ok(responder)
}

/// Check the response's times, in seconds since the Unix epoch, against `now`,
/// allowing [`OCSP_CLOCK_SKEW`] either way.
fn check_times(
    produced_at: u64,
    this_update: u64,
    next_update: u64,
    now: u64,
) -> std::result::Result<(), Rejection> {
    let skew = OCSP_CLOCK_SKEW.as_secs();
    if produced_at > now.saturating_add(skew) || this_update > now.saturating_add(skew) {
        return Err(Rejection::NotYetValid);
    }
    if next_update < this_update || next_update.saturating_add(skew) < now {
        return Err(Rejection::Expired);
    }
    Ok(())
}

/// Parts of a basic OCSP response as they were received.
struct Received<'a> {
    /// The `tbsResponseData` element, header included: the signed bytes.
    response_data: &'a [u8],
    /// Each embedded certificate, header included.
    certificates: Vec<&'a [u8]>,
}

impl<'a> Received<'a> {
    /// Split an encoded `BasicOCSPResponse`, which has already been parsed:
    /// `SEQUENCE { tbsResponseData, signatureAlgorithm, signature,
    /// [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }`.
    fn split(basic: &'a [u8]) -> Option<Self> {
        let mut reader = SliceReader::new(basic).ok()?;
        let body = contents_of(&mut reader)?;
        let mut reader = SliceReader::new(body).ok()?;
        let response_data = reader.tlv_bytes().ok()?;
        reader.tlv_bytes().ok()?;
        reader.tlv_bytes().ok()?;
        let mut certificates = Vec::new();
        if !reader.is_finished() {
            let explicit = contents_of(&mut reader)?;
            let mut outer = SliceReader::new(explicit).ok()?;
            let sequence = contents_of(&mut outer)?;
            let mut inner = SliceReader::new(sequence).ok()?;
            while !inner.is_finished() {
                certificates.push(inner.tlv_bytes().ok()?);
            }
        }
        Some(Self {
            response_data,
            certificates,
        })
    }
}

/// The contents of the next element, without its header.
fn contents_of<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
    let header = Header::decode(reader).ok()?;
    reader.read_slice(header.length).ok()
}

/// Whether `certificate` is the one a responder ID names.
fn identifies(crypto: &dyn CryptoProvider, id: &ResponderId, certificate: &Certificate) -> bool {
    match id {
        ResponderId::ByName(name) => *name == certificate.tbs_certificate.subject,
        ResponderId::ByKey(hash) => {
            let key = certificate
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes();
            hash.as_bytes() == crypto.sha1(key)
        }
    }
}

/// Require a delegated responder certificate to be authorised by `issuer`.
///
/// With `issuer` as the only trust anchor and no intermediates, the responder
/// validates only if `issuer` signed it directly. Path validation also checks
/// its validity period, that it is not a CA, and that it carries the OCSP
/// signing extended key usage. An algorithm no adapter supports is reported
/// by name.
fn authorise_delegate(
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    der: &[u8],
    certificate: &Certificate,
    issuer: &CertificateDer<'_>,
    issuer_key: &AlgorithmIdentifierOwned,
    now: UnixTime,
) -> std::result::Result<(), Rejection> {
    let anchor = webpki::anchor_from_trusted_cert(issuer).map_err(|_| Rejection::Malformed)?;
    let der = CertificateDer::from(der);
    EndEntityCert::try_from(&der)
        .map_err(|_| Rejection::Malformed)?
        .verify_for_usage(
            algorithms,
            &[anchor],
            &[],
            now,
            ExtendedKeyUsage::required(OCSP_SIGNING),
            None,
            None,
        )
        .map_err(|error| match error {
            webpki::Error::UnsupportedSignatureAlgorithmContext(_) => {
                Rejection::UnsupportedAlgorithm(algorithm_name(
                    &certificate.signature_algorithm,
                    None,
                ))
            }
            webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                Rejection::UnsupportedAlgorithm(algorithm_name(
                    &certificate.signature_algorithm,
                    Some(issuer_key),
                ))
            }
            _ => Rejection::ResponderNotAuthorised,
        })?;

    let extensions = certificate.tbs_certificate.extensions.as_deref();
    let extensions = extensions.unwrap_or_default();
    if !extensions.iter().any(|e| e.extn_id == ID_PKIX_OCSP_NOCHECK) {
        return Err(Rejection::ResponderLacksNoCheck);
    }
    if let Some(extension) = extensions.iter().find(|e| e.extn_id == KEY_USAGE) {
        let usage = KeyUsage::from_der(extension.extn_value.as_bytes())
            .map_err(|_| Rejection::Malformed)?;
        if !usage.digital_signature() {
            return Err(Rejection::ResponderCannotSign);
        }
    }
    Ok(())
}

/// The adapter for this signature algorithm and responder key type.
fn find_algorithm(
    algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    signature: &AlgorithmIdentifierOwned,
    key: &AlgorithmIdentifierOwned,
) -> std::result::Result<&'static dyn SignatureVerificationAlgorithm, Rejection> {
    let signature_id = contents(signature);
    let key_id = contents(key);
    algorithms
        .iter()
        .find(|a| {
            a.signature_alg_id().as_ref() == signature_id.as_slice()
                && a.public_key_alg_id().as_ref() == key_id.as_slice()
        })
        .copied()
        .ok_or_else(|| Rejection::UnsupportedAlgorithm(algorithm_name(signature, Some(key))))
}

/// Require `entry` to identify `subject`, issued by `issuer`.
fn check_entry(
    crypto: &dyn CryptoProvider,
    entry: &SingleResponse,
    subject: &Certificate,
    issuer: &Certificate,
) -> std::result::Result<(), Rejection> {
    if cert_id_matches(crypto, &entry.cert_id, subject, issuer) {
        return Ok(());
    }
    // An ID this agent cannot compute is reported by name, so that a responder
    // moving to a new hash algorithm is visible as such.
    let algorithm = &entry.cert_id.hash_algorithm;
    if digest(crypto, algorithm, &[]).is_none() {
        return Err(Rejection::UnsupportedAlgorithm(
            hash_name(algorithm).to_owned(),
        ));
    }
    Err(Rejection::NoMatchingEntry)
}

/// Whether `id` identifies `subject`, issued by `issuer`: same hash algorithm,
/// issuer name hash, issuer key hash and serial number.
fn cert_id_matches(
    crypto: &dyn CryptoProvider,
    id: &CertId,
    subject: &Certificate,
    issuer: &Certificate,
) -> bool {
    let Ok(issuer_name) = subject.tbs_certificate.issuer.to_der() else {
        return false;
    };
    let issuer_key = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let (Some(name_hash), Some(key_hash)) = (
        digest(crypto, &id.hash_algorithm, &issuer_name),
        digest(crypto, &id.hash_algorithm, issuer_key),
    ) else {
        return false;
    };
    id.issuer_name_hash.as_bytes() == name_hash
        && id.issuer_key_hash.as_bytes() == key_hash
        && id.serial_number == subject.tbs_certificate.serial_number
}

/// `data` hashed with a supported certificate ID hash algorithm. Parameters
/// must be absent or NULL.
fn digest(
    crypto: &dyn CryptoProvider,
    algorithm: &AlgorithmIdentifierOwned,
    data: &[u8],
) -> Option<Vec<u8>> {
    let null_or_absent = algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.tag() == Tag::Null && p.value().is_empty());
    if !null_or_absent {
        return None;
    }
    match algorithm.oid {
        ID_SHA1 => Some(crypto.sha1(data).to_vec()),
        ID_SHA256 => Some(crypto.sha256(data).to_vec()),
        _ => None,
    }
}

/// A fixed name for a certificate ID hash algorithm.
fn hash_name(algorithm: &AlgorithmIdentifierOwned) -> &'static str {
    match algorithm.oid.to_string().as_str() {
        "1.3.14.3.2.26" => "SHA-1 with unsupported parameters",
        "2.16.840.1.101.3.4.2.1" => "SHA-256 with unsupported parameters",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        "2.16.840.1.101.3.4.2.4" => "SHA-224",
        "1.2.840.113549.2.5" => "MD5",
        _ => "(unrecognized)",
    }
}

fn seconds(time: GeneralizedTime) -> u64 {
    time.to_unix_duration().as_secs()
}

/// The certificate's common name for the log, or a fixed placeholder.
fn display_name(certificate: &CertificateDer<'_>) -> String {
    Certificate::from_der(certificate)
        .ok()
        .as_ref()
        .and_then(common_name)
        .and_then(|name| std::str::from_utf8(name).ok())
        .and_then(sanitize_for_log)
        .unwrap_or("(unrecognized)")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RustCrypto;

    const NAME: &str = "AC998E2A7FB623421784E4C6491F5E14028BCC14";

    #[test]
    fn staple_names_must_be_forty_uppercase_hex_characters() {
        assert_eq!(StapleName::parse(NAME.as_bytes()).unwrap().as_str(), NAME);
        for bad in [
            &NAME.to_lowercase()[..],
            &NAME[..39],
            &format!("{NAME}0")[..],
            "AC998E2A7FB623421784E4C6491F5E14028BCC1G",
            "AC998E2A7FB623421784E4C6491F5E14028BC/..",
            "AC998E2A7FB623421784E4C6491F5E14028B%2F1",
            "AC998E2A7FB623421784E4C6491F5E14028BCC1 ",
            "",
        ] {
            assert!(StapleName::parse(bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn staple_name_is_the_uppercase_sha1_fingerprint() {
        let name = StapleName::for_certificate(&RustCrypto, b"abc");
        assert_eq!(name.as_str(), "A9993E364706816ABA3E25717850C26C9CD0D89D");
    }

    #[test]
    fn index_entries_are_newline_separated_with_an_optional_final_newline() {
        let two = format!("{NAME}\n{}", "E7B8B5A6743CE1B2F17B041DE59558A41472D70C");
        assert_eq!(parse_index(two.as_bytes()).unwrap().len(), 2);
        assert_eq!(parse_index(format!("{two}\n").as_bytes()).unwrap().len(), 2);
        assert!(parse_index(b"").unwrap().is_empty());
        assert!(parse_index(b"\n").unwrap().is_empty());
    }

    #[test]
    fn malformed_index_is_rejected_whole() {
        let other = "E7B8B5A6743CE1B2F17B041DE59558A41472D70C";
        for bad in [
            format!("{NAME}\n\n{other}"),
            format!("{NAME}\r\n{other}"),
            format!("{NAME} {other}"),
            format!("{NAME}\n{other}\n\n"),
            format!("{NAME}\n{}", other.to_lowercase()),
            format!("{NAME}\n{NAME}"),
            "../../latest/api/token".to_owned(),
        ] {
            let e = parse_index(bad.as_bytes()).unwrap_err();
            assert!(
                matches!(e, Error::MalformedResponse { .. }),
                "{bad:?}: {e:?}"
            );
            assert_eq!(e.exit_code(), 255);
            assert!(e.log_message().unwrap().contains("malformed response"));
        }
    }

    #[test]
    fn index_with_more_entries_than_the_cap_is_rejected() {
        let names: Vec<String> = (0..=MAX_OCSP_STAPLES)
            .map(|i| format!("{i:040X}"))
            .collect();
        assert!(parse_index(names[..MAX_OCSP_STAPLES].join("\n").as_bytes()).is_ok());
        let e = parse_index(names.join("\n").as_bytes()).unwrap_err();
        assert_eq!(
            e,
            Error::ResponseLimitExceeded {
                limit: "too many staple index entries"
            }
        );
    }

    /// An hour after the `ocsp` fixtures were generated.
    fn generated_time() -> UnixTime {
        let manifest = String::from_utf8(fixture("ocsp/MANIFEST")).unwrap();
        let generated: u64 = manifest
            .lines()
            .find_map(|l| l.strip_prefix("generated="))
            .and_then(|v| v.parse().ok())
            .unwrap();
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(generated + 3600))
    }

    fn fixture(rel: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{rel}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// The generated signer and intermediate, and the certificate ID from a
    /// staple that covers the signer.
    fn generated_id() -> (Certificate, Certificate, CertId) {
        use rustls_pki_types::pem::PemObject;
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&fixture("ocsp/chain.pem"))
                .collect::<std::result::Result<_, _>>()
                .unwrap();
        let leaf = Certificate::from_der(&chain[0]).unwrap();
        let ca = Certificate::from_der(&chain[1]).unwrap();
        let response = OcspResponse::from_der(&fixture("ocsp/staples/issuer-by-name")).unwrap();
        let basic =
            BasicOcspResponse::from_der(response.response_bytes.unwrap().response.as_bytes())
                .unwrap();
        let id = basic.tbs_response_data.responses[0].cert_id.clone();
        (leaf, ca, id)
    }

    #[test]
    fn cert_id_must_match_in_every_component() {
        use x509_cert::der::asn1::OctetString;
        let (leaf, ca, id) = generated_id();
        assert!(cert_id_matches(&RustCrypto, &id, &leaf, &ca));

        let flip = |bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            bytes[0] ^= 1;
            OctetString::new(bytes).unwrap()
        };
        let mut name = id.clone();
        name.issuer_name_hash = flip(id.issuer_name_hash.as_bytes());
        let mut key = id.clone();
        key.issuer_key_hash = flip(id.issuer_key_hash.as_bytes());
        let mut serial = id.clone();
        serial.serial_number = x509_cert::serial_number::SerialNumber::new(&[0x7f]).unwrap();
        let mut algorithm = id.clone();
        algorithm.hash_algorithm.oid = ID_SHA256;
        for (label, wrong) in [
            ("name", name),
            ("key", key),
            ("serial", serial),
            ("algorithm", algorithm),
        ] {
            assert!(!cert_id_matches(&RustCrypto, &wrong, &leaf, &ca), "{label}");
        }
        // The right ID with the wrong issuer: the signer is not issued by itself.
        assert!(!cert_id_matches(&RustCrypto, &id, &leaf, &leaf));
    }

    #[test]
    fn a_responder_certificate_signed_with_an_unsupported_algorithm_is_named() {
        use rustls_pki_types::pem::PemObject;
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&fixture("ocsp/chain.pem"))
                .collect::<std::result::Result<_, _>>()
                .unwrap();
        // The response's signature does not cover the embedded responder
        // certificate. Change both copies of that certificate's signature
        // algorithm, the last two of three in the staple, from
        // sha256WithRSAEncryption to sha1WithRSAEncryption.
        let mut staple = fixture("ocsp/staples/delegated");
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let positions: Vec<usize> = (0..=staple.len() - oid.len())
            .filter(|&at| staple[at..at + oid.len()] == oid)
            .collect();
        assert_eq!(positions.len(), 3);
        for at in &positions[1..] {
            staple[at + oid.len() - 1] = 0x05;
        }
        let result = verify_staple(&RustCrypto, &staple, &chain[0], &chain[1], generated_time());
        assert_eq!(
            result,
            Err(Rejection::UnsupportedAlgorithm(
                "sha1WithRSAEncryption".to_owned()
            ))
        );
    }

    #[test]
    fn each_time_is_checked_against_now_and_the_others() {
        let skew = OCSP_CLOCK_SKEW.as_secs();
        let now = 2_000_000_000;
        assert_eq!(check_times(now, now, now + 3600, now), Ok(()));
        assert_eq!(check_times(now, now, now, now), Ok(()));
        assert_eq!(
            check_times(now + skew + 1, now, now + 3600, now),
            Err(Rejection::NotYetValid)
        );
        assert_eq!(
            check_times(now, now + skew + 1, now + 3600, now),
            Err(Rejection::NotYetValid)
        );
        assert_eq!(
            check_times(now, now + 60, now + 30, now),
            Err(Rejection::Expired)
        );
        assert_eq!(
            check_times(now - 7200, now - 7200, now - skew - 1, now),
            Err(Rejection::Expired)
        );
        assert_eq!(check_times(now + skew, now + skew, now + 3600, now), Ok(()));
        assert_eq!(check_times(now - 7200, now - 7200, now - skew, now), Ok(()));
    }

    #[test]
    fn hash_names_never_echo_the_identifier() {
        let id = |oid: &str| AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(oid),
            parameters: None,
        };
        assert_eq!(hash_name(&id("2.16.840.1.101.3.4.2.2")), "SHA-384");
        assert_eq!(hash_name(&id("1.2.3.4")), "(unrecognized)");
    }

    #[test]
    fn digest_requires_absent_or_null_parameters() {
        let mut algorithm = AlgorithmIdentifierOwned {
            oid: ID_SHA1,
            parameters: None,
        };
        assert!(digest(&RustCrypto, &algorithm, b"x").is_some());
        algorithm.parameters = Some(x509_cert::der::asn1::Null.into());
        assert!(digest(&RustCrypto, &algorithm, b"x").is_some());
        algorithm.parameters = Some(x509_cert::der::Any::from(
            x509_cert::der::asn1::OctetStringRef::new(b"x").unwrap(),
        ));
        assert!(digest(&RustCrypto, &algorithm, b"x").is_none());
    }
}
