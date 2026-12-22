// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Signature verification, digests, fingerprints, and constant-time comparison.
//!
//! Every digest and signature operation goes through [`CryptoProvider`], so the
//! cryptography library can be replaced without touching the code that decides
//! which records and certificates to trust.
//!
//! Certificate and OCSP signatures are checked by `rustls-webpki`, which does no
//! cryptography itself: [`CryptoProvider::signature_algorithms`] supplies one
//! adapter per supported pair of public key algorithm and signature algorithm.
//! For certificate chains, webpki selects the adapter. For OCSP staples,
//! `find_algorithm` selects it and passes it to webpki's `verify_signature`.
//! Both selectors match the two algorithm identifiers byte for byte.
//!
//! Records are checked in a fixed order: the key's fingerprint against the one
//! `sshd` offered, then the instance ID, then the OS user if the record names
//! one, then the expiry, then the signature.
//! A record failing any check is skipped. Nothing is written to stdout here;
//! verified keys are returned for the caller to write once, at the end.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::SubjectPublicKeyInfoRef;
use rsa::pkcs8::der::Decode;
use rsa::traits::PublicKeyParts;
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha2::digest::FixedOutputReset;
use sha2::digest::const_oid::AssociatedOid;
use sha2::{Digest, Sha256, Sha384, Sha512};
use ssh_key::PublicKey;
use subtle::ConstantTimeEq;

use crate::constants::FINGERPRINT_PREFIX;
use crate::error::{Error, Result};
use crate::parser::Record;

/// The validated leaf key and the record signature scheme it selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerKey {
    /// RSA-PSS with SHA-256, using a DER-encoded SubjectPublicKeyInfo.
    Rsa(Vec<u8>),
    /// ECDSA with SHA-384 and DER signatures, using a SEC1 P-384 point.
    EcdsaP384(Vec<u8>),
}

/// Digest and signature operations.
pub trait CryptoProvider {
    /// SHA-256 digest of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// SHA-1 digest of `data`. Used only to name certificates and identify
    /// them in OCSP responses, never to verify a signature.
    fn sha1(&self, data: &[u8]) -> [u8; 20];

    /// Whether `signature` is a valid RSA-PSS signature over `message`, using
    /// SHA-256, MGF1 with SHA-256 and a 32-byte salt, under the RSA public key
    /// of 2048 to 4096 bits in `public_key`, a DER-encoded `SubjectPublicKeyInfo`.
    fn verify_rsa_pss_sha256(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// Whether `signature` is a valid DER-encoded ECDSA signature over the SHA-384
    /// digest of `message`, under the SEC1 P-384 public key in `point`.
    fn verify_ecdsa_p384_sha384(&self, point: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// The certificate and OCSP signature algorithms this provider supports,
    /// for `rustls-webpki`.
    fn signature_algorithms(&self) -> &'static [&'static dyn SignatureVerificationAlgorithm];

    /// The size in bits of the RSA public key in `public_key`, a DER-encoded
    /// `SubjectPublicKeyInfo`, or `None` if it is not a usable RSA key of 2048
    /// to 4096 bits.
    fn rsa_key_bits(&self, public_key: &[u8]) -> Option<usize>;

    /// Whether `point` is a valid SEC1-encoded P-384 public key.
    fn p384_key_is_valid(&self, point: &[u8]) -> bool;
}

/// The provider built on the RustCrypto crates.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCrypto;

impl CryptoProvider for RustCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        sha1::Sha1::digest(data).into()
    }

    fn verify_rsa_pss_sha256(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        // `pss_verify` sets the salt length to the digest length, 32 bytes.
        rsa_spki_key(public_key)
            .is_some_and(|key| key.pss_verify::<Sha256>(message, signature).is_ok())
    }

    fn verify_ecdsa_p384_sha384(&self, point: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ecdsa_p384::<Sha384>(point, message, signature)
    }

    fn signature_algorithms(&self) -> &'static [&'static dyn SignatureVerificationAlgorithm] {
        SIGNATURE_ALGORITHMS
    }

    fn rsa_key_bits(&self, public_key: &[u8]) -> Option<usize> {
        rsa_spki_key(public_key).map(|key| key.n().bit_width() as usize)
    }

    fn p384_key_is_valid(&self, point: &[u8]) -> bool {
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok()
    }
}

// ---- Certificate and OCSP signature algorithms -----------------------------

/// One supported pair of public key algorithm and signature algorithm.
struct Adapter {
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    /// Verify `signature` over `message` under `public_key`, the content of the
    /// certificate's `subjectPublicKey` bit string. The message is not hashed.
    verify: fn(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool,
}

impl std::fmt::Debug for Adapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Adapter")
            .field("public_key", &self.public_key)
            .field("signature", &self.signature)
            .finish()
    }
}

impl SignatureVerificationAlgorithm for Adapter {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        if (self.verify)(public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

/// RSA keys with a modulus shorter than this many bits are rejected.
const MIN_RSA_KEY_BITS: u32 = 2048;

/// RSA keys with a modulus longer than this many bits are rejected. The `rsa`
/// crate alone would accept up to 8192 bits.
const MAX_RSA_KEY_BITS: u32 = 4096;

/// `sha256WithRSAEncryption` with its parameters absent rather than NULL. RFC
/// 4055 requires NULL but also requires verifiers to accept them absent.
const RSA_PKCS1_SHA256_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
/// `sha384WithRSAEncryption` with its parameters absent.
const RSA_PKCS1_SHA384_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
/// `sha512WithRSAEncryption` with its parameters absent.
const RSA_PKCS1_SHA512_ABSENT_PARAMS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

/// The RSA public key in `public_key`, a DER-encoded PKCS #1 `RSAPublicKey`, or
/// `None` if its modulus is not 2048 to 4096 bits long.
fn rsa_key(public_key: &[u8]) -> Option<RsaPublicKey> {
    RsaPublicKey::from_pkcs1_der(public_key)
        .ok()
        .filter(|key| (MIN_RSA_KEY_BITS..=MAX_RSA_KEY_BITS).contains(&key.n().bit_width()))
}

/// The RSA public key in `public_key`, a DER-encoded `SubjectPublicKeyInfo`,
/// under the same rules as [`rsa_key`]. Only an `rsaEncryption` key with NULL
/// parameters is accepted: the `rsa` crate would also decode an `id-RSASSA-PSS`
/// key.
fn rsa_spki_key(public_key: &[u8]) -> Option<RsaPublicKey> {
    let spki = SubjectPublicKeyInfoRef::from_der(public_key).ok()?;
    if spki.algorithm != rsa::pkcs1::ALGORITHM_ID {
        return None;
    }
    rsa_key(spki.subject_public_key.as_bytes()?)
}

fn verify_rsa_pkcs1<D>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    D: Digest + AssociatedOid,
{
    rsa_key(public_key).is_some_and(|key| key.pkcs1v15_verify::<D>(message, signature).is_ok())
}

/// RSA-PSS with MGF1 over the same digest and a salt as long as the digest,
/// which is what the matching `alg_id::RSA_PSS_*` identifier encodes.
fn verify_rsa_pss<D>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    D: Digest + FixedOutputReset,
{
    rsa_key(public_key).is_some_and(|key| key.pss_verify::<D>(message, signature).is_ok())
}

// ECDSA keys are SEC1 points and signatures are DER. Certificate issuers and
// OCSP responders choose the digest independently of the curve. ECDSA key records
// always use P-384 with SHA-384. Each helper hashes the message with the given digest
// and checks the signature against that hash.
fn verify_ecdsa_p256<D: Digest>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_sec1_bytes(public_key),
        Signature::from_der(signature),
    ) else {
        return false;
    };
    key.verify_prehash(&D::digest(message), &signature).is_ok()
}

fn verify_ecdsa_p384<D: Digest>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::{Signature, VerifyingKey};
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_sec1_bytes(public_key),
        Signature::from_der(signature),
    ) else {
        return false;
    };
    key.verify_prehash(&D::digest(message), &signature).is_ok()
}

static RSA_PKCS1_SHA256: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA256,
    verify: verify_rsa_pkcs1::<Sha256>,
};
static RSA_PKCS1_SHA384: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA384,
    verify: verify_rsa_pkcs1::<Sha384>,
};
static RSA_PKCS1_SHA512: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA512,
    verify: verify_rsa_pkcs1::<Sha512>,
};
static RSA_PKCS1_SHA256_ABSENT: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: RSA_PKCS1_SHA256_ABSENT_PARAMS,
    verify: verify_rsa_pkcs1::<Sha256>,
};
static RSA_PKCS1_SHA384_ABSENT: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: RSA_PKCS1_SHA384_ABSENT_PARAMS,
    verify: verify_rsa_pkcs1::<Sha384>,
};
static RSA_PKCS1_SHA512_ABSENT: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: RSA_PKCS1_SHA512_ABSENT_PARAMS,
    verify: verify_rsa_pkcs1::<Sha512>,
};
static RSA_PSS_SHA256: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA256,
    verify: verify_rsa_pss::<Sha256>,
};
static RSA_PSS_SHA384: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA384,
    verify: verify_rsa_pss::<Sha384>,
};
static RSA_PSS_SHA512: Adapter = Adapter {
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA512,
    verify: verify_rsa_pss::<Sha512>,
};
static ECDSA_P256_SHA256: Adapter = Adapter {
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA256,
    verify: verify_ecdsa_p256::<Sha256>,
};
static ECDSA_P256_SHA384: Adapter = Adapter {
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA384,
    verify: verify_ecdsa_p256::<Sha384>,
};
static ECDSA_P256_SHA512: Adapter = Adapter {
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA512,
    verify: verify_ecdsa_p256::<Sha512>,
};
static ECDSA_P384_SHA256: Adapter = Adapter {
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA256,
    verify: verify_ecdsa_p384::<Sha256>,
};
static ECDSA_P384_SHA384: Adapter = Adapter {
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA384,
    verify: verify_ecdsa_p384::<Sha384>,
};
static ECDSA_P384_SHA512: Adapter = Adapter {
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA512,
    verify: verify_ecdsa_p384::<Sha512>,
};

static SIGNATURE_ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PKCS1_SHA256_ABSENT,
    &RSA_PKCS1_SHA384_ABSENT,
    &RSA_PKCS1_SHA512_ABSENT,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P256_SHA512,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &ECDSA_P384_SHA512,
];

/// The SHA256 fingerprint of an `authorized_keys` line `<keytype> <base64>`,
/// in the form `ssh-keygen -l` prints: `SHA256:` then the unpadded base64 of
/// the SHA-256 digest of the decoded key blob.
///
/// The digest covers the key blob exactly as received. Returns `None` if the
/// blob does not decode, is not a well-formed key, is not an RSA or Ed25519
/// key, or holds a different key algorithm than the line names.
pub fn fingerprint(crypto: &dyn CryptoProvider, key_line: &str) -> Option<String> {
    let (key_type, encoded) = key_line.split_once(' ')?;
    let blob = STANDARD.decode(encoded).ok()?;
    let key = PublicKey::from_bytes(&blob).ok()?;
    // An OpenSSH certificate reports the algorithm of the key it certifies, so
    // the kind of key is checked, not only its algorithm.
    let supported = key.key_data().is_rsa() || key.key_data().is_ed25519();
    if !supported || key.algorithm().as_str() != key_type {
        return None;
    }
    let digest = crypto.sha256(&blob);
    Some(format!(
        "{FINGERPRINT_PREFIX}{}",
        STANDARD_NO_PAD.encode(digest)
    ))
}

/// Compare two fingerprints in constant time.
pub fn fingerprints_match(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// A record whose key matches the offered fingerprint.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    /// The parsed record.
    pub record: &'a Record,
}

/// Keep the records whose key matches `expected_fingerprint`.
///
/// If none match, returns [`Error::NoKeysVerified`] when a record's key has no
/// [`fingerprint`], and [`Error::NoMatchingKey`] otherwise, so the caller can
/// stop before any further metadata requests or certificate work.
pub fn select_candidates<'a>(
    crypto: &dyn CryptoProvider,
    records: &'a [Record],
    expected_fingerprint: &str,
) -> Result<Vec<Candidate<'a>>> {
    let (candidates, unusable) = match_keys(crypto, records, expected_fingerprint);
    require_match(candidates, unusable)
}

/// The records whose key matches `expected_fingerprint`, and the number of
/// records whose key has no fingerprint: malformed, or of an unsupported type.
pub(crate) fn match_keys<'a>(
    crypto: &dyn CryptoProvider,
    records: &'a [Record],
    expected_fingerprint: &str,
) -> (Vec<Candidate<'a>>, usize) {
    let mut candidates = Vec::new();
    let mut unusable = 0;
    for record in records {
        match fingerprint(crypto, &record.key) {
            Some(actual) if fingerprints_match(&actual, expected_fingerprint) => {
                candidates.push(Candidate { record });
            }
            Some(_) => {}
            None => unusable += 1,
        }
    }
    (candidates, unusable)
}

/// `candidates`, or if it is empty, [`Error::NoKeysVerified`] when any record
/// was `unusable` and [`Error::NoMatchingKey`] when none was.
pub(crate) fn require_match(
    candidates: Vec<Candidate<'_>>,
    unusable: usize,
) -> Result<Vec<Candidate<'_>>> {
    if !candidates.is_empty() {
        Ok(candidates)
    } else if unusable > 0 {
        Err(Error::NoKeysVerified)
    } else {
        Err(Error::NoMatchingKey)
    }
}

/// A key that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedKey {
    /// The `authorized_keys` line to give to `sshd`.
    pub key: String,
    /// The record's request ID, if present and safe to log.
    pub request_id: Option<String>,
    /// The record's IAM principal, if present and safe to log.
    pub caller: Option<String>,
}

impl VerifiedKey {
    /// The line logged when this key is given to `sshd`. Both clauses always
    /// appear, request ID first. A missing value is logged as empty.
    pub fn log_message(&self, fingerprint: &str) -> String {
        let request_id = self.request_id.as_deref().unwrap_or_default();
        let caller = self.caller.as_deref().unwrap_or_default();
        format!(
            "Providing ssh key from EC2 Instance Connect with fingerprint: {fingerprint}, \
             request-id: {request_id}, for IAM principal: {caller}"
        )
    }
}

/// What must be true of a candidate for its key to be trusted.
#[derive(Debug, Clone, Copy)]
pub struct Expectations<'a> {
    /// The instance ID fetched and confirmed for this host.
    pub instance_id: &'a str,
    /// The OS user `sshd` is authenticating. A record that names its user in
    /// `#User` must name exactly this one.
    pub username: &'a str,
    /// The current time, in seconds since the Unix epoch.
    pub now: i64,
    /// The public key extracted from the validated signer certificate.
    pub signer_public_key: &'a SignerKey,
}

/// Check each candidate's instance ID, OS user, expiry and signature, in that
/// order, and return the keys that pass. Returns [`Error::NoKeysVerified`] if none do.
pub fn verify_candidates(
    crypto: &dyn CryptoProvider,
    candidates: &[Candidate<'_>],
    expected: &Expectations<'_>,
) -> Result<Vec<VerifiedKey>> {
    let verified: Vec<VerifiedKey> = candidates
        .iter()
        .filter(|c| verify_one(crypto, c.record, expected))
        .map(|c| VerifiedKey {
            key: c.record.key.clone(),
            request_id: c.record.request_for_log().map(str::to_owned),
            caller: c.record.caller_for_log().map(str::to_owned),
        })
        .collect();
    if verified.is_empty() {
        Err(Error::NoKeysVerified)
    } else {
        Ok(verified)
    }
}

fn verify_one(crypto: &dyn CryptoProvider, record: &Record, expected: &Expectations<'_>) -> bool {
    if record.instance != expected.instance_id.as_bytes() {
        return false;
    }
    // A record issued for another OS user must not authorise this one. Compare
    // raw bytes in constant time: no case folding, trimming or normalisation.
    // A record without `#User` is accepted.
    if let Some(user) = &record.user
        && !bool::from(user.as_slice().ct_eq(expected.username.as_bytes()))
    {
        return false;
    }
    if record.timestamp <= expected.now {
        return false;
    }
    let Ok(signature) = STANDARD.decode(&record.signature) else {
        return false;
    };
    match expected.signer_public_key {
        SignerKey::Rsa(spki) => crypto.verify_rsa_pss_sha256(spki, &record.signed_data, &signature),
        SignerKey::EcdsaP384(point) => {
            crypto.verify_ecdsa_p384_sha384(point, &record.signed_data, &signature)
        }
    }
}

/// The bytes to write to stdout: each verified key on its own line.
pub fn stdout_bytes(keys: &[VerifiedKey]) -> Vec<u8> {
    let mut out = Vec::new();
    for key in keys {
        out.extend_from_slice(key.key.as_bytes());
        out.push(b'\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA/D62fjdgNsQ4WwT4WGN7T8eKt1f8ku8LXvds80HLRT";
    const ED25519_FP: &str = "SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk";

    #[test]
    fn fingerprint_matches_ssh_keygen() {
        assert_eq!(
            fingerprint(&RustCrypto, ED25519).as_deref(),
            Some(ED25519_FP)
        );
    }

    #[test]
    fn fingerprint_rejects_mismatched_type_and_bad_blobs() {
        let blob = ED25519.split_once(' ').unwrap().1;
        for line in [
            format!("ssh-rsa {blob}"),
            format!("ssh-ed25519 {}", &blob[..blob.len() - 4]),
            "ssh-ed25519 !!!!".to_owned(),
            "ssh-ed25519".to_owned(),
            format!("ecdsa-sha2-nistp256 {blob}"),
        ] {
            assert_eq!(fingerprint(&RustCrypto, &line), None, "{line}");
        }
    }

    #[test]
    fn fingerprint_rejects_unsupported_key_types() {
        // A well-formed ECDSA P-256 public key. The crate's ECDSA support is not
        // enabled, so it does not parse, and it is rejected either way.
        let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO7kh8CM5lLEYbtwUiqO47l69ZKvos1yV9AqWrD5TL5w7MzxV1ew+aDNywZpxI5l355jFYa/x8Kd63TgARp93BM=";
        assert_eq!(fingerprint(&RustCrypto, ecdsa), None);
    }

    #[test]
    fn fingerprint_rejects_an_openssh_certificate() {
        // An OpenSSH user certificate for an Ed25519 key. `ssh-key` decodes it
        // and reports its key as Ed25519.
        let blob = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDhxYKiMy+HteJn8X48PMKfTBPLnQSaVugYjeay5kHw3AAAAIJA4sIDudabHhfYLB2MBeXwyMRMxtPzjyWfwANdhCP34AAAAAAAAAAAAAAABAAAABHRlc3QAAAAMAAAACGVjMi11c2VyAAAAAGlVuQAAAAAAfgWSgAAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIG2Ou9UtZBoHhqxs5ksTVHEacYW63QPouXI25NUhqBCHAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAN+fNW1vq5xm1tzZVckDBDatxnqhuvi3oLtojFY6dHHLtTbYBCaV/DGfrBHlQBVjxO0nlCGxSsL4StfNEV3lkA";
        assert!(PublicKey::from_bytes(&STANDARD.decode(blob).unwrap()).is_ok());
        for key_type in ["ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"] {
            let line = format!("{key_type} {blob}");
            assert_eq!(fingerprint(&RustCrypto, &line), None, "{key_type}");
        }
    }

    #[test]
    fn fingerprint_comparison() {
        assert!(fingerprints_match(ED25519_FP, ED25519_FP));
        assert!(!fingerprints_match(
            ED25519_FP,
            "SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPj"
        ));
        assert!(!fingerprints_match(ED25519_FP, ""));
    }

    #[test]
    fn stdout_is_one_line_per_key() {
        let key = |k: &str| VerifiedKey {
            key: k.into(),
            request_id: None,
            caller: None,
        };
        assert_eq!(stdout_bytes(&[key("a"), key("b")]), b"a\nb\n");
        assert!(stdout_bytes(&[]).is_empty());
    }

    #[test]
    fn rsa_pss_rejects_a_key_that_is_not_rsa_der() {
        assert!(!RustCrypto.verify_rsa_pss_sha256(b"not der", b"m", b"s"));
    }

    /// A 2047-bit RSA public key, as a `SubjectPublicKeyInfo` and as PKCS #1, and
    /// its valid RSA-PSS SHA-256 signature over `message`.
    const RSA_2047_SPKI: &str = "MIIBITANBgkqhkiG9w0BAQEFAAOCAQ4AMIIBCQKCAQBsn7P3NQjraZkBRpdnZO9grt8e7Ig0ZO9TJZsNqFlEpbvw/woXCgLoWLrRPuliRLXhACtDRFXD78LGkCxL0zRZzYWJYHa42FFQKTiVoVgiEOOB7+c0yCPRYR5z4/In/YC/b6ygescsI8GGcAZRXZ2hK8dc6wuMnNYDNAqS/OSHDsBmLIKV/0N5VnOFt0Iowl2WPKQMHfDBrLGt3D2sGLUMoSr+xlZMjMh39gHeNkzgUK1doP1lNf2r95Wex0Ew2aOedI5ts60v1hHc/Q2FeOli4j/ewMsbqbn3QEVWI6Tmr6two+jXnpiuqXMvl1Q6RIvkxcivZ7h0pigJ8RsZsINVAgMBAAE=";
    const RSA_2047_PKCS1: &str = "MIIBCQKCAQBsn7P3NQjraZkBRpdnZO9grt8e7Ig0ZO9TJZsNqFlEpbvw/woXCgLoWLrRPuliRLXhACtDRFXD78LGkCxL0zRZzYWJYHa42FFQKTiVoVgiEOOB7+c0yCPRYR5z4/In/YC/b6ygescsI8GGcAZRXZ2hK8dc6wuMnNYDNAqS/OSHDsBmLIKV/0N5VnOFt0Iowl2WPKQMHfDBrLGt3D2sGLUMoSr+xlZMjMh39gHeNkzgUK1doP1lNf2r95Wex0Ew2aOedI5ts60v1hHc/Q2FeOli4j/ewMsbqbn3QEVWI6Tmr6two+jXnpiuqXMvl1Q6RIvkxcivZ7h0pigJ8RsZsINVAgMBAAE=";
    const RSA_2047_SIGNATURE: &str = "LpJlk1WpCCpHvgzF0oitqWg1FAyFjdNqTyqvXIBGBHsNC0bGwe1lDPHCLqB5eVbXx/ojGJcGaDQKUIhLmmTx4upNSD8P2ojokycMnuLyxx/BNQ5Ds5smDqRXrDGNcJHcUpO40pRSKpBVLPU5UI7jJ6xBumZ1Q3t+yndNH6opj0TRVr7nL4KLr2Y2sWENVDLWbeaq7BAfTSylN8VUHLK6k+UXP9v2uEKq71s5A/M+RN7AJGGukv9mzF1TKkc/cXTyGwB+86I9ToX5CA83r//g7mRKxPl4yU7Tngb7wSdI2Eo3tkrVbeKT0ETZRGhljB9C3I9pi7IZJej6szlUIHkIzw==";

    #[test]
    fn rsa_keys_shorter_than_2048_bits_are_rejected() {
        let spki = STANDARD.decode(RSA_2047_SPKI).unwrap();
        let pkcs1 = STANDARD.decode(RSA_2047_PKCS1).unwrap();
        let signature = STANDARD.decode(RSA_2047_SIGNATURE).unwrap();
        assert!(!RustCrypto.verify_rsa_pss_sha256(&spki, b"message", &signature));
        assert_eq!(RustCrypto.rsa_key_bits(&spki), None);
        assert!(rsa_key(&pkcs1).is_none());
    }

    /// A 2048-bit RSA public key, as a `SubjectPublicKeyInfo` and as PKCS #1, and
    /// its valid RSA-PSS SHA-256 signature over `message`. The last value is that
    /// signature plus the key's modulus.
    const RSA_2048_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxEE6mEZvAiRcdhFasBrUr9IRHs4IX6vTURHunHp68BLskqyCLZWC/RHVE6wr9rqlu9DVlWrTNGvS1R9cHf7EHoDS9XX9njbhPTzY/h9eHmBcgNcAkSmlJ8lmnW7Z0rafcSoZJiq3PnaeH2Asgda4OeOctqynkD19NJyjPhGD3oRPpBF8zg2eMYpUo5Rsred04X4kcvoUlSw9k4NVM3Cqx7yu4MFmnPsZwUB+jp2qLRBLn50onq7RM1u5VS/5AoB16g870wSfHB4/UT7OVQydciRFYpPDzhYSOtg/VDYJS/GGig5uh3TBD8Vbe64L77UXJNyKl0kEJhbCmC9JF0736wIDAQAB";
    const RSA_2048_PKCS1: &str = "MIIBCgKCAQEAxEE6mEZvAiRcdhFasBrUr9IRHs4IX6vTURHunHp68BLskqyCLZWC/RHVE6wr9rqlu9DVlWrTNGvS1R9cHf7EHoDS9XX9njbhPTzY/h9eHmBcgNcAkSmlJ8lmnW7Z0rafcSoZJiq3PnaeH2Asgda4OeOctqynkD19NJyjPhGD3oRPpBF8zg2eMYpUo5Rsred04X4kcvoUlSw9k4NVM3Cqx7yu4MFmnPsZwUB+jp2qLRBLn50onq7RM1u5VS/5AoB16g870wSfHB4/UT7OVQydciRFYpPDzhYSOtg/VDYJS/GGig5uh3TBD8Vbe64L77UXJNyKl0kEJhbCmC9JF0736wIDAQAB";
    const RSA_2048_SIGNATURE: &str = "GU9JOKC7H6ixH+8nXbRTJN+fda6pUv9fizhWSD7+fV5ASO8zgGuc9aElGaFBPo5lAd6W/r0kBACDVYH7gMv9cJAcRrQLQhOnF2IePDZsKmkj1ozPbESDQR7XT+x6s4biflj4OilwWF5wjQ3rhx7pxlluylscll6GSwzBYL+4PKGLWJ4KGVTMSyVon7VZQ3zOEKfVI28w3IUOKdfEmTRTbSgcsUT2a1sON1oqDIBot295mzlx+AWU08XqYt+ghSfmQAlmqK4PuREGWHsVkGA+1b2lTtJ5pd4PcGNMI2ZHljyYo8pKrFhrB2UpFnPYwp3kb5pEAdfT6hqMFa03+anSQw==";
    const RSA_2048_SIGNATURE_PLUS_MODULUS: &str = "3ZCD0OcqIc0NlgCCDc8n1LGwlHyxsqsy3EpE5Ll5bXEs25u1rgEf8rL6LU1tNUkKva9slCf3OGxWKqFXnsrBjxDvPCoI4EqIVJ73OlXKSMmAV2PP/W4oaOg97VtUhj2B74MRYFQnltUOrG4YCPWiAD0LgQfEJpwDf6lkntE8GyXa/K+G52JqfK+9Q0nF8WRC8iX5lmlFcbFLvVsZzKT+NOTLkgZdCFYn+Jqomx4S5H/FOtaalrRmByGjuA+Zh6hcKhiie7Ku1S9Fqbnj5WzcR+HqsWY9c/QhqzuLd5xQ4i4fLdi5M80sFyqEkiHkslL7lHbOmSDYEDFOrdyBEPjKLg==";

    #[test]
    fn rsa_keys_of_2048_bits_are_accepted() {
        let spki = STANDARD.decode(RSA_2048_SPKI).unwrap();
        let pkcs1 = STANDARD.decode(RSA_2048_PKCS1).unwrap();
        let signature = STANDARD.decode(RSA_2048_SIGNATURE).unwrap();
        assert!(RustCrypto.verify_rsa_pss_sha256(&spki, b"message", &signature));
        assert!(verify_rsa_pss::<Sha256>(&pkcs1, b"message", &signature));
        assert_eq!(RustCrypto.rsa_key_bits(&spki), Some(2048));
    }

    /// An RSA key with `modulus` and the exponent 65537, as PKCS #1 and as a
    /// `SubjectPublicKeyInfo`, for the modulus size limit test.
    fn rsa_key_der(modulus: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use rsa::pkcs1::{RsaPublicKeyRef, UintRef};
        use rsa::pkcs8::der::Encode;
        use rsa::pkcs8::der::asn1::BitStringRef;

        let pkcs1 = RsaPublicKeyRef {
            modulus: UintRef::new(modulus).unwrap(),
            public_exponent: UintRef::new(&[0x01, 0x00, 0x01]).unwrap(),
        }
        .to_der()
        .unwrap();
        let spki = SubjectPublicKeyInfoRef {
            algorithm: rsa::pkcs1::ALGORITHM_ID,
            subject_public_key: BitStringRef::from_bytes(&pkcs1).unwrap(),
        }
        .to_der()
        .unwrap();
        (pkcs1, spki)
    }

    #[test]
    fn rsa_keys_longer_than_4096_bits_are_rejected() {
        let (pkcs1, spki) = rsa_key_der(&[0xff; 512]);
        assert!(rsa_key(&pkcs1).is_some());
        assert_eq!(RustCrypto.rsa_key_bits(&spki), Some(4096));

        let (pkcs1, spki) = rsa_key_der(&[&[0x01][..], &[0xff; 512]].concat());
        assert!(rsa_key(&pkcs1).is_none());
        assert_eq!(RustCrypto.rsa_key_bits(&spki), None);
    }

    #[test]
    fn rsa_spki_must_be_rsa_encryption_with_null_parameters() {
        use rsa::pkcs8::ObjectIdentifier;
        use rsa::pkcs8::der::Encode;

        let der = STANDARD.decode(RSA_2048_SPKI).unwrap();
        let signature = STANDARD.decode(RSA_2048_SIGNATURE).unwrap();
        let pss = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

        let mut other_algorithm = SubjectPublicKeyInfoRef::from_der(&der).unwrap();
        other_algorithm.algorithm.oid = pss;
        let mut no_parameters = SubjectPublicKeyInfoRef::from_der(&der).unwrap();
        no_parameters.algorithm.parameters = None;
        // `id-RSASSA-PSS` without parameters, which the `rsa` crate alone decodes.
        let mut pss_key = SubjectPublicKeyInfoRef::from_der(&der).unwrap();
        pss_key.algorithm.oid = pss;
        pss_key.algorithm.parameters = None;

        for (name, spki) in [
            ("other algorithm", other_algorithm),
            ("no parameters", no_parameters),
            ("id-RSASSA-PSS", pss_key),
        ] {
            let spki = spki.to_der().unwrap();
            assert_eq!(RustCrypto.rsa_key_bits(&spki), None, "{name}");
            let verified = RustCrypto.verify_rsa_pss_sha256(&spki, b"message", &signature);
            assert!(!verified, "{name}");
        }
    }

    /// The `rsa` crate rejects a signature that is not below the modulus. Adding
    /// the modulus to a valid signature leaves its value modulo the modulus the
    /// same, so it would verify if that check were missing.
    #[test]
    fn rsa_pss_rejects_a_signature_not_below_the_modulus() {
        let spki = STANDARD.decode(RSA_2048_SPKI).unwrap();
        let pkcs1 = STANDARD.decode(RSA_2048_PKCS1).unwrap();
        let signature = STANDARD.decode(RSA_2048_SIGNATURE_PLUS_MODULUS).unwrap();
        assert!(!RustCrypto.verify_rsa_pss_sha256(&spki, b"message", &signature));
        assert!(!verify_rsa_pss::<Sha256>(&pkcs1, b"message", &signature));
    }

    const FP: &str = "SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8";
    const PREFIX: &str = "Providing ssh key from EC2 Instance Connect with fingerprint: SHA256:li8hFOlfs5NRW0zZcHa/t+0oHCO2PVWQVwng7Y0ZRZ8";

    fn key(request_id: Option<&str>, caller: Option<&str>) -> VerifiedKey {
        VerifiedKey {
            key: String::new(),
            request_id: request_id.map(str::to_owned),
            caller: caller.map(str::to_owned),
        }
    }

    #[test]
    fn log_message_has_the_request_id_then_the_caller() {
        assert_eq!(
            key(Some("req-1"), Some("principal")).log_message(FP),
            format!("{PREFIX}, request-id: req-1, for IAM principal: principal")
        );
    }

    #[test]
    fn log_message_keeps_both_clauses_when_a_value_is_missing() {
        assert_eq!(
            key(None, Some("principal")).log_message(FP),
            format!("{PREFIX}, request-id: , for IAM principal: principal")
        );
        assert_eq!(
            key(Some("req-1"), None).log_message(FP),
            format!("{PREFIX}, request-id: req-1, for IAM principal: ")
        );
        assert_eq!(
            key(Some(""), Some("principal")).log_message(FP),
            format!("{PREFIX}, request-id: , for IAM principal: principal")
        );
        assert_eq!(
            key(Some("req-1"), Some("")).log_message(FP),
            format!("{PREFIX}, request-id: req-1, for IAM principal: ")
        );
        let empty = format!("{PREFIX}, request-id: , for IAM principal: ");
        assert_eq!(key(None, None).log_message(FP), empty);
        assert_eq!(key(Some(""), Some("")).log_message(FP), empty);
    }
}
