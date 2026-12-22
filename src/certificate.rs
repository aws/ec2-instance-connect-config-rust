// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Signer certificate chain validation.
//!
//! The metadata service supplies the signer certificate followed by its
//! intermediates, as PEM. The chain is trusted only if it leads to a root in
//! the platform trust store; certificates in the supplied bundle are never
//! trusted on their own account. Checks run in this order:
//!
//! 1. The signer's common name is the one expected for this partition.
//! 2. The chain is in order and validates to a platform root: validity
//!    periods, basic constraints, key usage, extended key usage, signatures.
//!    A certificate off the validated path does not fail a chain that
//!    validates.
//! 3. If no path validates because of a signature algorithm the agent does
//!    not support, the first unsupported algorithm in the bundle is reported
//!    by name rather than as a broken chain.
//! 4. The signer's RSA or named P-384 public key selects the record verifier.
//!
//! Revocation of the validated path is checked separately, in [`crate::ocsp`].

use std::path::Path;

use const_oid::db::DB;
use const_oid::db::rfc5912::ID_RSASSA_PSS;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{AlgorithmIdentifier, CertificateDer, TrustAnchor, UnixTime, alg_id};
use webpki::{EndEntityCert, KeyUsage as ExtendedKeyUsage};
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader};
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::constants::{
    MACOS_TRUST_STORE_BUNDLE, MAX_CHAIN_CERTIFICATES, TRUST_STORE_BUNDLES, TRUST_STORE_DIRECTORY,
};
use crate::crypto::{CryptoProvider, SignerKey};
use crate::error::{Error, Result};
use crate::validation::sanitize_for_log;

const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

/// Roots the chain may lead to.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    certificates: Vec<CertificateDer<'static>>,
}

impl TrustStore {
    /// The platform trust store.
    ///
    /// On Linux, every certificate in the trust store directory plus the first
    /// bundle file that exists. On macOS, the system bundle. `SSL_CERT_FILE` and
    /// `SSL_CERT_DIR` are not read: an authentication helper's roots must not
    /// be settable through the environment. Other platforms have no store yet,
    /// so every chain fails.
    pub fn platform() -> Self {
        if cfg!(target_os = "linux") {
            let bundle = TRUST_STORE_BUNDLES
                .iter()
                .map(Path::new)
                .find(|path| path.is_file());
            Self::from_paths(bundle, Some(Path::new(TRUST_STORE_DIRECTORY)))
        } else if cfg!(target_os = "macos") {
            Self::from_paths(Some(Path::new(MACOS_TRUST_STORE_BUNDLE)), None)
        } else {
            Self::default()
        }
    }

    /// The certificates in a bundle file and a directory of PEM files.
    /// Unreadable files and malformed entries are skipped.
    pub fn from_paths(bundle: Option<&Path>, directory: Option<&Path>) -> Self {
        Self {
            certificates: rustls_native_certs::load_certs_from_paths(bundle, directory).certs,
        }
    }

    /// The number of certificates loaded.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Whether no certificates were loaded.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
}

/// A signer chain that validated to a platform root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedChain {
    /// The validated path from the signer certificate upwards, excluding the
    /// trust anchor. These are the certificates that need a revocation check.
    pub path: Vec<CertificateDer<'static>>,
    /// The trust store certificate the path ends at.
    pub anchor: CertificateDer<'static>,
    /// Every certificate the metadata service supplied, in order, including
    /// any that are not on the validated path.
    pub supplied: Vec<CertificateDer<'static>>,
    /// The public key used to verify record signatures.
    pub signer_public_key: SignerKey,
    /// A line for the system log naming the anchor and every algorithm used.
    pub log_message: String,
}

/// Validate the signer chain in `pem` against `store`.
pub fn validate_chain(
    crypto: &dyn CryptoProvider,
    pem: &[u8],
    expected_common_name: &str,
    store: &TrustStore,
    now: UnixTime,
) -> Result<ValidatedChain> {
    let chain = split_pem(pem)?;
    let parsed: Vec<Certificate> = chain
        .iter()
        .map(|der| Certificate::from_der(der).map_err(|_| Error::ChainValidation))
        .collect::<Result<_>>()?;
    let leaf = &parsed[0];

    if common_name(leaf) != Some(expected_common_name.as_bytes()) {
        return Err(Error::SignerCommonNameMismatch);
    }

    let in_order = parsed
        .windows(2)
        .all(|pair| pair[0].tbs_certificate.issuer == pair[1].tbs_certificate.subject);
    if !in_order {
        return Err(Error::ChainValidation);
    }

    let anchors: Vec<(&CertificateDer<'static>, TrustAnchor<'_>)> = store
        .certificates
        .iter()
        .filter_map(|der| webpki::anchor_from_trusted_cert(der).ok().map(|a| (der, a)))
        .collect();
    let anchor_list: Vec<TrustAnchor<'_>> = anchors.iter().map(|(_, a)| a.clone()).collect();
    let end_entity = EndEntityCert::try_from(&chain[0]).map_err(|_| Error::ChainValidation)?;
    let verified = end_entity
        .verify_for_usage(
            crypto.signature_algorithms(),
            &anchor_list,
            &chain[1..],
            now,
            ExtendedKeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|error| match error {
            // No path validated because of an unsupported algorithm: name it.
            webpki::Error::UnsupportedSignatureAlgorithmContext(_)
            | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                check_algorithms(crypto, &parsed, store)
                    .err()
                    .unwrap_or(Error::ChainValidation)
            }
            _ => Error::ChainValidation,
        })?;

    let mut path = vec![chain[0].clone()];
    path.extend(
        verified
            .intermediate_certificates()
            .map(|cert| cert.der().into_owned()),
    );
    let used = verified.anchor();
    let anchor = anchors
        .iter()
        .find(|(_, a)| {
            a.subject == used.subject && a.subject_public_key_info == used.subject_public_key_info
        })
        .map(|(der, _)| (*der).clone())
        .ok_or(Error::ChainValidation)?;

    check_key_usage(&path)?;

    let signer_public_key =
        extract_signer_key(crypto, &leaf.tbs_certificate.subject_public_key_info)?;

    let log_message = describe(crypto, &path, &anchor);
    Ok(ValidatedChain {
        path,
        anchor,
        supplied: chain,
        signer_public_key,
        log_message,
    })
}

/// Extract a usable RSA or named P-384 public key from the validated leaf.
/// The key selects the record signature verifier.
fn extract_signer_key(
    crypto: &dyn CryptoProvider,
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<SignerKey> {
    if contents(&spki.algorithm) == alg_id::ECDSA_P384.as_ref() {
        let point = spki
            .subject_public_key
            .as_bytes()
            .filter(|point| crypto.p384_key_is_valid(point))
            .ok_or(Error::PublicKeyExtraction)?;
        return Ok(SignerKey::EcdsaP384(point.to_vec()));
    }
    let der = spki.to_der().map_err(|_| Error::PublicKeyExtraction)?;
    if crypto.rsa_key_bits(&der).is_some() {
        return Ok(SignerKey::Rsa(der));
    }
    Err(Error::PublicKeyExtraction)
}

/// Split a PEM bundle into DER certificates. Text outside the PEM blocks is
/// ignored; a malformed block or an empty bundle fails.
fn split_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::ChainValidation)?;
    if chain.len() > MAX_CHAIN_CERTIFICATES {
        return Err(Error::ResponseLimitExceeded {
            limit: "too many certificates in the signer chain",
        });
    }
    if chain.is_empty() {
        return Err(Error::ChainValidation);
    }
    Ok(chain)
}

/// The value of the subject's common name, if there is exactly one.
pub(crate) fn common_name(cert: &Certificate) -> Option<&[u8]> {
    let names: Vec<_> = cert
        .tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|attribute| attribute.oid == COMMON_NAME)
        .collect();
    match names.as_slice() {
        [name] => Some(name.value.value()),
        _ => None,
    }
}

/// Run when path validation fails because of an unsupported algorithm, to
/// name it. Fail with [`Error::UnsupportedAlgorithm`] for the first
/// certificate in the chain that is signed with an algorithm, or under an
/// issuer key type, that no adapter supports. Issuers are looked up by name
/// among the supplied certificates and the trust store; a certificate whose
/// issuer is not found is checked only for its signature algorithm.
fn check_algorithms(
    crypto: &dyn CryptoProvider,
    chain: &[Certificate],
    store: &TrustStore,
) -> Result<()> {
    let roots: Vec<Certificate> = store
        .certificates
        .iter()
        .filter_map(|der| Certificate::from_der(der).ok())
        .collect();
    let algorithms = crypto.signature_algorithms();
    for cert in chain {
        let signature = &cert.signature_algorithm;
        let signature_id = contents(signature);
        if !algorithms
            .iter()
            .any(|a| a.signature_alg_id().as_ref() == signature_id.as_slice())
        {
            return Err(unsupported(signature, None));
        }
        let issuer_keys: Vec<&AlgorithmIdentifierOwned> = chain
            .iter()
            .chain(&roots)
            .filter(|issuer| issuer.tbs_certificate.subject == cert.tbs_certificate.issuer)
            .map(|issuer| &issuer.tbs_certificate.subject_public_key_info.algorithm)
            .collect();
        let supported = issuer_keys.iter().any(|key| {
            let key_id = contents(key);
            algorithms.iter().any(|a| {
                a.signature_alg_id().as_ref() == signature_id.as_slice()
                    && a.public_key_alg_id().as_ref() == key_id.as_slice()
            })
        });
        if !supported && let Some(key) = issuer_keys.first() {
            return Err(unsupported(signature, Some(key)));
        }
    }
    Ok(())
}

/// The DER contents of an algorithm identifier, without its `SEQUENCE` header:
/// the form `rustls-pki-types` identifiers take.
pub(crate) fn contents(algorithm: &AlgorithmIdentifierOwned) -> Vec<u8> {
    let der = algorithm.to_der().unwrap_or_default();
    let Ok(mut reader) = SliceReader::new(&der) else {
        return Vec::new();
    };
    Header::decode(&mut reader)
        .and_then(|header| reader.read_slice(header.length))
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

fn unsupported(
    signature: &AlgorithmIdentifierOwned,
    key: Option<&AlgorithmIdentifierOwned>,
) -> Error {
    Error::UnsupportedAlgorithm {
        algorithm: algorithm_name(signature, key),
    }
}

/// A fixed name for a signature algorithm, or for the pairing of a signature
/// algorithm and an issuer key type, for reporting an unsupported algorithm.
pub(crate) fn algorithm_name(
    signature: &AlgorithmIdentifierOwned,
    key: Option<&AlgorithmIdentifierOwned>,
) -> String {
    let key_name = key.and_then(|key| match contents(key).as_slice() {
        id if id == alg_id::ECDSA_P256K1.as_ref() => Some("secp256k1"),
        id if id == alg_id::ED448.as_ref() => Some("Ed448"),
        _ => match key.oid.to_string().as_str() {
            "1.2.840.10040.4.1" => Some("DSA"),
            "1.2.840.113549.1.1.10" => Some("RSASSA-PSS key"),
            _ => None,
        },
    });
    let signature_name = signature_name(signature);
    match (key_name, key) {
        (Some(name), _) => name.to_owned(),
        (None, Some(key)) => format!("{signature_name} with {}", key_type_name(key)),
        (None, None) => signature_name.to_owned(),
    }
}

/// A fixed name for a signature algorithm, from the `const-oid` database of
/// standard names. Never the raw identifier, which comes from the network.
/// RSASSA-PSS also depends on its parameters.
fn signature_name(signature: &AlgorithmIdentifierOwned) -> &'static str {
    if signature.oid == ID_RSASSA_PSS {
        let id = contents(signature);
        let supported = [
            alg_id::RSA_PSS_SHA256,
            alg_id::RSA_PSS_SHA384,
            alg_id::RSA_PSS_SHA512,
        ]
        .iter()
        .any(|known| known.as_ref() == id.as_slice());
        return if supported {
            "RSASSA-PSS"
        } else {
            "RSASSA-PSS with unsupported parameters"
        };
    }
    DB.by_oid(&signature.oid).unwrap_or("(unrecognized)")
}

/// A fixed name for a public key type.
fn key_type_name(key: &AlgorithmIdentifierOwned) -> &'static str {
    let id = contents(key);
    let known: [(AlgorithmIdentifier, &str); 5] = [
        (alg_id::RSA_ENCRYPTION, "RSA"),
        (alg_id::ECDSA_P256, "ECDSA P-256"),
        (alg_id::ECDSA_P384, "ECDSA P-384"),
        (alg_id::ECDSA_P521, "ECDSA P-521"),
        (alg_id::ED25519, "Ed25519"),
    ];
    known
        .iter()
        .find(|(alg, _)| alg.as_ref() == id.as_slice())
        .map_or("(unrecognized)", |(_, name)| name)
}

/// Where a certificate on the path carries a key usage extension, a CA must
/// be allowed to sign certificates and the signer must be allowed to sign.
fn check_key_usage(path: &[CertificateDer<'static>]) -> Result<()> {
    for (position, der) in path.iter().enumerate() {
        let cert = Certificate::from_der(der).map_err(|_| Error::ChainValidation)?;
        let extension = cert
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|extension| extension.extn_id == KEY_USAGE);
        let Some(extension) = extension else {
            continue;
        };
        let usage = KeyUsage::from_der(extension.extn_value.as_bytes())
            .map_err(|_| Error::ChainValidation)?;
        let allowed = if position == 0 {
            usage.digital_signature()
        } else {
            usage.key_cert_sign()
        };
        if !allowed {
            return Err(Error::ChainValidation);
        }
    }
    Ok(())
}

/// The log line naming the anchor, its key hash, and each certificate's
/// signature algorithm and key.
fn describe(
    crypto: &dyn CryptoProvider,
    path: &[CertificateDer<'static>],
    anchor: &CertificateDer<'static>,
) -> String {
    let anchor_cert = Certificate::from_der(anchor).ok();
    let subject = anchor_cert
        .as_ref()
        .map(|cert| cert.tbs_certificate.subject.to_string())
        .unwrap_or_default();
    let subject = sanitize_for_log(&subject).unwrap_or("(unprintable)");
    let spki_hash: String = anchor_cert
        .and_then(|cert| cert.tbs_certificate.subject_public_key_info.to_der().ok())
        .map(|spki| {
            crypto
                .sha256(&spki)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .unwrap_or_default();
    let certificates: Vec<String> = path
        .iter()
        .filter_map(|der| Certificate::from_der(der).ok())
        .map(|cert| {
            let spki = &cert.tbs_certificate.subject_public_key_info;
            let key = key_type_name(&spki.algorithm);
            let bits = spki
                .to_der()
                .ok()
                .and_then(|der| crypto.rsa_key_bits(&der))
                .map(|bits| format!(" {bits}"))
                .unwrap_or_default();
            format!("{} {key}{bits}", signature_name(&cert.signature_algorithm))
        })
        .collect();
    format!(
        "Signer chain validated to trust anchor {subject} (SPKI SHA-256 {spki_hash}); chain: {}",
        certificates.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RustCrypto;

    fn fixture(rel: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(rel)
    }

    #[test]
    fn a_p384_signer_needs_the_named_curve_and_a_valid_point() {
        let dir = fixture("ecdsa/rsa-issuer/pki");
        let mut spki = SubjectPublicKeyInfoOwned::from_der(
            &std::fs::read(dir.join("signer.spki.der")).unwrap(),
        )
        .unwrap();
        let explicit = SubjectPublicKeyInfoOwned::from_der(
            &std::fs::read(dir.join("explicit.spki.der")).unwrap(),
        )
        .unwrap();
        let point = spki.subject_public_key.as_bytes().unwrap();
        assert_eq!(
            extract_signer_key(&RustCrypto, &spki),
            Ok(SignerKey::EcdsaP384(point.to_vec()))
        );
        assert_eq!(explicit.subject_public_key, spki.subject_public_key);
        assert_eq!(
            extract_signer_key(&RustCrypto, &explicit),
            Err(Error::PublicKeyExtraction)
        );

        let mut invalid_point = spki.clone();
        invalid_point.subject_public_key =
            x509_cert::der::asn1::BitString::from_bytes(&[0]).unwrap();
        assert_eq!(
            extract_signer_key(&RustCrypto, &invalid_point),
            Err(Error::PublicKeyExtraction)
        );

        // (0, 0) has the right encoding length but is off the P-384 curve.
        let mut off_curve = [0u8; 97];
        off_curve[0] = 0x04;
        invalid_point.subject_public_key =
            x509_cert::der::asn1::BitString::from_bytes(&off_curve).unwrap();
        assert_eq!(
            extract_signer_key(&RustCrypto, &invalid_point),
            Err(Error::PublicKeyExtraction)
        );

        let named_curve = spki.algorithm.parameters.take();
        assert_eq!(
            extract_signer_key(&RustCrypto, &spki),
            Err(Error::PublicKeyExtraction)
        );
        // Keep the P-384 point and EC algorithm, but declare the P-256 named curve.
        spki.algorithm.parameters = Some(const_oid::db::rfc5912::SECP_256_R_1.into());
        assert_eq!(
            extract_signer_key(&RustCrypto, &spki),
            Err(Error::PublicKeyExtraction)
        );

        // Keep the valid curve and point to isolate the unknown algorithm OID.
        spki.algorithm.parameters = named_curve;
        spki.algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
        assert_eq!(
            extract_signer_key(&RustCrypto, &spki),
            Err(Error::PublicKeyExtraction)
        );
    }

    #[test]
    fn an_unsupported_pairing_under_a_store_root_is_named() {
        // The intermediate's issuer, a P-521 root, is only in the trust store.
        let pem = std::fs::read(fixture("certs/ecdsa-p521-sha256/chain.pem")).unwrap();
        let chain = split_pem(&pem).unwrap();
        let intermediate = Certificate::from_der(&chain[1]).unwrap();
        let store =
            TrustStore::from_paths(Some(&fixture("certs/ecdsa-p521-sha256/store.pem")), None);
        assert_eq!(
            check_algorithms(&RustCrypto, &[intermediate], &store),
            Err(Error::UnsupportedAlgorithm {
                algorithm: "ecdsa-with-SHA256 with ECDSA P-521".to_owned()
            })
        );
    }
}
