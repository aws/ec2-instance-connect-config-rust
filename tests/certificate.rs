// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Signer chain validation against the committed certificate fixtures.

mod common;

use common::fixture;
use ec2_instance_connect::certificate::{TrustStore, ValidatedChain, validate_chain};
use ec2_instance_connect::constants::MAX_CHAIN_CERTIFICATES;
use ec2_instance_connect::crypto::{RustCrypto, SignerKey};
use ec2_instance_connect::error::Error;
use rustls_pki_types::UnixTime;
use rustls_pki_types::pem::PemObject;

const SIGNER: &str = "managed-ssh-signer.us-west-2.amazonaws.com";

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn store(rel: &str) -> TrustStore {
    TrustStore::from_paths(Some(&fixture(rel)), None)
}

fn validate(chain: &[u8], store: &TrustStore) -> Result<ValidatedChain, Error> {
    validate_chain(&RustCrypto, chain, SIGNER, store, UnixTime::now())
}

fn case(name: &str) -> Result<ValidatedChain, Error> {
    validate(
        &read(&format!("certs/{name}/chain.pem")),
        &store(&format!("certs/{name}/store.pem")),
    )
}

fn unsupported(algorithm: &str) -> Result<(), Error> {
    Err(Error::UnsupportedAlgorithm {
        algorithm: algorithm.into(),
    })
}

// ---- Supported algorithms ---------------------------------------------------------

#[test]
fn every_supported_algorithm_validates() {
    for name in [
        "rsa-pkcs1-sha256",
        "rsa-pkcs1-sha384",
        "rsa-pkcs1-sha512",
        "rsa-pss-sha256",
        "rsa-pss-sha384",
        "rsa-pss-sha512",
        "ecdsa-p256-sha256",
        "ecdsa-p256-sha384",
        "ecdsa-p256-sha512",
        "ecdsa-p384-sha256",
        "ecdsa-p384-sha384",
        "ecdsa-p384-sha512",
        "rsa-3072",
        "rsa-4096",
        "leaf-without-eku",
    ] {
        let chain = case(name).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(chain.path.len(), 2, "{name}");
    }
}

// ---- Unsupported algorithms, reported by name --------------------------------------

#[test]
fn every_excluded_algorithm_is_reported_by_name() {
    for (name, algorithm) in [
        ("sha1", "sha1WithRSAEncryption"),
        ("sha224", "sha224WithRSAEncryption"),
        ("ecdsa-p521-sha256", "ecdsa-with-SHA256 with ECDSA P-521"),
        ("ecdsa-p521-sha384", "ecdsa-with-SHA384 with ECDSA P-521"),
        ("ecdsa-p521-sha512", "ecdsa-with-SHA512 with ECDSA P-521"),
        ("secp256k1", "secp256k1"),
        ("ed25519", "id-Ed25519"),
        ("ed448", "id-Ed448"),
        ("dsa", "dsa-with-sha256"),
        ("pss-wrong-salt", "RSASSA-PSS with unsupported parameters"),
        ("pss-wrong-mgf1", "RSASSA-PSS with unsupported parameters"),
        ("pss-only-key", "RSASSA-PSS key"),
    ] {
        assert_eq!(case(name).map(|_| ()), unsupported(algorithm), "{name}");
        let message = case(name).unwrap_err().log_message().unwrap();
        assert!(
            message.contains(&format!(
                "the algorithm {algorithm} used to verify the signer certificate chain"
            )),
            "{message}"
        );
    }
}

#[test]
fn an_unknown_signature_algorithm_is_reported_without_its_identifier() {
    // Change the signer certificate's signature algorithm,
    // sha256WithRSAEncryption, to an arbitrary unassigned arc. The certificate
    // still parses, but no adapter recognises the algorithm.
    let pem = String::from_utf8(read("certs/rsa-pkcs1-sha256/chain.pem")).unwrap();
    let mut chain: Vec<Vec<u8>> = rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|c| c.unwrap().to_vec())
        .collect();
    set_rsa_signature_arc(&mut chain[0], 0x7f);
    let edited = to_pem(&chain);
    let result = validate(&edited, &store("certs/rsa-pkcs1-sha256/store.pem"));
    assert_eq!(result.map(|_| ()), unsupported("(unrecognized)"));
}

#[test]
fn a_genuinely_invalid_chain_is_not_reported_as_an_algorithm_gap() {
    for name in [
        "expired-intermediate",
        "expired-leaf",
        "not-yet-valid-leaf",
        "rsa-1024",
    ] {
        assert_eq!(
            case(name).map(|_| ()),
            Err(Error::ChainValidation),
            "{name}"
        );
    }
}

// ---- Path validation -------------------------------------------------------------------

#[test]
fn key_usage_and_extended_key_usage_are_enforced() {
    for name in [
        "leaf-client-auth-only",
        "leaf-without-digital-signature",
        "intermediate-without-cert-sign",
    ] {
        assert_eq!(
            case(name).map(|_| ()),
            Err(Error::ChainValidation),
            "{name}"
        );
    }
}

#[test]
fn self_signed_signer_is_rejected() {
    assert_eq!(
        case("self-signed-leaf").map(|_| ()),
        Err(Error::ChainValidation)
    );
}

#[test]
fn a_root_with_the_right_name_but_another_key_is_not_an_anchor() {
    assert_eq!(
        case("same-name-root").map(|_| ()),
        Err(Error::ChainValidation)
    );
}

#[test]
fn a_self_consistent_chain_with_its_own_root_is_rejected() {
    // The records chain is complete and correctly signed, including its own
    // root, but that root is not in the store.
    let result = validate(&read("records/pki/chain.pem"), &store("pki/ca.crt"));
    assert_eq!(result.map(|_| ()), Err(Error::ChainValidation));
}

#[test]
fn an_empty_store_trusts_nothing() {
    let result = validate(&read("records/pki/chain.pem"), &TrustStore::default());
    assert_eq!(result.map(|_| ()), Err(Error::ChainValidation));
}

fn records_chain() -> Vec<Vec<u8>> {
    rustls_pki_types::CertificateDer::pem_slice_iter(&read("records/pki/chain.pem"))
        .map(|c| c.unwrap().to_vec())
        .collect()
}

fn to_pem(chain: &[Vec<u8>]) -> Vec<u8> {
    use base64::Engine;
    let mut out = String::new();
    for der in chain {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out.into_bytes()
}

fn certs(rel: &str) -> Vec<Vec<u8>> {
    rustls_pki_types::CertificateDer::pem_slice_iter(&read(rel))
        .map(|c| c.unwrap().to_vec())
        .collect()
}

/// The last arc of sha1WithRSAEncryption, 1.2.840.113549.1.1.5.
const SHA1_WITH_RSA: u8 = 5;

/// Change a certificate's signature algorithm, sha256WithRSAEncryption
/// (1.2.840.113549.1.1.11), to 1.2.840.113549.1.1.`arc`, in the signed part
/// and in the outer copy, which must match.
fn set_rsa_signature_arc(der: &mut [u8], arc: u8) {
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let positions: Vec<usize> = (0..=der.len() - oid.len())
        .filter(|&at| der[at..at + oid.len()] == oid)
        .collect();
    assert_eq!(positions.len(), 2);
    for at in positions {
        der[at + oid.len() - 1] = arc;
    }
}

#[test]
fn an_unsupported_algorithm_off_the_path_is_ignored() {
    // The chain supplies a copy of the store's root, which the validated path
    // does not use.
    let mut chain = certs("certs/chain-includes-store-root/chain.pem");
    set_rsa_signature_arc(chain.last_mut().unwrap(), SHA1_WITH_RSA);
    let result = validate(
        &to_pem(&chain),
        &store("certs/chain-includes-store-root/store.pem"),
    );
    assert_eq!(result.map(|chain| chain.path.len()), Ok(2));
}

#[test]
fn an_invalid_chain_is_not_reported_as_an_algorithm_gap_off_the_path() {
    // webpki fails the expired leaf before it looks at any issuer.
    let mut chain = certs("certs/expired-leaf/chain.pem");
    let mut root = certs("certs/expired-leaf/store.pem").remove(0);
    set_rsa_signature_arc(&mut root, SHA1_WITH_RSA);
    chain.push(root);
    let result = validate(&to_pem(&chain), &store("certs/expired-leaf/store.pem"));
    assert_eq!(result.map(|_| ()), Err(Error::ChainValidation));
}

#[test]
fn an_invalid_chain_is_not_reported_as_an_algorithm_gap_on_another_branch() {
    // The store root has the chain root's name but another key, so the real
    // path has a bad signature. webpki also tries the appended SHA-1 copy of
    // the store root, which fails on its algorithm. The bad signature wins.
    let mut chain = certs("certs/same-name-root/chain.pem");
    let mut root = certs("certs/same-name-root/store.pem").remove(0);
    set_rsa_signature_arc(&mut root, SHA1_WITH_RSA);
    chain.push(root);
    let result = validate(&to_pem(&chain), &store("certs/same-name-root/store.pem"));
    assert_eq!(result.map(|_| ()), Err(Error::ChainValidation));
}

#[test]
fn incomplete_or_reordered_chains_are_rejected() {
    let [leaf, intermediate, root] = <[Vec<u8>; 3]>::try_from(records_chain()).unwrap();
    let records_store = store("records/pki/ca.crt");
    for (label, chain) in [
        ("leaf only", vec![leaf.clone()]),
        ("missing intermediate", vec![leaf.clone(), root.clone()]),
        (
            "intermediates out of order",
            vec![leaf.clone(), root.clone(), intermediate.clone()],
        ),
    ] {
        assert_eq!(
            validate(&to_pem(&chain), &records_store).map(|_| ()),
            Err(Error::ChainValidation),
            "{label}"
        );
    }
    // With the signer not first, the first certificate is not the signer.
    assert_eq!(
        validate(&to_pem(&[intermediate, leaf, root]), &records_store).map(|_| ()),
        Err(Error::SignerCommonNameMismatch)
    );
}

#[test]
fn malformed_pem_is_rejected() {
    let pem = String::from_utf8(read("records/pki/chain.pem")).unwrap();
    let records_store = store("records/pki/ca.crt");
    let truncated = &pem[..pem.len() / 2];
    let wrong_armour = pem.replacen("END CERTIFICATE", "END PRIVATE KEY", 1);
    let garbage = pem.replacen("\n", "\n!!!!\n", 3);
    for (label, input) in [
        ("truncated", truncated.to_owned()),
        ("wrong armour", wrong_armour),
        ("garbage in a block", garbage),
        ("empty", String::new()),
        ("no blocks", "not a certificate\n".to_owned()),
    ] {
        assert_eq!(
            validate(input.as_bytes(), &records_store).map(|_| ()),
            Err(Error::ChainValidation),
            "{label}"
        );
    }
}

#[test]
fn text_outside_the_pem_blocks_is_ignored() {
    let pem = format!(
        "a comment\n{}trailing text\n",
        String::from_utf8(read("records/pki/chain.pem")).unwrap()
    );
    assert!(validate(pem.as_bytes(), &store("records/pki/ca.crt")).is_ok());
}

#[test]
fn more_certificates_than_the_cap_exit_255() {
    let leaf = records_chain().remove(0);
    // A chain at the cap is read, and then fails on its order.
    let at_cap = validate(
        &to_pem(&vec![leaf.clone(); MAX_CHAIN_CERTIFICATES]),
        &store("records/pki/ca.crt"),
    );
    assert_eq!(at_cap.map(|_| ()), Err(Error::ChainValidation));
    let error = validate(
        &to_pem(&vec![leaf; MAX_CHAIN_CERTIFICATES + 1]),
        &store("records/pki/ca.crt"),
    )
    .unwrap_err();
    assert!(
        matches!(error, Error::ResponseLimitExceeded { .. }),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 255);
}

// ---- Common name and public key -------------------------------------------------------

#[test]
fn a_wrong_common_name_is_rejected() {
    assert_eq!(
        case("wrong-common-name").map(|_| ()),
        Err(Error::SignerCommonNameMismatch)
    );
}

#[test]
fn a_signer_with_two_common_names_is_rejected() {
    // The first common name is the expected one; a second must not be ignored.
    assert_eq!(
        case("two-common-names").map(|_| ()),
        Err(Error::SignerCommonNameMismatch)
    );
}

#[test]
fn common_name_comparison_is_exact() {
    let chain = read("records/pki/chain.pem");
    let records_store = store("records/pki/ca.crt");
    for expected in [
        "MANAGED-SSH-SIGNER.us-west-2.amazonaws.com",
        "managed-ssh-signer.us-west-2.amazonaws.co",
        "managed-ssh-signer.us-west-2.amazonaws.com.",
        "",
    ] {
        let result = validate_chain(
            &RustCrypto,
            &chain,
            expected,
            &records_store,
            UnixTime::now(),
        );
        assert_eq!(
            result.map(|_| ()),
            Err(Error::SignerCommonNameMismatch),
            "{expected:?}"
        );
    }
}

#[test]
fn a_p256_signer_is_rejected() {
    assert_eq!(
        case("signer-ecdsa-key").map(|_| ()),
        Err(Error::PublicKeyExtraction)
    );
}

// ---- Trust anchoring ---------------------------------------------------------------------

#[test]
fn a_cross_signed_root_validates_with_either_anchor() {
    let new_root = case("cross-signed-store-has-new-root").unwrap();
    assert_eq!(
        new_root.path.len(),
        2,
        "the cross-signed copy is off the path"
    );

    let old_root = case("cross-signed-store-has-old-root").unwrap();
    assert_eq!(
        old_root.path.len(),
        3,
        "the cross-signed copy is load-bearing"
    );

    assert!(case("cross-signed-store-has-both").is_ok());
}

#[test]
fn a_supplied_copy_of_the_anchor_needs_no_revocation_check() {
    let chain = case("chain-includes-store-root").unwrap();
    assert_eq!(chain.path.len(), 2);
    let anchor = rustls_pki_types::CertificateDer::pem_slice_iter(&read(
        "certs/chain-includes-store-root/store.pem",
    ))
    .next()
    .unwrap()
    .unwrap();
    assert_eq!(chain.anchor, anchor);
}

// ---- What validation hands on --------------------------------------------------------------

#[test]
fn the_records_signer_key_is_the_one_its_records_are_signed_with() {
    let chain = validate(&read("records/pki/chain.pem"), &store("records/pki/ca.crt")).unwrap();
    assert_eq!(
        chain.signer_public_key,
        SignerKey::Rsa(read("records/pki/signer.spki.der"))
    );
}

#[test]
fn each_p384_profile_yields_its_committed_signer_key() {
    use x509_cert::Certificate;
    use x509_cert::der::{Decode, Encode};

    let now = common::fixture_time(&["ecdsa"]);
    for (profile, signer_cn) in [
        ("rsa-issuer", "managed-ssh-signer.us-east-2.amazonaws.com"),
        ("ecdsa-issuer", "managed-ssh-signer.eu-west-1.amazonaws.com"),
    ] {
        let pki = format!("ecdsa/{profile}/pki");
        let chain = validate_chain(
            &RustCrypto,
            &read(&format!("{pki}/chain.pem")),
            signer_cn,
            &store(&format!("{pki}/ca.crt")),
            now,
        )
        .unwrap_or_else(|e| panic!("{profile}: {e}"));

        let der = read(&format!("{pki}/signer.spki.der"));
        let leaf = Certificate::from_der(&chain.path[0]).unwrap();
        let leaf_spki = leaf.tbs_certificate.subject_public_key_info;
        assert_eq!(der, leaf_spki.to_der().unwrap(), "{profile}");

        let point = leaf_spki.subject_public_key.as_bytes().unwrap();
        let expected = SignerKey::EcdsaP384(point.to_vec());
        assert_eq!(chain.signer_public_key, expected, "{profile}");
    }
}

#[test]
fn the_log_line_names_the_anchor_and_every_algorithm() {
    let chain = case("ecdsa-p384-sha384").unwrap();
    assert!(
        chain
            .log_message
            .contains("trust anchor CN=Root ecdsa-p384-sha384"),
        "{}",
        chain.log_message
    );
    assert!(
        chain
            .log_message
            .ends_with("chain: ecdsa-with-SHA384 RSA 2048, ecdsa-with-SHA384 ECDSA P-384"),
        "{}",
        chain.log_message
    );
    assert!(chain.log_message.contains("SPKI SHA-256 "));
}

#[test]
fn the_log_line_names_rsa_pss_with_supported_parameters() {
    let chain = case("rsa-pss-sha256").unwrap();
    assert!(
        chain.log_message.contains("chain: RSASSA-PSS RSA 2048"),
        "{}",
        chain.log_message
    );
}

/// The live signer chain validates against this host's own trust store. The
/// chain leads to `Amazon Root CA 1`, which is also cross-signed by `Starfield
/// Services Root Certificate Authority - G2`, so the store needs either root.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_platform_store_validates_the_live_chain() {
    let store = TrustStore::platform();
    assert!(!store.is_empty(), "no roots loaded from the platform store");
    let verify_at: u64 = std::fs::read_to_string(fixture("live/MANIFEST"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("verify_at="))
        .and_then(|v| v.parse().ok())
        .expect("verify_at in live/MANIFEST");
    let result = validate_chain(
        &RustCrypto,
        &read("live/chain.pem"),
        "managed-ssh-signer.us-west-2.amazonaws.com",
        &store,
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(verify_at)),
    );
    assert!(result.is_ok(), "{result:?}");
}
