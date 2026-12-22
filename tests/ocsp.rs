// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSP staple verification: every authorisation, matching, status and time
//! case, against generated staples and against staples captured from a live
//! instance.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::mock_imds::{Endpoint, Failure, Fixture, MockImds};
use common::{fixture, fixture_time};
use ec2_instance_connect::certificate::{TrustStore, ValidatedChain, validate_chain};
use ec2_instance_connect::constants::{OCSP_CLOCK_SKEW, PROCESS_TIMEOUT};
use ec2_instance_connect::crypto::RustCrypto;
use ec2_instance_connect::error::Error;
use ec2_instance_connect::imds::ImdsClient;
use ec2_instance_connect::ocsp::{
    Rejection, Responder, StapleName, check_revocation, verify_path, verify_staple,
};
use rustls_pki_types::UnixTime;
use x509_cert::der::asn1::{BitString, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_ocsp::{BasicOcspResponse, OcspResponse};

const SIGNER_CN: &str = "managed-ssh-signer.us-west-2.amazonaws.com";

fn read(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn at(seconds: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(seconds))
}

fn chain(pem: &str, store: &[&str], now: UnixTime) -> ValidatedChain {
    let mut bundle = Vec::new();
    for rel in store {
        bundle.extend(read(rel));
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), bundle).unwrap();
    let store = TrustStore::from_paths(Some(file.path()), None);
    validate_chain(&RustCrypto, &read(pem), SIGNER_CN, &store, now).unwrap()
}

/// The generated chain: signer, intermediate, root, validated to the root.
fn generated() -> ValidatedChain {
    let chain = chain(
        "ocsp/chain.pem",
        &["ocsp/store.pem"],
        fixture_time(&["ocsp"]),
    );
    assert_eq!(chain.path.len(), 2);
    chain
}

/// Verify the generated staple `case` for the signer certificate.
fn check(case: &str) -> Result<Responder, Rejection> {
    check_at(case, fixture_time(&["ocsp"]))
}

fn check_at(case: &str, now: UnixTime) -> Result<Responder, Rejection> {
    let chain = generated();
    let staple = read(&format!("ocsp/staples/{case}"));
    verify_staple(&RustCrypto, &staple, &chain.path[0], &chain.path[1], now)
}

fn check_bytes(staple: &[u8]) -> Result<Responder, Rejection> {
    let chain = generated();
    verify_staple(
        &RustCrypto,
        staple,
        &chain.path[0],
        &chain.path[1],
        fixture_time(&["ocsp"]),
    )
}

// ---- Accepted ------------------------------------------------------------------

#[test]
fn responses_from_the_issuer_and_authorised_delegates_are_accepted() {
    for (case, responder) in [
        ("issuer-by-name", Responder::IssuerByName),
        ("issuer-by-key", Responder::IssuerByKey),
        ("delegated", Responder::Delegated),
        ("delegated-by-key", Responder::Delegated),
        ("delegated-p256", Responder::Delegated),
        ("delegated-rsa-pss", Responder::Delegated),
        ("delegated-sha384", Responder::Delegated),
        ("delegated-no-key-usage", Responder::Delegated),
        ("extra-certificates", Responder::Delegated),
        ("certid-sha256", Responder::IssuerByName),
    ] {
        assert_eq!(check(case), Ok(responder), "{case}");
    }
}

// ---- Rejected ------------------------------------------------------------------

#[test]
fn unauthorised_responders_are_rejected() {
    for (case, rejection) in [
        (
            "responder-no-ocsp-signing",
            Rejection::ResponderNotAuthorised,
        ),
        ("responder-from-root", Rejection::ResponderNotAuthorised),
        ("responder-from-other", Rejection::ResponderNotAuthorised),
        ("responder-expired", Rejection::ResponderNotAuthorised),
        ("responder-ca", Rejection::ResponderNotAuthorised),
        ("responder-no-nocheck", Rejection::ResponderLacksNoCheck),
        (
            "responder-no-digital-signature",
            Rejection::ResponderCannotSign,
        ),
        (
            "no-responder-certificate",
            Rejection::NoResponderCertificate,
        ),
    ] {
        assert_eq!(check(case), Err(rejection), "{case}");
    }
}

#[test]
fn status_and_matching_failures_are_rejected() {
    for (case, rejection) in [
        ("revoked", Rejection::Revoked),
        ("unknown", Rejection::Unknown),
        ("no-next-update", Rejection::NoNextUpdate),
        ("other-certificate", Rejection::NoMatchingEntry),
        ("several-entries", Rejection::NotOneEntry),
        ("repeated-entry", Rejection::NotOneEntry),
        ("malformed-request", Rejection::NotSuccessful),
    ] {
        assert_eq!(check(case), Err(rejection), "{case}");
    }
}

#[test]
fn unsupported_algorithms_are_named() {
    assert_eq!(
        check("sha1-signature"),
        Err(Rejection::UnsupportedAlgorithm(
            "sha1WithRSAEncryption".into()
        ))
    );
    assert_eq!(
        check("certid-sha384"),
        Err(Rejection::UnsupportedAlgorithm("SHA-384".into()))
    );
    assert_eq!(
        check("delegated-ed25519"),
        Err(Rejection::UnsupportedAlgorithm("id-Ed25519".into()))
    );
}

#[test]
fn a_responder_signed_with_an_algorithm_for_another_key_type_is_named() {
    // The delegated responder's issuer has an RSA key. Claim ecdsa-with-SHA256
    // in both copies of the responder certificate's signature algorithm.
    let staple = read("ocsp/staples/delegated");
    let mut basic = basic_of(&staple);
    let ecdsa = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let responder = &mut basic.certs.as_mut().unwrap()[0];
    responder.signature_algorithm = ecdsa.clone();
    responder.tbs_certificate.signature = ecdsa;
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::UnsupportedAlgorithm(
            "ecdsa-with-SHA256 with RSA".into()
        ))
    );
}

#[test]
fn malformed_staples_are_rejected() {
    let good = read("ocsp/staples/issuer-by-name");
    let mut trailing = good.clone();
    trailing.push(0);
    for bad in [&[][..], b"not der", &good[..good.len() / 2], &trailing] {
        assert_eq!(check_bytes(bad), Err(Rejection::Malformed));
    }
}

/// Re-encode `staple` with its basic response replaced by `basic`.
fn with_basic(staple: &[u8], basic: &BasicOcspResponse) -> Vec<u8> {
    let mut response = OcspResponse::from_der(staple).unwrap();
    let bytes = response.response_bytes.as_mut().unwrap();
    bytes.response = OctetString::new(basic.to_der().unwrap()).unwrap();
    response.to_der().unwrap()
}

fn basic_of(staple: &[u8]) -> BasicOcspResponse {
    let response = OcspResponse::from_der(staple).unwrap();
    BasicOcspResponse::from_der(response.response_bytes.unwrap().response.as_bytes()).unwrap()
}

#[test]
fn response_type_other_than_basic_is_rejected() {
    let staple = read("ocsp/staples/issuer-by-name");
    let mut response = OcspResponse::from_der(&staple).unwrap();
    response.response_bytes.as_mut().unwrap().response_type =
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
    assert_eq!(
        check_bytes(&response.to_der().unwrap()),
        Err(Rejection::NotBasic)
    );
}

#[test]
fn tampered_signature_or_data_is_rejected() {
    let staple = read("ocsp/staples/issuer-by-name");
    let mut basic = basic_of(&staple);
    let mut signature = basic.signature.raw_bytes().to_vec();
    signature[10] ^= 1;
    basic.signature = BitString::from_bytes(&signature).unwrap();
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::BadSignature)
    );

    let mut basic = basic_of(&staple);
    basic.tbs_response_data.responses[0].cert_status =
        x509_ocsp::CertStatus::Unknown(x509_cert::der::asn1::Null);
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::BadSignature)
    );
}

#[test]
fn critical_extensions_are_rejected() {
    use x509_cert::ext::Extension;
    let staple = read("ocsp/staples/issuer-by-name");
    let extension = Extension {
        extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1"),
        critical: true,
        extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
    };

    let mut basic = basic_of(&staple);
    basic.tbs_response_data.response_extensions = Some(vec![extension.clone()]);
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::CriticalExtension)
    );

    let mut basic = basic_of(&staple);
    basic.tbs_response_data.responses[0].single_extensions = Some(vec![extension.clone()]);
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::CriticalExtension)
    );

    // Not critical: ignored, so the result is the unchanged signature failing.
    let mut basic = basic_of(&staple);
    basic.tbs_response_data.response_extensions = Some(vec![Extension {
        critical: false,
        ..extension.clone()
    }]);
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::BadSignature)
    );

    let mut basic = basic_of(&staple);
    basic.tbs_response_data.responses[0].single_extensions = Some(vec![Extension {
        critical: false,
        ..extension
    }]);
    assert_eq!(
        check_bytes(&with_basic(&staple, &basic)),
        Err(Rejection::BadSignature)
    );
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

/// Return the tag, contents and bytes after the DER element. Test inputs only.
fn element(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, header) = match der[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (der[2] as usize, 3),
        0x82 => (((der[2] as usize) << 8) | der[3] as usize, 4),
        _ => panic!("unexpected length form"),
    };
    (
        der[0],
        &der[header..header + length],
        &der[header + length..],
    )
}

/// A response whose data carries the default version explicitly, which DER
/// forbids. The parser accepts it and drops it on re-encoding, so the signed
/// bytes and the parsed structure no longer correspond.
#[test]
fn response_data_not_in_der_is_rejected() {
    let staple = read("ocsp/staples/issuer-by-name");
    let response = OcspResponse::from_der(&staple).unwrap();
    let basic = response
        .response_bytes
        .as_ref()
        .unwrap()
        .response
        .as_bytes();
    let (_, body, _) = element(basic);
    let (_, data, rest) = element(body);
    let mut explicit = vec![0xa0, 0x03, 0x02, 0x01, 0x00];
    explicit.extend_from_slice(data);
    let mut new_body = tlv(0x30, &explicit);
    new_body.extend_from_slice(rest);
    let mut response = response.clone();
    response.response_bytes.as_mut().unwrap().response =
        OctetString::new(tlv(0x30, &new_body)).unwrap();
    assert_eq!(
        check_bytes(&response.to_der().unwrap()),
        Err(Rejection::NotDer)
    );
}

// ---- Time ----------------------------------------------------------------------

fn times(case: &str) -> (u64, u64, u64) {
    let basic = basic_of(&read(&format!("ocsp/staples/{case}")));
    let data = &basic.tbs_response_data;
    let secs = |t: x509_ocsp::OcspGeneralizedTime| {
        x509_cert::der::asn1::GeneralizedTime::from(t)
            .to_unix_duration()
            .as_secs()
    };
    let entry = &data.responses[0];
    (
        secs(data.produced_at),
        secs(entry.this_update),
        secs(entry.next_update.unwrap()),
    )
}

#[test]
fn responses_are_current_within_the_clock_skew() {
    let skew = OCSP_CLOCK_SKEW.as_secs();
    let (produced, this_update, next_update) = times("issuer-by-name");
    let earliest = produced.max(this_update);
    assert!(check_at("issuer-by-name", at(earliest - skew)).is_ok());
    assert_eq!(
        check_at("issuer-by-name", at(earliest - skew - 1)),
        Err(Rejection::NotYetValid)
    );
    assert!(check_at("issuer-by-name", at(next_update + skew)).is_ok());
    assert_eq!(
        check_at("issuer-by-name", at(next_update + skew + 1)),
        Err(Rejection::Expired)
    );
}

// ---- The validated path ----------------------------------------------------------

/// Base64 staples for the generated chain: `leaf` for the signer and `ca` for
/// the intermediate, keyed by staple name.
fn generated_staples(chain: &ValidatedChain, leaf: &str, ca: &str) -> HashMap<String, Vec<u8>> {
    let name = |i: usize| StapleName::for_certificate(&RustCrypto, &chain.path[i]);
    HashMap::from([
        (
            name(0).as_str().to_owned(),
            STANDARD
                .encode(read(&format!("ocsp/staples/{leaf}")))
                .into(),
        ),
        (
            name(1).as_str().to_owned(),
            STANDARD
                .encode(read(&format!("ocsp/ca-staples/{ca}")))
                .into(),
        ),
    ])
}

fn index_of(staples: &HashMap<String, Vec<u8>>) -> Vec<StapleName> {
    let mut names: Vec<&String> = staples.keys().collect();
    names.sort();
    names
        .into_iter()
        .map(|n| StapleName::parse(n.as_bytes()).unwrap())
        .collect()
}

fn run_path(
    chain: &ValidatedChain,
    staples: &HashMap<String, Vec<u8>>,
    index: &[StapleName],
    now: UnixTime,
) -> (Result<(), Error>, Vec<String>) {
    let mut fetched = Vec::new();
    let result = verify_path(
        &RustCrypto,
        chain,
        index,
        |name| {
            fetched.push(name.as_str().to_owned());
            Ok(staples[name.as_str()].clone())
        },
        now,
    );
    (result, fetched)
}

#[test]
fn every_certificate_on_the_path_needs_a_good_staple() {
    let chain = generated();
    let staples = generated_staples(&chain, "delegated", "good");
    let (result, fetched) = run_path(
        &chain,
        &staples,
        &index_of(&staples),
        fixture_time(&["ocsp"]),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(fetched.len(), 2);
}

#[test]
fn a_failing_staple_names_its_certificate() {
    let chain = generated();
    let staples = generated_staples(&chain, "delegated", "revoked");
    let (result, fetched) = run_path(
        &chain,
        &staples,
        &index_of(&staples),
        fixture_time(&["ocsp"]),
    );
    assert_eq!(fetched.len(), 2);
    assert_eq!(
        verify_staple(
            &RustCrypto,
            &read("ocsp/ca-staples/revoked"),
            &chain.path[1],
            &chain.anchor,
            fixture_time(&["ocsp"]),
        ),
        Err(Rejection::Revoked)
    );
    let e = result.unwrap_err();
    assert_eq!(
        e,
        Error::Revocation {
            common_name: "Intermediate ocsp".into()
        }
    );
    assert_eq!(e.exit_code(), 1);
    assert_eq!(
        e.log_message().unwrap(),
        "EC2 Instance Connect could not verify certificate Intermediate ocsp has not been revoked. No keys have been trusted."
    );

    let staples = generated_staples(&chain, "revoked", "good");
    let (result, fetched) = run_path(
        &chain,
        &staples,
        &index_of(&staples),
        fixture_time(&["ocsp"]),
    );
    assert_eq!(
        result,
        Err(Error::Revocation {
            common_name: SIGNER_CN.into()
        })
    );
    assert_eq!(fetched.len(), 1, "stops at the first failure");
}

#[test]
fn a_certificate_missing_from_the_index_fails_without_a_request() {
    let chain = generated();
    let staples = generated_staples(&chain, "delegated", "good");
    let ca_only: Vec<StapleName> = index_of(&staples)
        .into_iter()
        .filter(|n| *n != StapleName::for_certificate(&RustCrypto, &chain.path[0]))
        .collect();
    for index in [&ca_only[..], &[]] {
        let (result, fetched) = run_path(&chain, &staples, index, fixture_time(&["ocsp"]));
        assert_eq!(
            result,
            Err(Error::Revocation {
                common_name: SIGNER_CN.into()
            })
        );
        assert!(fetched.is_empty());
    }
}

#[test]
fn an_index_without_the_intermediate_fails_naming_it() {
    let chain = generated();
    let staples = generated_staples(&chain, "delegated", "good");
    let leaf = StapleName::for_certificate(&RustCrypto, &chain.path[0]);
    let leaf_only: Vec<StapleName> = index_of(&staples)
        .into_iter()
        .filter(|n| *n == leaf)
        .collect();
    let (result, fetched) = run_path(&chain, &staples, &leaf_only, fixture_time(&["ocsp"]));
    assert_eq!(
        result,
        Err(Error::Revocation {
            common_name: "Intermediate ocsp".into()
        })
    );
    assert_eq!(fetched, [leaf.as_str()]);
}

#[test]
fn a_staple_that_is_not_base64_fails_as_a_revocation_failure() {
    let chain = generated();
    let mut staples = generated_staples(&chain, "delegated", "good");
    let leaf = StapleName::for_certificate(&RustCrypto, &chain.path[0]);
    let index = index_of(&staples);
    staples.insert(leaf.as_str().to_owned(), b"!!not base64!!".to_vec());
    let (result, fetched) = run_path(&chain, &staples, &index, fixture_time(&["ocsp"]));
    assert_eq!(
        result,
        Err(Error::Revocation {
            common_name: SIGNER_CN.into()
        })
    );
    assert_eq!(fetched, [leaf.as_str()]);
}

#[test]
fn a_staple_with_a_final_newline_is_accepted() {
    let chain = generated();
    let mut staples = generated_staples(&chain, "delegated", "good");
    for body in staples.values_mut() {
        body.push(b'\n');
    }
    let (result, fetched) = run_path(
        &chain,
        &staples,
        &index_of(&staples),
        fixture_time(&["ocsp"]),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(fetched.len(), 2);
}

#[test]
fn an_unsupported_algorithm_fails_by_name() {
    let chain = generated();
    let staples = generated_staples(&chain, "sha1-signature", "good");
    let (result, _) = run_path(
        &chain,
        &staples,
        &index_of(&staples),
        fixture_time(&["ocsp"]),
    );
    let e = result.unwrap_err();
    assert_eq!(
        e,
        Error::UnsupportedAlgorithm {
            algorithm: "sha1WithRSAEncryption".into()
        }
    );
    assert_eq!(e.exit_code(), 1);
    assert!(
        e.log_message()
            .unwrap()
            .contains("does not support the algorithm sha1WithRSAEncryption"),
        "{e:?}"
    );
}

// ---- Live staples ------------------------------------------------------------------

fn live_time() -> u64 {
    std::fs::read_to_string(fixture("live/MANIFEST"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("verify_at="))
        .and_then(|v| v.parse().ok())
        .expect("verify_at in live/MANIFEST")
}

fn live_staples() -> HashMap<String, Vec<u8>> {
    let dir = fixture("live/staples");
    std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, STANDARD.encode(std::fs::read(&path).unwrap()).into())
        })
        .collect()
}

fn live_index() -> Vec<StapleName> {
    ec2_instance_connect::ocsp::parse_index(&read("live/index")).unwrap()
}

/// On a host that trusts Amazon Root CA 1 directly, the path ends there and
/// its own staple is not needed. Two of the three staples are fetched.
#[test]
fn live_staples_verify_when_the_store_holds_both_roots() {
    let now = at(live_time());
    let chain = chain(
        "live/chain.pem",
        &[
            "live/roots/amazon-root-ca-1.pem",
            "live/roots/starfield-services-root-g2.pem",
        ],
        now,
    );
    assert_eq!(chain.path.len(), 2);
    let (result, fetched) = run_path(&chain, &live_staples(), &live_index(), now);
    assert_eq!(result, Ok(()));
    assert_eq!(fetched.len(), 2);
}

/// With only the older root, the cross-signed Amazon Root CA 1 is on the path
/// too, and its staple is signed by a delegate of that older root.
#[test]
fn live_staples_verify_through_the_cross_signed_root() {
    let now = at(live_time());
    let chain = chain(
        "live/chain.pem",
        &["live/roots/starfield-services-root-g2.pem"],
        now,
    );
    assert_eq!(chain.path.len(), 3);
    let (result, fetched) = run_path(&chain, &live_staples(), &live_index(), now);
    assert_eq!(result, Ok(()));
    assert_eq!(fetched.len(), 3);

    let staples = live_staples();
    let responders: Vec<Responder> = chain
        .path
        .iter()
        .enumerate()
        .map(|(i, cert)| {
            let issuer = chain.path.get(i + 1).unwrap_or(&chain.anchor);
            let name = StapleName::for_certificate(&RustCrypto, cert);
            let der = STANDARD.decode(&staples[name.as_str()]).unwrap();
            verify_staple(&RustCrypto, &der, cert, issuer, now).unwrap()
        })
        .collect();
    assert_eq!(
        responders,
        [
            Responder::IssuerByKey,
            Responder::Delegated,
            Responder::Delegated
        ],
        "the live set has one issuer-signed and two delegated staples"
    );
}

/// One live staple was produced 16 minutes after its this update. Between the
/// two times, only its produced-at time can make it not yet valid.
#[test]
fn a_live_staple_is_not_valid_before_it_was_produced() {
    let chain = chain(
        "live/chain.pem",
        &["live/roots/amazon-root-ca-1.pem"],
        at(live_time()),
    );
    let name = "AC998E2A7FB623421784E4C6491F5E14028BCC14";
    let der = STANDARD.decode(&live_staples()[name]).unwrap();
    let position = chain
        .path
        .iter()
        .position(|cert| StapleName::for_certificate(&RustCrypto, cert).as_str() == name)
        .unwrap();
    let issuer = chain.path.get(position + 1).unwrap_or(&chain.anchor);
    let data = basic_of(&der).tbs_response_data;
    let secs = |t: x509_ocsp::OcspGeneralizedTime| {
        x509_cert::der::asn1::GeneralizedTime::from(t)
            .to_unix_duration()
            .as_secs()
    };
    let (produced, this_update) = (secs(data.produced_at), secs(data.responses[0].this_update));
    let skew = OCSP_CLOCK_SKEW.as_secs();
    assert!(produced > this_update);
    let verify =
        |now: u64| verify_staple(&RustCrypto, &der, &chain.path[position], issuer, at(now));
    assert!(verify(produced - skew).is_ok());
    assert_eq!(verify(produced - skew - 1), Err(Rejection::NotYetValid));
}

#[test]
fn live_staples_expire() {
    let now = at(live_time());
    let chain = chain("live/chain.pem", &["live/roots/amazon-root-ca-1.pem"], now);
    let later = at(live_time() + 8 * 86_400);
    assert_eq!(
        run_path(&chain, &live_staples(), &live_index(), now).0,
        Ok(())
    );
    let (result, fetched) = run_path(&chain, &live_staples(), &live_index(), later);
    assert_eq!(
        result,
        Err(Error::Revocation {
            common_name: SIGNER_CN.into()
        })
    );
    assert_eq!(fetched.len(), 1);
    let leaf = StapleName::for_certificate(&RustCrypto, &chain.path[0]);
    let der = STANDARD.decode(&live_staples()[leaf.as_str()]).unwrap();
    assert_eq!(
        verify_staple(&RustCrypto, &der, &chain.path[0], &chain.path[1], later),
        Err(Rejection::Expired)
    );
}

// ---- Through the metadata service ------------------------------------------------

const TOKEN_PATH: &str = "/latest/api/token";
const INDEX_PATH: &str = "/latest/meta-data/managed-ssh-keys/signer-ocsp";

/// The index lists the staples for the path, plus the supplied root's name
/// when `with_root` is set. The root is not on the path, so no staple is
/// served for it.
fn mock_for(chain: &ValidatedChain, with_root: bool) -> Fixture {
    let staples = generated_staples(chain, "delegated", "good");
    let mut index: Vec<String> = staples.keys().cloned().collect();
    if with_root {
        index.push(root_name(chain));
    }
    let mut f = Fixture::healthy();
    f.ocsp_index = Endpoint::ok(index.join("\n"));
    for (name, body) in staples {
        f.staples.insert(name, Endpoint::ok(body));
    }
    f
}

/// The staple name of the supplied root, which is not on the validated path.
fn root_name(chain: &ValidatedChain) -> String {
    assert_eq!(chain.supplied.len(), 3);
    assert!(!chain.path.contains(&chain.supplied[2]));
    StapleName::for_certificate(&RustCrypto, &chain.supplied[2])
        .as_str()
        .to_owned()
}

/// Every request the mock received, in order, as `METHOD path`.
fn requests_of(mock: &MockImds) -> Vec<String> {
    mock.requests()
        .into_iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect()
}

fn client(mock: &MockImds) -> ImdsClient {
    let mut c = ImdsClient::with_address(mock.address(), Instant::now() + PROCESS_TIMEOUT);
    c.acquire_token().unwrap();
    c
}

#[test]
fn revocation_check_fetches_the_index_then_only_the_staples_the_path_needs() {
    let chain = generated();
    let mock = MockImds::start(mock_for(&chain, true));
    let mut c = client(&mock);
    check_revocation(&mut c, &RustCrypto, &chain, fixture_time(&["ocsp"])).unwrap();
    let mut expected = vec![format!("PUT {TOKEN_PATH}"), format!("GET {INDEX_PATH}")];
    expected.extend(chain.path.iter().map(|certificate| {
        let name = StapleName::for_certificate(&RustCrypto, certificate);
        format!("GET {INDEX_PATH}/{}", name.as_str())
    }));
    assert_eq!(requests_of(&mock), expected);
    let root = root_name(&chain);
    assert!(expected.iter().all(|r| !r.ends_with(&root)));
}

/// An index naming a certificate that was not supplied fails before any
/// staple is fetched.
#[test]
fn an_index_naming_an_unsupplied_certificate_fails_with_255() {
    let chain = generated();
    let mut f = mock_for(&chain, true);
    let staples = generated_staples(&chain, "delegated", "good");
    let mut index: Vec<String> = staples.keys().cloned().collect();
    index.push("0000000000000000000000000000000000000000".into());
    f.ocsp_index = Endpoint::ok(index.join("\n"));
    let mock = MockImds::start(f);
    let e = check_revocation(
        &mut client(&mock),
        &RustCrypto,
        &chain,
        fixture_time(&["ocsp"]),
    )
    .unwrap_err();
    assert_eq!(
        e,
        Error::MalformedResponse {
            reason: "staple index names a certificate that was not supplied"
        }
    );
    assert_eq!(e.exit_code(), 255);
    assert!(e.log_message().unwrap().contains("malformed response"));
    assert_eq!(
        requests_of(&mock),
        [format!("PUT {TOKEN_PATH}"), format!("GET {INDEX_PATH}")]
    );
}

#[test]
fn a_malformed_index_fails_with_255_before_any_staple_is_fetched() {
    let chain = generated();
    let mut f = mock_for(&chain, false);
    f.ocsp_index = Endpoint::ok("../active-keys/ec2-user/");
    let mock = MockImds::start(f);
    let e = check_revocation(
        &mut client(&mock),
        &RustCrypto,
        &chain,
        fixture_time(&["ocsp"]),
    )
    .unwrap_err();
    assert_eq!(
        e,
        Error::MalformedResponse {
            reason: "invalid staple index entry"
        }
    );
    assert_eq!(e.exit_code(), 255);
    assert!(e.log_message().unwrap().contains("malformed response"));
    assert_eq!(
        requests_of(&mock),
        [format!("PUT {TOKEN_PATH}"), format!("GET {INDEX_PATH}")]
    );
}

#[test]
fn an_unavailable_index_or_staple_fails_with_255() {
    let chain = generated();
    let mut f = mock_for(&chain, false);
    f.ocsp_index = f.ocsp_index.failing(Failure::Status(404));
    let mock = MockImds::start(f);
    let e = check_revocation(
        &mut client(&mock),
        &RustCrypto,
        &chain,
        fixture_time(&["ocsp"]),
    )
    .unwrap_err();
    assert_eq!(
        e,
        Error::ImdsRequestFailed {
            path: INDEX_PATH,
            reason: "unexpected status"
        }
    );
    assert_eq!(e.exit_code(), 255);
    assert_eq!(
        requests_of(&mock),
        [format!("PUT {TOKEN_PATH}"), format!("GET {INDEX_PATH}")]
    );

    let mut f = mock_for(&chain, false);
    let leaf = StapleName::for_certificate(&RustCrypto, &chain.path[0]);
    let staple = f.staples.remove(leaf.as_str()).unwrap();
    f.staples.insert(
        leaf.as_str().to_owned(),
        staple.failing(Failure::Status(500)),
    );
    let mock = MockImds::start(f);
    let e = check_revocation(
        &mut client(&mock),
        &RustCrypto,
        &chain,
        fixture_time(&["ocsp"]),
    )
    .unwrap_err();
    assert_eq!(
        e,
        Error::ImdsRequestFailed {
            path: INDEX_PATH,
            reason: "unexpected status"
        }
    );
    assert_eq!(e.exit_code(), 255);
    assert_eq!(
        requests_of(&mock),
        [
            format!("PUT {TOKEN_PATH}"),
            format!("GET {INDEX_PATH}"),
            format!("GET {INDEX_PATH}/{}", leaf.as_str()),
        ]
    );
}

#[test]
fn fixtures_are_where_the_tests_expect() {
    assert!(Path::new(&fixture("ocsp/MANIFEST")).is_file());
    assert_eq!(live_staples().len(), 3);
    assert_eq!(live_index().len(), 3);
}
