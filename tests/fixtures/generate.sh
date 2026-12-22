#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Regenerates one fixture set under tests/fixtures. Each set has its own PKI:
#
#     golden   pki/ and golden/signed/, from golden/input/. The signer is named
#              unittest.managedssh.amazonaws.com, a name the agent never expects.
#     records  records/pki/ and records/signed/, from records/input/. The
#              signer is named as the agent expects for the region and domain
#              the mock metadata service serves by default.
#     pipeline pipeline/pki/ and pipeline/signed/, from golden/input/: the
#              golden cases signed under the name the agent expects, so they
#              can run through the whole pipeline. golden/expected/ applies
#              unchanged, because only the signatures differ.
#     certs    certs/<case>/, one signer chain per certificate validation case.
#              Each case has its own root: chain.pem is what the metadata
#              service would supply and store.pem is the trust store to
#              validate it against.
#     ocsp     ocsp/, one signer chain with one staple per revocation case.
#              staples/<case> covers the signer certificate, ca-staples/
#              covers the intermediate, and signed-record is one record
#              signed by the signer.
#
#     ecdsa    ecdsa/<profile>/pki/ and signed/ for two P-384 signer profiles,
#              one under an RSA issuer and one under a P-384 issuer.
#
# For the golden and records sets, it produces a root CA, an intermediate and a signer certificate,
# one OCSP staple for each non-root certificate, the signer's public key, and
# one signed blob per case in the set's input directory. Everything is valid
# for ten years. Private keys are created in a temporary directory and
# discarded, so no key material is committed.
#
# The fixtures are committed and reused. Regenerate a set only when a change
# needs it: a new case in that set, or certificates nearing expiry. Because the
# private keys are discarded, regenerating replaces every file in the set, and
# the other sets are left untouched. To add fixtures that need new certificates,
# add a new set rather than regenerating an existing one.
#
# Only maintainers run this script. It needs Bash and the OpenSSL 3
# command-line tool. `cargo test` only reads the committed files, so it
# does not need OpenSSL. On macOS the system `openssl` is LibreSSL, so
# install OpenSSL 3 (for example `brew install openssl@3`) and put it first
# on PATH. Run from any directory:
#
#     tests/fixtures/generate.sh golden
#     tests/fixtures/generate.sh records
#     tests/fixtures/generate.sh pipeline
#     tests/fixtures/generate.sh certs
#     tests/fixtures/generate.sh ocsp
#     tests/fixtures/generate.sh ecdsa

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
days=3650

case "${1:-}" in
  golden)
    pki="$here/pki" set="$here/golden"
    signer_cn=unittest.managedssh.amazonaws.com
    ;;
  records)
    pki="$here/records/pki" set="$here/records"
    signer_cn=managed-ssh-signer.us-west-2.amazonaws.com
    ;;
  pipeline)
    pki="$here/pipeline/pki" set="$here/pipeline" input="$here/golden/input"
    signer_cn=managed-ssh-signer.us-west-2.amazonaws.com
    ;;
  certs)
    pki="$here/certs" set=""
    signer_cn=managed-ssh-signer.us-west-2.amazonaws.com
    ;;
  ocsp)
    pki="$here/ocsp" set=""
    signer_cn=managed-ssh-signer.us-west-2.amazonaws.com
    ;;
  ecdsa)
    pki="$here/ecdsa"
    ;;
  *)
    echo "usage: $0 golden|records|pipeline|certs|ocsp|ecdsa" >&2
    exit 2
    ;;
esac

openssl version | grep -q '^OpenSSL 3' || {
  echo "OpenSSL 3 is required; found: $(openssl version)" >&2
  exit 1
}

generated="$(date -u +%s)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Write a minimal `openssl ca` configuration for the CA named $1.
ca_config() {
  local name="$1"
  mkdir -p "$work/$name.certs"
  : > "$work/$name.index"
  echo 01 > "$work/$name.serial"
  cat > "$work/$name.conf" <<EOF
[ca]
default_ca = ca_default

[ca_default]
new_certs_dir = $work/$name.certs
database = $work/$name.index
serial = $work/$name.serial
certificate = $work/$name.crt
private_key = $work/$name.key
default_md = sha256
default_days = $days
policy = policy_any
unique_subject = no
preserve = yes

[policy_any]
commonName = supplied

[req]
distinguished_name = dn

[dn]

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[v3_leaf_no_eku]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature

[v3_leaf_client_auth]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth

[v3_leaf_no_digital_signature]
basicConstraints = critical, CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = serverAuth

[v3_ca_no_cert_sign]
basicConstraints = critical, CA:TRUE
keyUsage = critical, cRLSign, digitalSignature

[v3_responder]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored

[v3_responder_no_key_usage]
basicConstraints = critical, CA:FALSE
extendedKeyUsage = OCSPSigning
noCheck = ignored

[v3_responder_no_nocheck]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning

[v3_responder_no_ocsp_signing]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
noCheck = ignored

[v3_responder_no_digital_signature]
basicConstraints = critical, CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = OCSPSigning
noCheck = ignored

[v3_responder_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign
extendedKeyUsage = OCSPSigning
noCheck = ignored
EOF
}

# Issue a certificate for CN $2 from CA $3 with extension section $4.
issue() {
  local name="$1" cn="$2" issuer="$3" ext="$4"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$work/$name.key" \
    -out "$work/$name.csr" -subj "/CN=$cn" -config "$work/$issuer.conf" 2>/dev/null
  openssl ca -batch -notext -config "$work/$issuer.conf" -extensions "$ext" \
    -in "$work/$name.csr" -out "$work/$name.crt" 2>/dev/null
}

# Staple filename: uppercase SHA-1 fingerprint without colons.
fingerprint() {
  openssl x509 -noout -fingerprint -sha1 -in "$1" | sed 's/^.*=//; s/://g' | tr 'a-f' 'A-F'
}

# Write an OCSP staple for certificate $1, signed by its issuer $2, to $3.
staple() {
  local cert="$1" issuer="$2" out="$3"
  openssl ocsp -no_nonce -issuer "$work/$issuer.crt" -cert "$work/$cert.crt" \
    -reqout "$work/$cert.ocsp-req" 2>/dev/null
  openssl ocsp -index "$work/$issuer.index" -rsigner "$work/$issuer.crt" \
    -rkey "$work/$issuer.key" -CA "$work/$issuer.crt" -ndays "$days" \
    -reqin "$work/$cert.ocsp-req" -respout "$out" >/dev/null 2>&1
}

# ---- Certificate validation cases ---------------------------------------------

# Create private key $1 of kind $2.
genkey() {
  local out="$work/$1.key"
  case "$2" in
    rsa-pss)
      openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 \
        -pkeyopt rsa_pss_keygen_md:sha384 -pkeyopt rsa_pss_keygen_mgf1_md:sha384 \
        -pkeyopt rsa_pss_keygen_saltlen:48 -out "$out"
      ;;
    rsa*) openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${2#rsa}" -out "$out" ;;
    p256 | p384 | p521) openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:P-${2#p}" -out "$out" ;;
    secp256k1) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out "$out" ;;
    ed25519 | ed448) openssl genpkey -algorithm "$2" -out "$out" ;;
    dsa)
      openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 -out "$work/dsa.param"
      openssl genpkey -paramfile "$work/dsa.param" -out "$out"
      ;;
  esac 2>/dev/null
}

# Self-signed root $1 with key kind $2 and common name $3.
make_root() {
  local md=-sha256
  case "$2" in ed*) md= ;; rsa-pss) md=-sha384 ;; esac
  genkey "$1" "$2"
  ca_config "$1"
  openssl req -x509 -new -key "$work/$1.key" -subj "/CN=$3" -days "$days" $md \
    -config "$work/$1.conf" -extensions v3_ca -out "$work/$1.crt" 2>/dev/null
}

# Certificate $1 with key kind $2 and common name $3, issued by $4 with
# extension section $5. Remaining arguments are passed to `openssl ca`, for
# the digest, signature options and validity dates.
make_cert() {
  local name="$1" kind="$2" cn="$3" issuer="$4" ext="$5"
  shift 5
  genkey "$name" "$kind"
  local subject="/CN=$cn"
  [[ "$cn" == /* ]] && subject="$cn"
  openssl req -new -key "$work/$name.key" -subj "$subject" -config "$work/$issuer.conf" \
    -out "$work/$name.csr" 2>/dev/null
  openssl ca -batch -notext -config "$work/$issuer.conf" -extensions "$ext" \
    -in "$work/$name.csr" -out "$work/$name.crt" "$@" 2>/dev/null
}

# Write case $1: chain.pem from the certificates named in $2, store.pem from
# those named in $3.
write_case() {
  mkdir -p "$pki/$1"
  for cert in $2; do cat "$work/$cert.crt"; done > "$pki/$1/chain.pem"
  for cert in $3; do cat "$work/$cert.crt"; done > "$pki/$1/store.pem"
}

# A root, an intermediate and a signer, where the root and intermediate have
# key kind $2 and both signatures use the `openssl ca` options that follow.
# Optional overrides, as name=value before the options: leaf_kind, leaf_cn,
# leaf_ext, ca_ext, leaf_dates, ca_dates.
simple_case() {
  local case="$1" kind="$2"
  shift 2
  local leaf_kind=rsa2048 leaf_cn="$signer_cn" leaf_ext=v3_leaf ca_ext=v3_ca
  local leaf_dates="" ca_dates=""
  while [ $# -gt 0 ] && [[ "$1" == *=* ]]; do
    local "$1"
    shift
  done
  make_root "$case-root" "$kind" "Root $case"
  make_cert "$case-ca" "$kind" "Intermediate $case" "$case-root" "$ca_ext" "$@" $ca_dates
  ca_config "$case-ca"
  make_cert "$case-leaf" "$leaf_kind" "$leaf_cn" "$case-ca" "$leaf_ext" "$@" $leaf_dates
  write_case "$case" "$case-leaf $case-ca" "$case-root"
}

generate_certs() {
  rm -rf "$pki"
  mkdir -p "$pki"
  local pss="-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest"

  # Accepted: every supported signature algorithm and key type.
  for md in sha256 sha384 sha512; do
    simple_case "rsa-pkcs1-$md" rsa2048 -md "$md"
    simple_case "rsa-pss-$md" rsa2048 -md "$md" $pss -sigopt "rsa_mgf1_md:$md"
    simple_case "ecdsa-p256-$md" p256 -md "$md"
    simple_case "ecdsa-p384-$md" p384 -md "$md"
  done
  simple_case rsa-3072 rsa3072 -md sha256
  simple_case rsa-4096 rsa4096 -md sha256
  simple_case leaf-without-eku rsa2048 leaf_ext=v3_leaf_no_eku -md sha256

  # Rejected, naming the algorithm.
  simple_case sha1 rsa2048 -md sha1
  simple_case sha224 rsa2048 -md sha224
  simple_case ecdsa-p521-sha256 p521 -md sha256
  simple_case ecdsa-p521-sha384 p521 -md sha384
  simple_case ecdsa-p521-sha512 p521 -md sha512
  simple_case secp256k1 secp256k1 -md sha256
  simple_case ed25519 ed25519 -md default
  simple_case ed448 ed448 -md default
  simple_case dsa dsa -md sha256
  simple_case pss-wrong-salt rsa2048 -md sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:20
  simple_case pss-wrong-mgf1 rsa2048 -md sha256 $pss -sigopt rsa_mgf1_md:sha1
  simple_case pss-only-key rsa-pss -md sha384

  # Rejected as an invalid chain.
  simple_case rsa-1024 rsa1024 -md sha256
  simple_case expired-leaf rsa2048 "leaf_dates=-startdate 20200101000000Z -enddate 20210101000000Z" -md sha256
  simple_case expired-intermediate rsa2048 "ca_dates=-startdate 20200101000000Z -enddate 20210101000000Z" -md sha256
  simple_case not-yet-valid-leaf rsa2048 "leaf_dates=-startdate 20900101000000Z -enddate 20910101000000Z" -md sha256
  simple_case leaf-client-auth-only rsa2048 leaf_ext=v3_leaf_client_auth -md sha256
  simple_case leaf-without-digital-signature rsa2048 leaf_ext=v3_leaf_no_digital_signature -md sha256
  simple_case intermediate-without-cert-sign rsa2048 ca_ext=v3_ca_no_cert_sign -md sha256

  # Rejected for other reasons: a signer with a P-256 key, the wrong name.
  simple_case signer-ecdsa-key rsa2048 leaf_kind=p256 -md sha256
  simple_case wrong-common-name rsa2048 leaf_cn=managed-ssh-signer.us-east-1.amazonaws.com -md sha256
  simple_case two-common-names rsa2048 "leaf_cn=/CN=$signer_cn/CN=other.example" -md sha256

  # A self-signed signer certificate, with an unrelated root in the store.
  make_root self-signed-root rsa2048 "Root self-signed"
  genkey self-signed-leaf rsa2048
  openssl req -x509 -new -key "$work/self-signed-leaf.key" -subj "/CN=$signer_cn" -days "$days" \
    -sha256 -config "$work/self-signed-root.conf" -extensions v3_leaf \
    -out "$work/self-signed-leaf.crt" 2>/dev/null
  write_case self-signed-leaf self-signed-leaf self-signed-root

  # A root in the store with the same name as the chain's root but a
  # different key: matching names must not be enough.
  simple_case same-name-root rsa2048 -md sha256
  make_root same-name-impostor rsa2048 "Root same-name-root"
  write_case same-name-root "same-name-root-leaf same-name-root-ca" same-name-impostor

  # A cross-signed root, as in the production chain: "new" is self-signed and
  # also cross-signed by "old", with the same name and key.
  make_root cross-old rsa2048 "Root cross old"
  make_root cross-new rsa2048 "Root cross new"
  openssl req -new -key "$work/cross-new.key" -subj "/CN=Root cross new" \
    -config "$work/cross-old.conf" -out "$work/cross-new.csr" 2>/dev/null
  openssl ca -batch -notext -config "$work/cross-old.conf" -extensions v3_ca -md sha256 \
    -in "$work/cross-new.csr" -out "$work/cross-signed.crt" 2>/dev/null
  make_cert cross-ca rsa2048 "Intermediate cross" cross-new v3_ca -md sha256
  ca_config cross-ca
  make_cert cross-leaf rsa2048 "$signer_cn" cross-ca v3_leaf -md sha256
  write_case cross-signed-store-has-new-root "cross-leaf cross-ca cross-signed" cross-new
  write_case cross-signed-store-has-old-root "cross-leaf cross-ca cross-signed" cross-old
  write_case cross-signed-store-has-both "cross-leaf cross-ca cross-signed" "cross-new cross-old"
  write_case chain-includes-store-root "cross-leaf cross-ca cross-new" cross-new

  {
    echo "generated=$generated"
    echo "not_after=$((generated + days * 86400))"
    echo "signer_cn=$signer_cn"
  } > "$pki/MANIFEST"
  echo "Wrote $(find "$pki" -mindepth 1 -maxdepth 1 -type d | wc -l) cases to $pki; valid for $days days."
}

# ---- OCSP cases -----------------------------------------------------------------

# OCSP response $1 to request $2, signed by $3 and answering from the database
# of CA $4. Remaining arguments are passed to `openssl ocsp`.
ocsp_response() {
  local out="$1" request="$2" signer="$3" ca="$4"
  shift 4
  openssl ocsp -index "${index:-$work/$ca.index}" -rsigner "$work/$signer.crt" \
    -rkey "$work/$signer.key" -CA "$work/$ca.crt" -reqin "$request" -respout "$out" \
    "$@" >/dev/null 2>&1
}

generate_ocsp() {
  rm -rf "$pki"
  mkdir -p "$pki/staples" "$pki/ca-staples"
  local valid="-ndays $days" expired="-startdate 20200101000000Z -enddate 20210101000000Z"

  make_root ocsp-root rsa2048 "Root ocsp"
  make_cert ocsp-ca rsa2048 "Intermediate ocsp" ocsp-root v3_ca -md sha256
  ca_config ocsp-ca
  make_cert ocsp-leaf rsa2048 "$signer_cn" ocsp-ca v3_leaf -md sha256
  make_cert ocsp-other-leaf rsa2048 "Other leaf ocsp" ocsp-ca v3_leaf -md sha256
  make_root other-root rsa2048 "Root other"

  # Responders for the signer certificate, one per authorisation case.
  make_cert responder rsa2048 "Responder" ocsp-ca v3_responder -md sha256
  make_cert responder-p256 p256 "Responder P-256" ocsp-ca v3_responder -md sha256
  make_cert responder-ed25519 ed25519 "Responder Ed25519" ocsp-ca v3_responder -md default
  make_cert responder-no-nocheck rsa2048 "Responder without nocheck" ocsp-ca \
    v3_responder_no_nocheck -md sha256
  make_cert responder-no-ocsp-signing rsa2048 "Responder without OCSP signing" ocsp-ca \
    v3_responder_no_ocsp_signing -md sha256
  make_cert responder-no-digital-signature rsa2048 "Responder without digital signature" \
    ocsp-ca v3_responder_no_digital_signature -md sha256
  make_cert responder-no-key-usage rsa2048 "Responder without key usage" ocsp-ca \
    v3_responder_no_key_usage -md sha256
  make_cert responder-ca rsa2048 "Responder CA" ocsp-ca v3_responder_ca -md sha256
  make_cert responder-expired rsa2048 "Responder expired" ocsp-ca v3_responder -md sha256 $expired
  make_cert responder-from-root rsa2048 "Responder from root" ocsp-root v3_responder -md sha256
  make_cert responder-from-other rsa2048 "Responder from other" other-root v3_responder -md sha256

  local leaf="$work/ocsp-leaf" request="$work/leaf.req"
  openssl ocsp -no_nonce -issuer "$work/ocsp-ca.crt" -cert "$leaf.crt" -reqout "$request" 2>/dev/null
  openssl ocsp -no_nonce -sha256 -issuer "$work/ocsp-ca.crt" -cert "$leaf.crt" \
    -reqout "$work/leaf-sha256.req" 2>/dev/null
  openssl ocsp -no_nonce -sha384 -issuer "$work/ocsp-ca.crt" -cert "$leaf.crt" \
    -reqout "$work/leaf-sha384.req" 2>/dev/null
  openssl ocsp -no_nonce -issuer "$work/ocsp-ca.crt" -cert "$leaf.crt" \
    -cert "$work/ocsp-other-leaf.crt" -reqout "$work/two.req" 2>/dev/null
  openssl ocsp -no_nonce -issuer "$work/ocsp-ca.crt" -cert "$leaf.crt" -cert "$leaf.crt" \
    -reqout "$work/twice.req" 2>/dev/null
  openssl ocsp -no_nonce -issuer "$work/ocsp-ca.crt" -cert "$work/ocsp-other-leaf.crt" \
    -reqout "$work/other.req" 2>/dev/null

  local out="$pki/staples"
  ocsp_response "$out/issuer-by-name" "$request" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/issuer-by-key" "$request" ocsp-ca ocsp-ca $valid -resp_key_id
  ocsp_response "$out/delegated" "$request" responder ocsp-ca $valid
  ocsp_response "$out/delegated-by-key" "$request" responder ocsp-ca $valid -resp_key_id
  ocsp_response "$out/delegated-p256" "$request" responder-p256 ocsp-ca $valid
  ocsp_response "$out/delegated-ed25519" "$request" responder-ed25519 ocsp-ca $valid
  ocsp_response "$out/delegated-rsa-pss" "$request" responder ocsp-ca $valid \
    -rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:digest
  ocsp_response "$out/delegated-sha384" "$request" responder ocsp-ca $valid -rmd sha384
  ocsp_response "$out/delegated-no-key-usage" "$request" responder-no-key-usage ocsp-ca $valid
  ocsp_response "$out/extra-certificates" "$request" responder ocsp-ca $valid \
    -rother "$work/responder-p256.crt"
  ocsp_response "$out/certid-sha256" "$work/leaf-sha256.req" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/several-entries" "$work/two.req" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/repeated-entry" "$work/twice.req" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/other-certificate" "$work/other.req" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/certid-sha384" "$work/leaf-sha384.req" ocsp-ca ocsp-ca $valid
  ocsp_response "$out/sha1-signature" "$request" ocsp-ca ocsp-ca $valid -rmd sha1
  ocsp_response "$out/no-next-update" "$request" ocsp-ca ocsp-ca
  ocsp_response "$out/no-responder-certificate" "$request" responder ocsp-ca $valid -resp_no_certs
  for case in no-nocheck no-ocsp-signing no-digital-signature ca expired from-root from-other; do
    ocsp_response "$out/responder-$case" "$request" "responder-$case" ocsp-ca $valid
  done
  : > "$work/empty.index"
  index="$work/empty.index" ocsp_response "$out/unknown" "$request" ocsp-ca ocsp-ca $valid
  awk 'BEGIN { FS = OFS = "\t" } { $1 = "R"; $3 = "250101000000Z" } 1' \
    "$work/ocsp-ca.index" > "$work/revoked.index"
  index="$work/revoked.index" ocsp_response "$out/revoked" "$request" ocsp-ca ocsp-ca $valid
  # OCSPResponse { responseStatus malformedRequest }, with no response bytes.
  printf '\060\003\012\001\001' > "$out/malformed-request"

  # Staples for the intermediate, signed by the root.
  openssl ocsp -no_nonce -issuer "$work/ocsp-root.crt" -cert "$work/ocsp-ca.crt" \
    -reqout "$work/ca.req" 2>/dev/null
  ocsp_response "$pki/ca-staples/good" "$work/ca.req" ocsp-root ocsp-root $valid
  awk 'BEGIN { FS = OFS = "\t" } { $1 = "R"; $3 = "250101000000Z" } 1' \
    "$work/ocsp-root.index" > "$work/root-revoked.index"
  index="$work/root-revoked.index" ocsp_response "$pki/ca-staples/revoked" "$work/ca.req" \
    ocsp-root ocsp-root $valid

  cat "$leaf.crt" "$work/ocsp-ca.crt" "$work/ocsp-root.crt" > "$pki/chain.pem"
  { echo "# Root ocsp"; cat "$work/ocsp-root.crt"; } > "$pki/store.pem"

  local record="$here/records/input/ed25519/1"
  openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
    -sign "$leaf.key" -out "$work/signature" "$record"
  {
    cat "$record"
    openssl base64 -A -in "$work/signature" | tr -d '\n'
    printf '\n\n'
  } > "$pki/signed-record"

  for staple in "$pki"/staples/* "$pki"/ca-staples/*; do
    case "$staple" in */malformed-request) continue ;; esac
    [ -s "$staple" ] || { echo "failed to write $staple" >&2; exit 1; }
  done
  {
    echo "generated=$generated"
    echo "not_after=$((generated + days * 86400))"
    echo "signer_cn=$signer_cn"
  } > "$pki/MANIFEST"
  echo "Wrote $(ls "$pki/staples" | wc -l) cases to $pki; valid for $days days."
}

# Write the signed bytes and one base64 signature, followed by a blank line.
# Sign the record with the given digest.
sign_record() {
  local record="$1" key="$2" digest="$3"
  openssl dgst "$digest" -sign "$key" -out "$work/signature" "$record"
  cat "$record"
  openssl base64 -A -in "$work/signature"
  printf '\n\n'
}

generate_signer_profile() {
  local profile="$1" issuer="$2" signer_cn="$3"
  local out="$pki/$profile" key="$work/$profile-leaf.key"
  local record="$here/records/input/ed25519/1"

  simple_case "$profile" "$issuer" leaf_kind=p384 -md sha384
  mkdir -p "$out/pki/staples" "$out/signed"
  mv "$out/chain.pem" "$out/pki/chain.pem"
  mv "$out/store.pem" "$out/pki/ca.crt"
  openssl pkey -in "$key" -pubout -outform DER -out "$out/pki/signer.spki.der"
  staple "$profile-leaf" "$profile-ca" "$out/pki/staples/$(fingerprint "$work/$profile-leaf.crt")"
  staple "$profile-ca" "$profile-root" "$out/pki/staples/$(fingerprint "$work/$profile-ca.crt")"

  sign_record "$record" "$key" -sha384 > "$out/signed/keys"
  if [ "$profile" = ecdsa-issuer ]; then
    sed 's/^#Timestamp=2000000000$/#Timestamp=2000000060/' "$here/records/input/rsa-4096/1" > "$work/second-record"
    sign_record "$work/second-record" "$key" -sha384 >> "$out/signed/keys"
  else
    sign_record "$record" "$key" -sha256 > "$out/signed/wrong-hash"
    openssl pkey -in "$key" -pubout -outform DER -ec_param_enc explicit -out "$out/pki/explicit.spki.der"
  fi
}

if [ "$1" = ecdsa ]; then
  rm -rf "$pki"
  generate_signer_profile rsa-issuer rsa3072 managed-ssh-signer.us-east-2.amazonaws.com
  generate_signer_profile ecdsa-issuer p384 managed-ssh-signer.eu-west-1.amazonaws.com
  {
    echo "generated=$generated"
    echo "not_after=$((generated + days * 86400))"
  } > "$pki/MANIFEST"
  echo "Wrote P-384 signer profiles to $pki; valid for $days days."
  exit 0
fi

if [ "$1" = certs ]; then
  generate_certs
  exit 0
fi
if [ "$1" = ocsp ]; then
  generate_ocsp
  exit 0
fi

# ---- PKI -------------------------------------------------------------------

ca_config ca
openssl req -x509 -new -newkey rsa:2048 -nodes -keyout "$work/ca.key" \
  -out "$work/ca.crt" -days "$days" -subj "/CN=managedssh.amazonaws.com" \
  -config "$work/ca.conf" -extensions v3_ca 2>/dev/null

issue intermediate intermediate.managedssh.amazonaws.com ca v3_ca
ca_config intermediate
issue unittest "$signer_cn" intermediate v3_leaf

rm -rf "$pki"
mkdir -p "$pki/staples"

# The root is written after a "# <common name>" line, as in a CA bundle file.
{ echo "# managedssh.amazonaws.com"; cat "$work/ca.crt"; } > "$pki/ca.crt"
cat "$work/unittest.crt" "$work/intermediate.crt" "$work/ca.crt" > "$pki/chain.pem"
openssl x509 -in "$work/unittest.crt" -pubkey -noout |
  openssl pkey -pubin -outform DER -out "$pki/signer.spki.der"

staple intermediate ca "$pki/staples/$(fingerprint "$work/intermediate.crt")"
staple unittest intermediate "$pki/staples/$(fingerprint "$work/unittest.crt")"

# Every certificate is issued after `generated` with a validity of $days days,
# so this is a lower bound on the earliest expiry, accurate to seconds.
{
  echo "generated=$generated"
  echo "not_after=$((generated + days * 86400))"
  echo "signer_cn=$signer_cn"
} > "$pki/MANIFEST"

# ---- Signed blobs -----------------------------------------------------------
#
# One record per input file, signed with RSA-PSS, SHA-256, salt length 32, as
# the service signs. The signature is a single base64 line and records are
# separated by a blank line, matching what the service emits. Cases whose
# input is a ready-made `direct` file are used as they are.

rm -rf "$set/signed"
mkdir -p "$set/signed"
for dir in "${input:-$set/input}"/*/; do
  case="$(basename "$dir")"
  [ -f "$dir/direct" ] && continue
  out="$set/signed/$case"
  : > "$out"
  for record in "$dir"/*; do
    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
      -sign "$work/unittest.key" -out "$work/signature" "$record"
    cat "$record" >> "$out"
    openssl base64 -A -in "$work/signature" | tr -d '\n' >> "$out"
    printf '\n\n' >> "$out"
  done
done

echo "Wrote $pki and $set/signed; valid for $days days."
