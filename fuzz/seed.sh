#!/bin/sh
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Build each fuzz target's starting corpus in fuzz/corpus/<target>/ from the
# fixtures in tests/fixtures/. Run from the repository root. Only generated
# fixtures, the public live chain and staple index, and a few literal metadata
# replies are used.
set -eu

F=tests/fixtures
C=fuzz/corpus

for dir in "$F/records/signed" "$F/pipeline/signed" "$F/golden/signed" "$F/certs" \
    "$F/ecdsa/rsa-issuer/signed" "$F/ocsp/staples" "$F/ocsp/ca-staples" "$F/live"; do
    [ -d "$dir" ] || { echo "seed.sh: $dir not found; run from the repository root" >&2; exit 1; }
done

seed() { # seed <target> <source> <file>...: fails if no file is copied
    target=$1
    source=$2
    shift 2
    mkdir -p "$C/$target"
    copied=0
    for file in "$@"; do
        if [ -f "$file" ]; then
            cp "$file" "$C/$target/$(echo "$file" | tr / _)"
            copied=$((copied + 1))
        fi
    done
    [ "$copied" -gt 0 ] || { echo "seed.sh: no seeds for $target in $source" >&2; exit 1; }
}

# Each find runs on its own, so set -e stops the script if one fails. The
# fixture names contain no spaces.
for set in records pipeline golden ecdsa/rsa-issuer; do
    files=$(find "$F/$set/signed" -type f)
    seed parse_records "$F/$set/signed" $files
    seed verify_records "$F/$set/signed" $files
done
chains=$(find "$F" -name chain.pem)
seed validate_chain "chain.pem files" $chains
stores=$(find "$F/certs" -type f -name '*.pem')
seed validate_chain "$F/certs" $stores
for dir in staples ca-staples; do
    files=$(find "$F/ocsp/$dir" -type f)
    seed verify_staple "$F/ocsp/$dir" $files
done

# imds_responses: the first byte picks the handler.
mkdir -p "$C/imds_responses"
body() { printf '%b%s' "$1" "$2"; }
body '\000' 'i-0123456789abcdef0' > "$C/imds_responses/instance-id"
body '\000' 'i-abcd1234' > "$C/imds_responses/instance-id-short"
body '\001' 'us-west-2' > "$C/imds_responses/region"
body '\002' 'amazonaws.com' > "$C/imds_responses/domain"
{ printf '\003'; cat "$F/live/index"; } > "$C/imds_responses/index"
body '\004' 'us-west-2a' > "$C/imds_responses/zone"
body '\004' 'us-west-2-lax-1a' > "$C/imds_responses/local-zone"
