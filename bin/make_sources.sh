#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Write the two sources the package builds use, from the committed tree:
#   ec2-instance-connect-<version>.tar.gz          the source
#   ec2-instance-connect-<version>-vendor.tar.xz   every crate in Cargo.lock,
#                                                  and THIRD-PARTY-LICENSES
# This is the only step that needs network access. It needs GNU tar and
# cargo-about (cargo install --locked --features cli cargo-about@0.9.3).
#
# Usage: bin/make_sources.sh <output directory>
# Concurrent runs packaging the same version must use separate output directories.
set -euo pipefail
umask 022
unset CDPATH GZIP TAR_OPTIONS XZ_DEFAULTS XZ_OPT
export LC_ALL=C
command -v cargo-about >/dev/null || { echo "make_sources.sh: cargo-about is not installed" >&2; exit 1; }

TOPDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(mkdir -p "${1:?usage: make_sources.sh <output directory>}" && cd "$1" && pwd)
# Read the version from the commit being archived, so the file names match the
# VERSION file inside the tarball.
COMMIT=$(git -C "${TOPDIR}" rev-parse HEAD)
VERSION=$(git -C "${TOPDIR}" show "${COMMIT}:VERSION")
NAME="ec2-instance-connect-${VERSION}"
WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"; rm -f "${OUT}/.${NAME}.tar.gz.part" "${OUT}/.${NAME}-vendor.tar.xz.part"' EXIT

if [ -n "$(git -C "${TOPDIR}" status --porcelain --untracked-files=no)" ]; then
    echo "make_sources.sh: uncommitted changes are not included; the sources are HEAD." >&2
fi

GIT_ATTR_NOSYSTEM=1 git -C "${TOPDIR}" -c tar.umask=0002 -c core.autocrlf=false \
    -c core.attributesFile=/dev/null archive --format=tar --prefix="${NAME}/" "${COMMIT}" |
    gzip -9 -n > "${WORK}/${NAME}.tar.gz"
tar -xzf "${WORK}/${NAME}.tar.gz" -C "${WORK}"
(cd "${WORK}/${NAME}" && cargo vendor --locked --quiet vendor >/dev/null)
# Point Cargo at vendor so cargo-about reads each crate's vendored licence.
printf '\n[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n' \
    >> "${WORK}/${NAME}/.cargo/config.toml"
# A warning means a licence was not read as configured, for example after a
# clarified licence file changed.
if ! (cd "${WORK}/${NAME}" && cargo about generate --frozen --fail -o THIRD-PARTY-LICENSES \
    bin/third-party-licenses.hbs) 2> "${WORK}/cargo-about.log" || [ -s "${WORK}/cargo-about.log" ]; then
    cat "${WORK}/cargo-about.log" >&2
    echo "make_sources.sh: cargo-about failed or warned; check about.toml." >&2
    exit 1
fi
# cargo-about lists only the crates a build or test of the agent uses.
# For each remaining vendored crate (an unused optional dependency), check that
# it offers a licence about.toml accepts, then append it with its licence files.
(
    cd "${WORK}/${NAME}"
    manifest_field() {
        grep -m1 "^$1 = \"" "$2" | sed 's/^[^"]*"//; s/".*//'
    }

    # The accepted licences. This list must match `accepted` in about.toml.
    accepted='Apache-2[.]0|MIT|BSD-3-Clause|ISC|Unicode-3[.]0'
    accepts_license() {
        grep -Eq '^[[:alnum:].-]+( OR [[:alnum:].-]+)*$' <<< "$1" &&
            grep -Eq "(^| OR )(${accepted})( OR |$)" <<< "$1"
    }

    if ! grep -Eq '^  [^ ]+ [^ ]+$' THIRD-PARTY-LICENSES; then
        echo "make_sources.sh: THIRD-PARTY-LICENSES lists no crate as two spaces, a name and a version; check bin/third-party-licenses.hbs." >&2
        exit 1
    fi

    first=true
    # Match licence file names in any case.
    shopt -s nocasematch
    for dir in vendor/*/; do
        manifest="${dir}Cargo.toml"
        name=$(manifest_field name "${manifest}" || true)
        version=$(manifest_field version "${manifest}" || true)
        if [ -z "${name}" ] || [ -z "${version}" ]; then
            printf 'make_sources.sh: %s has no name or version in its Cargo.toml; check it by hand.\n' "${dir%/}" >&2
            exit 1
        fi
        # Match the used_by lines of bin/third-party-licenses.hbs.
        if grep -Fxq "  ${name} ${version}" THIRD-PARTY-LICENSES; then
            continue
        fi

        license=$(manifest_field license "${manifest}" || true)
        # Cargo's deprecated `/` separator means `OR`.
        if ! accepts_license "${license//\// OR }"; then
            printf "make_sources.sh: %s declares the licence '%s'; check the licence by hand, then list the crate in bin/third-party-licenses.hbs.\n" \
                "${dir%/}" "${license}" >&2
            exit 1
        fi

        files=()
        has_license=false
        for file in "${dir}"*; do
            [ -f "${file}" ] || continue
            case "${file##*/}" in
                LICENSE*|LICENCE*|COPYING*)
                    files+=("${file}")
                    has_license=true ;;
                NOTICE*) files+=("${file}") ;;
            esac
        done
        if [ "${has_license}" = false ]; then
            printf 'make_sources.sh: %s has no licence file; list the crate by hand in bin/third-party-licenses.hbs.\n' "${dir%/}" >&2
            exit 1
        fi

        if [ "${first}" = true ]; then
            printf '\n%s\n' '================================================================================'
            printf '%s\n\n' 'Crates that no build uses'
            printf '%s\n' \
                'Optional dependencies in the vendor tarball that no build of the agent uses,' \
                'each with its own licence files.'
            first=false
        fi
        printf '\n%s\n' '--------------------------------------------------------------------------------'
        printf '%s %s\nLicense: %s\n' "${name}" "${version}" "${license}"
        for file in "${files[@]}"; do
            printf '\n%s:\n\n' "${file##*/}"
            cat "${file}"
        done
    done
) >> "${WORK}/${NAME}/THIRD-PARTY-LICENSES"
if grep -q '<year>' "${WORK}/${NAME}/THIRD-PARTY-LICENSES"; then
    echo "make_sources.sh: a licence in THIRD-PARTY-LICENSES is the blank template, with no copyright line; clarify that crate in about.toml, or if no build uses it, list it by hand with its copyright in bin/third-party-licenses.hbs." >&2
    exit 1
fi
# Make the vendor tarball depend only on the crates: fixed order, owners, modes
# and times (the commit's), so the same commit always gives the same file.
MTIME=$(git -C "${TOPDIR}" log -1 --format=%ct "${COMMIT}")
tar --sort=name --mtime="@${MTIME}" --owner=0 --group=0 --numeric-owner \
    --mode='u=rwX,go=rX,a-st' \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    -cf - -C "${WORK}/${NAME}" vendor THIRD-PARTY-LICENSES | xz -9 -T1 > "${WORK}/${NAME}-vendor.tar.xz"
# Copy both files next to their final names, then rename them into place. An
# interrupted run can leave a file missing, but no partial file or mixed pair.
mv -f "${WORK}/${NAME}.tar.gz" "${OUT}/.${NAME}.tar.gz.part"
mv -f "${WORK}/${NAME}-vendor.tar.xz" "${OUT}/.${NAME}-vendor.tar.xz.part"
rm -f "${OUT}/${NAME}.tar.gz" "${OUT}/${NAME}-vendor.tar.xz"
mv -f "${OUT}/.${NAME}.tar.gz.part" "${OUT}/${NAME}.tar.gz"
mv -f "${OUT}/.${NAME}-vendor.tar.xz.part" "${OUT}/${NAME}-vendor.tar.xz"
ls -l "${OUT}/${NAME}.tar.gz" "${OUT}/${NAME}-vendor.tar.xz"
