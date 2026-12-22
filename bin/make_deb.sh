#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Build the binary DEB on an Ubuntu build host with the packages in
# debian/control's Build-Depends installed (see docker/ubuntu). Expects the two
# sources from bin/make_sources.sh in the output directory. Builds offline.
#
# Run one build at a time for each output directory, and give each release
# its own.
#
# Usage: bin/make_deb.sh <output directory>
set -euo pipefail
unset CDPATH GZIP TAR_OPTIONS XZ_DEFAULTS XZ_OPT
export LC_ALL=C

TOPDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(cd "${1:?usage: make_deb.sh <output directory>}" && pwd)
VERSION=$(cat "${TOPDIR}/VERSION")
NAME="ec2-instance-connect-${VERSION}"
# Ubuntu's dh_strip puts the debug symbols in a .ddeb; a nostrip build makes
# none.
ARCH=$(dpkg-architecture -qDEB_HOST_ARCH)
DEB="ec2-instance-connect_${VERSION}_${ARCH}.deb"
DDEB="ec2-instance-connect-dbgsym_${VERSION}_${ARCH}.ddeb"
BUILD=$(mktemp -d)
trap 'rm -rf "${BUILD}"; rm -f "${OUT}/.${DEB}.tmp" "${OUT}/.${DDEB}.tmp"' EXIT

# The sources must come from bin/make_sources.sh at a commit with this VERSION.
SRC="${OUT}/${NAME}.tar.gz"
if [ ! -f "${SRC}" ]; then
    echo "${SRC} not found: run bin/make_sources.sh at a commit whose VERSION is ${VERSION}." >&2
    exit 1
fi
SRC_VERSION=$(tar -xzOf "${SRC}" "${NAME}/VERSION") || SRC_VERSION=
if [ "${SRC_VERSION}" != "${VERSION}" ]; then
    echo "${SRC} contains VERSION ${SRC_VERSION:-none}, not ${VERSION}." >&2
    exit 1
fi
VENDOR="${OUT}/${NAME}-vendor.tar.xz"
if [ ! -f "${VENDOR}" ]; then
    echo "${VENDOR} not found: run bin/make_sources.sh at a commit whose VERSION is ${VERSION}." >&2
    exit 1
fi

# Build only from the source tarball, debian/ included, so the package
# matches it.
tar -xzf "${SRC}" -C "${BUILD}"
tar -xJf "${VENDOR}" -C "${BUILD}/${NAME}"

# The newest debian/changelog entry must be for this version.
CHANGELOG_VERSION=$(dpkg-parsechangelog -l "${BUILD}/${NAME}/debian/changelog" -S Version)
if [ "${CHANGELOG_VERSION}" != "${VERSION}" ]; then
    echo "debian/changelog: the newest entry is ${CHANGELOG_VERSION}, not ${VERSION}" >&2
    exit 1
fi
(cd "${BUILD}/${NAME}" && dpkg-buildpackage -us -uc -b)
# Copy the packages beside their names first. Then the earlier build's debug
# symbols go, and the packages are renamed into place, the debug symbols
# last, so a failed step never leaves a .deb beside another build's .ddeb.
cp "${BUILD}/${DEB}" "${OUT}/.${DEB}.tmp"
made_ddeb=0
if [ -e "${BUILD}/${DDEB}" ]; then
    cp "${BUILD}/${DDEB}" "${OUT}/.${DDEB}.tmp"
    made_ddeb=1
fi
rm -f "${OUT}/${DDEB}"
mv -f "${OUT}/.${DEB}.tmp" "${OUT}/${DEB}"
if [ "${made_ddeb}" = 1 ]; then mv -f "${OUT}/.${DDEB}.tmp" "${OUT}/${DDEB}"; fi
