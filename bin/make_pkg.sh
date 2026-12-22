#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Build a macOS installer package on Apple hardware with rustup and the Xcode
# Command Line Tools: both architectures, joined with lipo. Expects the two
# sources from bin/make_sources.sh in the output directory. Builds offline,
# only from those sources. The package is unsigned unless CODESIGN_IDENTITY
# names a Developer ID Application identity for the agent and
# INSTALLER_IDENTITY a Developer ID Installer identity for the package; set
# both or neither. The agent's signature needs network access for its secure
# timestamp.
#
# Run one build at a time for each output directory.
#
# Usage: bin/make_pkg.sh <output directory>
set -euo pipefail
umask 022
# Without MACOSX_DEPLOYMENT_TARGET, the agent keeps Rust's lowest supported
# macOS, well below macOS 15.
unset CDPATH GZIP TAR_OPTIONS XZ_DEFAULTS XZ_OPT MACOSX_DEPLOYMENT_TARGET
export LC_ALL=C

case "${CODESIGN_IDENTITY:+agent}${INSTALLER_IDENTITY:+package}" in
    agent | package)
        echo "make_pkg.sh: set both CODESIGN_IDENTITY and INSTALLER_IDENTITY to sign, or neither." >&2
        exit 1
        ;;
esac

TOPDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(cd "${1:?usage: make_pkg.sh <output directory>}" && pwd)
VERSION=$(cat "${TOPDIR}/VERSION")
NAME="ec2-instance-connect-${VERSION}"
BUILD=$(mktemp -d)
trap 'rm -rf "${BUILD}"; rm -f "${OUT}/.${NAME}.pkg.tmp"' EXIT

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

# Build only from the source tarball, installer scripts included, so the
# package matches it. Crates come from the vendor tarball.
tar -xzf "${SRC}" -C "${BUILD}"
tar -xJf "${VENDOR}" -C "${BUILD}/${NAME}"
cd "${BUILD}/${NAME}"
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --locked --offline --release --target "${target}" --target-dir target \
        --config 'source.crates-io.replace-with="vendored-sources"' \
        --config 'source.vendored-sources.directory="vendor"'
done
mkdir -p "${BUILD}/root/bin"
lipo -create -output "${BUILD}/root/bin/eic_run_authorized_keys" \
    target/aarch64-apple-darwin/release/eic_run_authorized_keys \
    target/x86_64-apple-darwin/release/eic_run_authorized_keys
install -m 0755 macos_helper/uninstall "${BUILD}/root/bin/ec2-instance-connect-uninstall"
install -d "${BUILD}/root/share/doc/ec2-instance-connect"
install -m 0644 LICENSE NOTICE THIRD-PARTY-LICENSES "${BUILD}/root/share/doc/ec2-instance-connect/"
chmod 0755 "${BUILD}/root/bin/eic_run_authorized_keys"
if [ -n "${CODESIGN_IDENTITY:-}" ]; then
    codesign --force --options runtime --timestamp --sign "${CODESIGN_IDENTITY}" "${BUILD}/root/bin/eic_run_authorized_keys"
fi

pkgbuild --identifier com.amazon.ec2-instance-connect.pkg --version "${VERSION}" \
    --install-location /opt/aws --root "${BUILD}/root" --scripts macos_scripts \
    --ownership recommended "${BUILD}/component.pkg"
productbuild ${INSTALLER_IDENTITY:+--sign "${INSTALLER_IDENTITY}"} --package "${BUILD}/component.pkg" "${BUILD}/${NAME}.pkg"
# Copy the package beside its name, then rename it into place, so a failed
# step never leaves a partial package.
cp "${BUILD}/${NAME}.pkg" "${OUT}/.${NAME}.pkg.tmp"
mv -f "${OUT}/.${NAME}.pkg.tmp" "${OUT}/${NAME}.pkg"
