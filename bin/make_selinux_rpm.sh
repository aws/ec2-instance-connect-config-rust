#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Build the SELinux policy source and binary RPMs on a build host with
# rpm-build and selinux-policy-devel installed (see docker/selinux). Expects the
# source tarball from bin/make_sources.sh in the output directory.
#
# Usage: bin/make_selinux_rpm.sh <output directory>
set -euo pipefail
unset CDPATH GZIP TAR_OPTIONS XZ_DEFAULTS XZ_OPT
export LC_ALL=C

TOPDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(cd "${1:?usage: make_selinux_rpm.sh <output directory>}" && pwd)
VERSION=$(cat "${TOPDIR}/VERSION")
BUILD=$(mktemp -d)
trap 'rm -rf "${BUILD}"' EXIT

# The newest %changelog entry must be for this version, so a version bump
# cannot ship without its changelog entry.
check_changelog() { # check_changelog <spec>
    local entry
    entry=$(sed -n '/^%changelog/{n;p;q}' "$1")
    case "${entry}" in
        *" - ${VERSION}-"*) ;;
        *) echo "$1: the newest %changelog entry is not for ${VERSION}: ${entry}" >&2; exit 1 ;;
    esac
}

# The sources must come from bin/make_sources.sh at a commit with this VERSION.
SRC="${OUT}/ec2-instance-connect-${VERSION}.tar.gz"
if [ ! -f "${SRC}" ]; then
    echo "${SRC} not found: run bin/make_sources.sh at a commit whose VERSION is ${VERSION}." >&2
    exit 1
fi
SRC_VERSION=$(tar -xzOf "${SRC}" "ec2-instance-connect-${VERSION}/VERSION") || SRC_VERSION=
if [ "${SRC_VERSION}" != "${VERSION}" ]; then
    echo "${SRC} contains VERSION ${SRC_VERSION:-none}, not ${VERSION}." >&2
    exit 1
fi

# Build only from the source tarball, spec included, so the package matches it.
mkdir -p "${BUILD}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,tmp}
cp "${OUT}/ec2-instance-connect-${VERSION}.tar.gz" "${BUILD}/SOURCES/"
tar -xzOf "${BUILD}/SOURCES/ec2-instance-connect-${VERSION}.tar.gz" \
    "ec2-instance-connect-${VERSION}/rpmsrc/SPECS/ec2-instance-connect-selinux.spec" > "${BUILD}/spec.in"
check_changelog "${BUILD}/spec.in"

# The agent requires the policy package of its own version and release, so
# both specs must carry the same Release.
release_of() { # release_of <spec name>
    tar -xzOf "${BUILD}/SOURCES/ec2-instance-connect-${VERSION}.tar.gz" \
        "ec2-instance-connect-${VERSION}/rpmsrc/SPECS/$1" | sed -n 's/^Release:[[:space:]]*//p'
}
agent_release=$(release_of ec2-instance-connect.spec) || agent_release=
policy_release=$(release_of ec2-instance-connect-selinux.spec) || policy_release=
if [ -z "${agent_release}" ] || [ "${agent_release}" != "${policy_release}" ]; then
    echo "The Release lines of ec2-instance-connect.spec and ec2-instance-connect-selinux.spec are missing or differ." >&2
    exit 1
fi
# The module declares its own version, which must be this VERSION.
module_version=$(tar -xzOf "${BUILD}/SOURCES/ec2-instance-connect-${VERSION}.tar.gz" \
    "ec2-instance-connect-${VERSION}/selinux/ec2-instance-connect.te" |
    sed -n 's/^policy_module(ec2-instance-connect,[[:space:]]*\([^)]*\)).*/\1/p') || module_version=
if [ "${module_version}" != "${VERSION}" ]; then
    echo "selinux/ec2-instance-connect.te declares module version ${module_version:-none}, not ${VERSION}." >&2
    exit 1
fi
sed "s/!VERSION!/${VERSION}/" "${BUILD}/spec.in" > "${BUILD}/SPECS/ec2-instance-connect-selinux.spec"

rpmbuild --define "_topdir ${BUILD}" -ba "${BUILD}/SPECS/ec2-instance-connect-selinux.spec"
cp "${BUILD}"/SRPMS/*.src.rpm "${BUILD}"/RPMS/noarch/*.rpm "${OUT}/"
