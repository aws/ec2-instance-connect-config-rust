# Clean build host for bin/make_selinux_rpm.sh on Amazon Linux and CentOS
# Stream. RHEL's Universal Base Image does not carry selinux-policy-devel, so
# RHEL's package is built on a RHEL host of the same release, where the same
# packages, including git for RHEL 8's SELinux macros, are installed.
#   --build-arg BASE=public.ecr.aws/amazonlinux/amazonlinux:2027
#   --build-arg BASE=quay.io/centos/centos:stream10
ARG BASE=public.ecr.aws/amazonlinux/amazonlinux:2023
FROM ${BASE}
RUN dnf -y install rpm-build make bzip2 git selinux-policy-devel "pkgconfig(systemd)" tar gzip && dnf clean all
