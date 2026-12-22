# Clean RHEL-family build host for bin/make_rpm.sh. The default is the RHEL 9
# Universal Base Image; pass BASE for RHEL 8 or 10, or CentOS Stream, for example
#   --build-arg BASE=registry.access.redhat.com/ubi8/ubi
#   --build-arg BASE=registry.access.redhat.com/ubi10/ubi
#   --build-arg BASE=quay.io/centos/centos:stream10
ARG BASE=registry.access.redhat.com/ubi9/ubi
FROM ${BASE}
RUN dnf -y install rpm-build rust-toolset openssh-server ca-certificates systemd-rpm-macros tar xz gzip && dnf clean all
