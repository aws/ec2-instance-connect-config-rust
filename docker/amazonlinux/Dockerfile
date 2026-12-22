# Clean Amazon Linux build host for bin/make_rpm.sh.
# Build with --build-arg RELEASE=2023 or 2027.
ARG RELEASE=2023
FROM public.ecr.aws/amazonlinux/amazonlinux:${RELEASE}
RUN dnf -y install rpm-build rust-toolset openssh-server ca-certificates systemd-rpm-macros tar xz gzip && dnf clean all
