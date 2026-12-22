# Clean Ubuntu build host for bin/make_deb.sh. Build with
# --build-arg RELEASE=22.04, 24.04 or 26.04.
ARG RELEASE=24.04
FROM public.ecr.aws/ubuntu/ubuntu:${RELEASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential debhelper rustc-1.91 cargo-1.91 xz-utils ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/*
