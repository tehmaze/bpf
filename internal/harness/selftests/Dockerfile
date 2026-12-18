# SPDX-License-Identifier: MIT
#
# Build image for internal/harness/selftests/build.sh. It holds the toolchain that
# compiles the Linux BPF verifier selftests; the GPL-2.0 sources themselves
# are fetched at run time and never baked in.
#
# The base image is pinned by index digest (debian:trixie-slim). Packages come
# from a snapshot.debian.org timestamp, so a rebuild resolves the same
# versions. Versions resolved with the snapshot below (linux/amd64):
#
#   clang            1:19.0-63        (Debian clang version 19.1.7)
#   llvm             1:19.0-63
#   make             4.4.1-2
#   bpftool          7.5.0+6.12.121-1 (bpftool v7.5.0, libbpf v1.5)
#   python3          3.13.5-1
#   git              1:2.47.3-0+deb13u1
#   curl             8.14.1-2+deb13u7
#   jq               1.7.1-6+deb13u4
#   libc6-dev        2.41-12+deb13u6  (libc6-dev-i386 supplies gnu/stubs-32.h,
#                                      which the bpf target pulls in)
#   linux-libc-dev   6.12.121-1
#   binutils, file, xz-utils, zstd, bzip2, lz4, lzop (for extract-vmlinux),
#   gzip, tar, ca-certificates
#
# build.sh also records the image id and key package versions in BUILD.txt.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG SNAPSHOT=20261214T000000Z

RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; \
    for suite in trixie trixie-updates; do \
      echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ ${suite} main"; \
    done > /etc/apt/sources.list; \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}/ trixie-security main" >> /etc/apt/sources.list; \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bpftool binutils bzip2 ca-certificates clang curl file git gzip jq libc6-dev \
      libc6-dev-i386 linux-libc-dev lz4 lzop llvm make python3 tar xz-utils zstd; \
    rm -rf /var/lib/apt/lists/*
