# SPDX-License-Identifier: MIT
#
# Build image for internal/harness/toolsobj/build.sh. It holds the toolchain
# that compiles the BPF objects of public tools; the sources, most of them
# GPL, are fetched at run time and never baked in.
#
# The base image is pinned by index digest (debian:trixie-slim) and packages
# come from a snapshot.debian.org timestamp, so a rebuild resolves the same
# versions: clang and llvm 1:19.0-63 (19.1.7), bpftool 7.5.0+6.12.121-1.
# libc6-dev-i386 supplies gnu/stubs-32.h, which the bpf target pulls in.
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
      bpftool ca-certificates clang git libc6-dev libc6-dev-i386 linux-libc-dev \
      llvm m4 make python3; \
    rm -rf /var/lib/apt/lists/*
