# The qemu half of "make loadcheck" on hosts without KVM (macOS with Docker
# Desktop): qemu and CA certificates, nothing else. The bpf-loadcheck binary
# and the test binary are bind-mounted, so the image never needs rebuilding
# for a code change.
#
# Build it for the Docker host's own architecture, not linux/amd64: on Apple
# silicon that makes qemu a native arm64 process that emulates the amd64
# guest (one layer of emulation), instead of an emulated amd64 qemu
# emulating the guest (two).
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-system-x86 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
