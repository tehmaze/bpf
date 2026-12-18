#!/bin/sh
# Builds the stub kernel packages the deb extractor tests read, with dpkg-deb
# in a pinned Debian 12 container, so a rerun gives byte-identical files.
#
#   sh gen.sh        (needs docker; run it in this directory)
#
# Each package is named like a Debian or Ubuntu kernel package and holds a stub
# bzImage (a valid x86 setup header and a version string, no kernel) and/or a
# real, trimmed kernel config (config-debian-12.txt) under /boot. The
# compressions differ so the extractor sees each of them:
#
#   linux-image-6.12.0+stub1-amd64-unsigned  data.tar.xz   Debian layout, image and config
#   linux-image-unsigned-6.8.0-1-generic     data.tar.zst  Ubuntu image package, image only
#   linux-modules-6.8.0-1-generic            data.tar      Ubuntu modules package, config only,
#                                                          uncompressed as Ubuntu builds them
#   linux-image-6.12.0+stub2-amd64-unsigned  data.tar.gz   image and config
#   linux-image-6.12.0+stub3-amd64-unsigned  data.tar.xz   the bzImage names another release
#                                                          than the package (must be refused)
#
# The image is the linux/amd64 manifest of debian:12 (bookworm), pinned by
# digest. dpkg-deb, xz-utils and zstd come from its archive; their versions
# are recorded in dpkg-build.version.
set -eu

IMAGE=debian@sha256:bcaa875e17c4f1b71b5713e1ae5ae9ae71d1c4613ddd356fce7a6f5c27b6a82e
here=$(cd "$(dirname "$0")" && pwd)

docker run --rm --platform linux/amd64 \
	-v "$here":/work \
	"$IMAGE" sh /work/build.sh
