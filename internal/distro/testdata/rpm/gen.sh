#!/bin/sh
# Builds the stub kernel packages the extractor tests read, with rpmbuild in a
# pinned AlmaLinux 9.4 container, so a rerun gives byte-identical files.
#
#   sh gen.sh        (needs docker; run it in this directory)
#
# Each package is named like a kernel-core build and holds a stub bzImage
# (a valid x86 setup header and a version string, no kernel) and a real,
# trimmed kernel config (config-rhel-9.4.txt) under /lib/modules/<release>/.
# The payload compressions differ so the extractor sees each of them:
#
#   stub-xz.rpm        xz       /lib/modules/<release>/{vmlinuz,config}
#   stub-zstd.rpm      zstd     same
#   stub-gzip-boot.rpm gzip     /boot/{vmlinuz,config}-<release> (the layout
#                               some vendor kernels use)
#   stub-mismatch.rpm  xz       the bzImage names another release than the
#                               package (the extractor must refuse it)
#
# The image is the linux/amd64 manifest of almalinux:9.4, pinned by digest.
# rpm-build comes from the AlmaLinux 9.4 vault, which does not change.
set -eu

IMAGE=almalinux@sha256:6cdbb0bf466b78bd5bab92ae524e6ed5d75507075399d11c2b635e15e1880e74
here=$(cd "$(dirname "$0")" && pwd)

docker run --rm --platform linux/amd64 \
	-v "$here":/work \
	"$IMAGE" sh /work/build.sh
