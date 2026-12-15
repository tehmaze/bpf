#!/bin/sh
# Regenerates the *.bin and *.unknown files next to the
# *.oci.json files of this directory: libseccomp's own compile of our OCI
# output, the judge of oracle 2. The OCI files come from the Go tests
# (go test ./seccomp/policy -run TestOCIGolden -update). Needs docker; the
# tests never run this. libseccomp is that of the pinned Debian image below
# (2.6.0 in trixie). One libseccomp context holds all
# architectures of a profile, as a runtime does.
# Usage: sh seccomp/policy/testdata/libseccomp/gen-oracle.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=golang:1.27.3-trixie # index digest sha256:af1bfc2614ebb1dbd31af514b78740fd678850e76498762b425ecee4c5c6ea80
rm -f "$here"/*.bin "$here"/*.unknown
docker run --rm --platform linux/arm64 -v "$here":/work "$image" sh -eu -c '
	apt-get update -qq && apt-get install -y -qq libseccomp-dev >/dev/null 2>&1
	echo "libseccomp $(dpkg-query -W -f="\${Version}" libseccomp-dev)" > /work/VERSION
	cp -r /work/loader /tmp/loader && cd /tmp/loader
	go build -o /tmp/loader-bin .
	/tmp/loader-bin /work /work/*.oci.json
'
