#!/bin/sh
# Regenerate the *.oci.json goldens of this directory with containers-common's
# own code (go.podman.io/common, pinned in oracle/go.mod), in a Go container
# with libseccomp for amd64 and arm64. The output is committed; the tests
# never run this. Needs docker and network access. The amd64 run is emulated
# on an arm64 host.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
rm -f ./*.oci.json
for platform in linux/amd64 linux/arm64; do
	docker run --rm --platform "$platform" -v "$here":/work -w /work/oracle golang:1.27-bookworm sh -eu -c '
		apt-get update -qq && apt-get install -y -qq libseccomp-dev >/dev/null
		go mod tidy
		go run -tags seccomp . -out /work $(ls /work/*.json | grep -v "\.oci\.json$")
	'
done
