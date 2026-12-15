#!/bin/sh
# Regenerate the *.bin goldens of this directory with go-seccomp-bpf's own
# Policy.Assemble (pinned in oracle/go.mod). The library targets
# runtime.GOARCH, so the generator is built and run for amd64 and arm64; it
# only assembles, so no Linux and no kernel is involved. The output is
# committed; the tests never run this. Needs network access the first time.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here/oracle"
go mod tidy
rm -f "$here"/*.bin
for goarch in amd64 arm64; do
	GOARCH=$goarch go run . -out "$here" "$here"/*.yml
done
