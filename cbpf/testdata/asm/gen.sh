#!/bin/sh
# Regenerates cbpf/testdata/asm/*.dd from *.bpf with the Linux kernel's bpf_asm
# (tools/bpf, tag v6.12) built in a pinned Debian container. Needs docker only
# here; `go test` never does. Usage: sh cbpf/testdata/asm/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
export DOCKER_DEFAULT_PLATFORM=linux/arm64
docker build -q -t bpf-asm-gen . >/dev/null
rm -f ./*.dd
docker run --rm -v "$here":/in:ro bpf-asm-gen sh -eu -c '
	mkdir /tmp/out
	for f in /in/*.bpf; do
		bpf_asm -c "$f" > /tmp/out/$(basename "${f%.bpf}").dd
	done
	tar -C /tmp/out --sort=name --mtime=@0 --owner=0 --group=0 -cf - .
' | tar -xf -
