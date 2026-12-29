#!/bin/sh
# Regenerates consts.tsv, widths.tsv and VERSION: the values of the Linux uapi
# constants per architecture, and the width of every system call argument, both
# read from Linux v7.4. The work runs in the pinned container of ./Dockerfile
# (clang -dM -E and a constant evaluation per architecture; see extract.sh);
# docker and network access are needed here, never by go test. Only names and
# numbers are kept: the kernel headers are fetched into the container, which is
# removed afterwards. Then go generate writes the Go tables from these files.
# Usage: sh seccomp/testdata/uapi/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tag=v7.4
export DOCKER_DEFAULT_PLATFORM=linux/arm64
docker build -q -t bpf-uapi-gen "$here" >/dev/null
docker run --rm -e TAG=$tag -v "$here":/out -v "$here":/in:ro bpf-uapi-gen sh -eu -c "
	mkdir -p /src && cd /src
	git clone -q --depth 1 --branch $tag --filter=blob:none --no-checkout https://github.com/torvalds/linux linux
	cd linux
	git sparse-checkout init --cone >/dev/null
	git sparse-checkout set include/uapi include/linux arch/x86/include/uapi arch/arm/include/uapi arch/arm64/include/uapi arch/riscv/include/uapi >/dev/null 2>&1
	git checkout -q
	sh /in/extract.sh
"
cd "$here/../.."
go run ./policy/internal/mkconsts "$here" policy
