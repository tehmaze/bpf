#!/bin/sh
# dist.sh VERSION [OS/ARCH ...]
#
# Builds the release archives of bpf-seccomp and bpf-loadcheck into dist/:
# one archive per platform, named bpf_VERSION_OS_ARCH.tar.gz (.zip for
# Windows), each holding both commands, LICENSE.md and README.md, and a
# SHA256SUMS file over the archives. Without platforms it builds the default
# list below. DIST sets another output directory.
#
# The binaries are static (CGO_ENABLED=0) and built with -trimpath. The go
# command stamps the module version from the git tag of a clean checkout, so
# "go version -m" on a binary and the compiler field of a -manifest name the
# release.
#
# Run from the repository root (make dist VERSION=x.y.z).

set -eu

version=${1:?usage: dist.sh VERSION [OS/ARCH ...]}
shift
platforms=${*:-linux/amd64 linux/arm64 linux/386 linux/arm linux/riscv64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64}
commands="bpf-seccomp bpf-loadcheck"

out=${DIST:-dist}
rm -rf "$out"
mkdir -p "$out"
outabs=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

for p in $platforms; do
	os=${p%/*}
	arch=${p#*/}
	name=bpf_${version}_${os}_${arch}
	dir=$stage/$name
	mkdir -p "$dir"
	ext=
	[ "$os" = windows ] && ext=.exe
	for c in $commands; do
		CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$dir/$c$ext" "./cmd/$c"
	done
	cp LICENSE.md README.md "$dir/"
	if [ "$os" = windows ]; then
		(cd "$stage" && zip -q -r -X "$outabs/$name.zip" "$name")
	else
		tar -C "$stage" -czf "$out/$name.tar.gz" --owner=0 --group=0 "$name" 2>/dev/null ||
			tar -C "$stage" -czf "$out/$name.tar.gz" "$name"
	fi
	echo "built $name"
done

(cd "$out" && if command -v sha256sum >/dev/null; then sha256sum -- *; else shasum -a 256 -- *; fi) >"$stage/SHA256SUMS"
mv "$stage/SHA256SUMS" "$out/SHA256SUMS"
cat "$out/SHA256SUMS"
