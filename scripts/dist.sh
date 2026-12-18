#!/bin/sh
# dist.sh VERSION [OS/ARCH ...]
#
# Builds the release binaries of bpf-seccomp into dist/: one binary per
# platform, named bpf-seccomp-OS-ARCH (bpf-seccomp-windows-ARCH.exe on
# Windows), and SHA256SUMS and SHA3-256SUMS files over them, both in the
# "HASH  FILE" format of sha256sum. Without platforms it builds the
# default list below. DIST sets another output directory.
#
# The binaries are static (CGO_ENABLED=0) and built with -trimpath. The go
# command stamps the module version from the git tag of a clean checkout, so
# "go version -m" on a binary and the compiler field of a -manifest name the
# release. VERSION is only checked against that stamp by the release workflow.
#
# Run from the repository root (make dist VERSION=x.y.z).

set -eu

version=${1:?usage: dist.sh VERSION [OS/ARCH ...]}
shift
platforms=${*:-linux/amd64 linux/arm64 linux/386 linux/arm linux/riscv64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64}

out=${DIST:-dist}
rm -rf "$out"
mkdir -p "$out"

for p in $platforms; do
	os=${p%/*}
	arch=${p#*/}
	name=bpf-seccomp-$os-$arch
	[ "$os" = windows ] && name=$name.exe
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$out/$name" ./cmd/bpf-seccomp
	echo "built $name ($version)"
done

# sha3 prints the SHA3-256 of a file as "HASH  FILE", with OpenSSL when it
# has SHA-3 (LibreSSL on macOS does not) and Python otherwise.
sha3() {
	if openssl dgst -sha3-256 /dev/null >/dev/null 2>&1; then
		h=$(openssl dgst -sha3-256 -r "$1")
		echo "${h%% *}  $1"
	else
		python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest() + "  " + sys.argv[1])' "$1"
	fi
}

cd "$out"
if command -v sha256sum >/dev/null; then sha256sum -- bpf-seccomp-*; else shasum -a 256 -- bpf-seccomp-*; fi >SHA256SUMS
for f in bpf-seccomp-*; do sha3 "$f"; done >SHA3-256SUMS
cat SHA256SUMS SHA3-256SUMS
