#!/bin/sh
# dist.sh TAG [OS/ARCH ...]
#
# Builds the release binaries of TAG into dist/: bpf-seccomp and bpf-verify for
# vX.Y.Z, bpf-tracing for tetragon/vX.Y.Z. There is one binary per command and
# platform, named COMMAND-OS-ARCH (COMMAND-windows-ARCH.exe on Windows), and
# SHA256SUMS and SHA3-256SUMS files over them, both in the "HASH  FILE" format
# of sha256sum. Without platforms it builds the default list below. DIST sets
# another output directory.
#
# The binaries are static (CGO_ENABLED=0), built with -trimpath and, with
# GOWORK=off, from the dependencies that go install would use. The go command
# stamps the module version from the git tag of a clean checkout, so
# "go version -m" on a binary and the compiler field of a bpf-seccomp
# -manifest name the release. TAG is only checked against that stamp by the
# release workflow.
#
# Run from the repository root (make dist VERSION=x.y.z [MODULE=tetragon]).

set -eu

tag=${1:?usage: dist.sh TAG [OS/ARCH ...]}
shift
# shellcheck source-path=SCRIPTDIR source=lib/release-tag.sh
. "$(dirname "$0")/lib/release-tag.sh"
release_tag "$tag"
platforms=${*:-linux/amd64 linux/arm64 linux/386 linux/arm linux/riscv64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64}

out=${DIST:-dist}
rm -rf "$out"
mkdir -p "$out"
out=$(cd "$out" && pwd)

for p in $platforms; do
	os=${p%/*}
	arch=${p#*/}
	for command in $release_commands; do
		name=$command-$os-$arch
		[ "$os" = windows ] && name=$name.exe
		(cd "$release_dir" && GOWORK=off CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$out/$name" "./cmd/$command")
		echo "built $name ($tag)"
	done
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
if command -v sha256sum >/dev/null; then sha256sum -- bpf-*; else shasum -a 256 -- bpf-*; fi >SHA256SUMS
for f in bpf-*; do sha3 "$f"; done >SHA3-256SUMS
cat SHA256SUMS SHA3-256SUMS
