#!/bin/sh
# gen.sh refreshes the goldens of the OCI runtime oracle for the machine of
# the Docker host: it runs runc and crun (official static release binaries,
# pinned below and in ../SOURCES.md) on every profile of ../profiles in a
# privileged container and writes
#
#   ../<machine>/INFO                       kernel, image and runtime versions
#   ../<machine>/<profile>.<runtime>.filters  the filter the runtime installed
#   ../<machine>/<profile>.<runtime>.error    or the runtime's refusal
#
# <machine> is aarch64 or x86_64. A profile tagged .amd64. or .arm64. runs only
# on that architecture. Run it once on an arm64 and once on an amd64 Docker
# host (emulation will not do: a seccomp filter checks the architecture of
# the real system calls). It needs Docker, Go and network access, so the
# tests never run it. The profiles themselves are written by
#
#   go test ./seccomp -run TestRuntimesOracle -update-runtimes
#
# SAFETY: the runtimes install ordinary classic BPF seccomp filters in a
# throwaway container. No eBPF program is loaded, and nothing runs under the
# filters: the oracle stops each container in the seccomp() call itself.
set -eu

runc_version=1.6.1
runc_sha256_amd64=6365b6142b042ad76e8bee7e9d2e55713f6ff67e7a764590257fc70b1a63fac8
runc_sha256_arm64=ee5749fa3e7478e8579c4c74db8d83f1a3636ce89f9527a83b573b468ab6eca5
crun_version=1.32
crun_sha256_amd64=5774caf8c8829ddd80581b8cb43b49ead741bc07d647c80b857d66674764bae7
crun_sha256_arm64=728faf5ff2bea4c2c87f9e34f4b885f7b73325dd2670651df6711348d6f05a74
image=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)

machine=$(docker info --format '{{.Architecture}}')
case "$machine" in
aarch64 | arm64) machine=aarch64 goarch=arm64 runc_sha=$runc_sha256_arm64 crun_sha=$crun_sha256_arm64 ;;
x86_64 | amd64) machine=x86_64 goarch=amd64 runc_sha=$runc_sha256_amd64 crun_sha=$crun_sha256_amd64 ;;
*) echo "unsupported docker host architecture $machine" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

fetch() { # url sha256 file
	curl -fsSL -o "$3" "$1"
	got=$(sha256 "$3")
	if [ "$got" != "$2" ]; then
		echo "$1: sha256 $got, want $2" >&2
		exit 1
	fi
	chmod 755 "$3"
}

fetch "https://github.com/opencontainers/runc/releases/download/v$runc_version/runc.$goarch" "$runc_sha" "$tmp/runc"
fetch "https://github.com/containers/crun/releases/download/$crun_version/crun-$crun_version-linux-$goarch" "$crun_sha" "$tmp/crun"
(cd "$here" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$tmp/oracle" .)

out="$top/$machine"
mkdir -p "$out"
rm -f "$out"/*.filters "$out"/*.error
docker run --rm --privileged --cgroupns=private --platform "linux/$goarch" \
	-v "$tmp":/tools:ro -v "$top":/data "$image" sh -eu -c '
		/tools/oracle gen -profiles /data/profiles -out /data/'"$machine"' -goarch '"$goarch"' runc=/tools/runc crun=/tools/crun
		{
			echo "image '"$image"'"
			echo "kernel $(uname -r)"
			echo "runc $(/tools/runc --version | tr "\n" " " | sed "s/ *$//")"
			echo "crun $(/tools/crun --version | tr "\n" " " | sed "s/ *$//")"
		} >/data/'"$machine"'/INFO
	'
