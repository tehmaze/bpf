#!/bin/sh
# gen.sh writes <arch>.json, the seccomp profile that containerd (the version
# in gen/go.mod) gives a RuntimeDefault pod on that architecture, and INFO,
# the capabilities it was generated for. containerd reads the architecture
# and the kernel release of the machine, so the generator runs once per
# architecture, in a container of that platform; Docker must be able to
# emulate the foreign ones. It needs Docker and the network, so the tests
# never run it. No profile is installed.
set -eu

# golang:1.27.5-trixie, one manifest per platform: Docker cannot hold two
# platforms of one index digest.
image_amd64=golang@sha256:187ee4553ae5186379f8d809ee20c9d2936de4d3054a5deedc189ec6128be5f2
image_arm64=golang@sha256:18472be64fa41bf765d64a23f6e4098f52cc60f10bfb9e17fd217a08010a58ae
image_riscv64=golang@sha256:49bdeb008c43104d4aa1623d6aa28dcc1ddab8d5ff925324f9781a4e41e86d1b
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for arch in amd64 arm64 riscv64; do
	eval "image=\$image_$arch"
	docker run --rm --platform "linux/$arch" -v "$dir/gen:/src:ro" "$image" \
		timeout 900 sh -c 'cp -r /src /tmp/gen && cd /tmp/gen && go run .' \
		>"$dir/$arch.json" 2>"$tmp/$arch.log" || { cat "$tmp/$arch.log" >&2; exit 1; }
	grep '^capabilities:' "$tmp/$arch.log" >"$tmp/$arch.caps"
done

cmp "$tmp/amd64.caps" "$tmp/arm64.caps"
cmp "$tmp/amd64.caps" "$tmp/riscv64.caps"
{
	echo "containerd: $(sed -n 's/^require github.com\/containerd\/containerd\/v2 //p' "$dir/gen/go.mod")"
	echo "image: golang:1.27.5-trixie"
	cat "$tmp/amd64.caps"
} >"$dir/INFO"
