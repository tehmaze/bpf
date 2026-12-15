#!/bin/sh
# Regenerate the testelf fixtures: <name>.bpfel.o and <name>.bpfeb.o from
# src/<name>.c, with their goldens
#
#   <name>.<endian>.btf.txt      bpftool btf dump file X.o format raw
#   <name>.<endian>.objdump.txt  llvm-objdump -dr --no-show-raw-insn --print-imm-hex X.o
#   globals.<endian>.layout.txt  llvm-objdump -h -t -s ... X.o (sections, symbols, data bytes)
#
# and versions.txt (the tool versions that built them). The build runs in a
# Debian image pinned by digest, with the packages pinned by version from a
# snapshot.debian.org archive, so the output is byte-reproducible. The libbpf
# headers (LGPL-2.1 OR BSD-2-Clause) are installed in the image at build time
# and not committed.
#
# Requires docker. Run it from anywhere; it writes next to itself.
set -eu

IMAGE=debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 # debian:trixie-slim
SNAPSHOT=20261201T000000Z
# Package versions in that snapshot (Debian 13 trixie).
PACKAGES='clang-19=1:19.1.7-3+b1 llvm-19=1:19.1.7-3+b1 bpftool=7.5.0+6.12.117-1 libbpf-dev=1:1.5.0-3 linux-libc-dev=6.12.117-1'
NAMES='basic errors globals mapmap jumptab'

here=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" != "--inside" ]; then
	exec docker run --rm \
		-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
		-e IMAGE="$IMAGE" -e SNAPSHOT="$SNAPSHOT" -e PACKAGES="$PACKAGES" -e NAMES="$NAMES" \
		-v "$here:/work" "$IMAGE" sh /work/gen.sh --inside
fi

export LC_ALL=C TZ=UTC DEBIAN_FRONTEND=noninteractive
cat >/etc/apt/sources.list.d/debian.sources <<SRC
Types: deb
URIs: http://snapshot.debian.org/archive/debian/$SNAPSHOT/
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRC
rm -f /etc/apt/sources.list
apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=5 update -qq >/dev/null
# shellcheck disable=SC2086
apt-get install -y -qq --no-install-recommends $PACKAGES >/dev/null

arch=$(uname -m)-linux-gnu
cd /work/src
for name in $NAMES; do
	for target in bpfel bpfeb; do
		out=/work/$name.$target
		clang-19 --target=$target -O2 -g -mcpu=v3 -std=gnu11 -fno-strict-aliasing \
			-Wall -Werror -Wno-unused-function -Wno-compare-distinct-pointer-types \
			-I. -I/usr/include/$arch -c "$name.c" -o "$out.o"
		llvm-strip-19 --strip-debug "$out.o"
		(cd /work && llvm-objdump-19 -dr --no-show-raw-insn --print-imm-hex "$name.$target.o" >"$name.$target.objdump.txt")
		(cd /work && bpftool btf dump file "$name.$target.o" format raw >"$name.$target.btf.txt")
		if [ "$name" = globals ]; then
			# Section sizes, symbols and the bytes of the data sections.
			(cd /work && {
				llvm-objdump-19 -h -t "$name.$target.o"
				llvm-objdump-19 -s -j .data -j .rodata -j .data.extra -j .rodata.extra -j .rodata.str1.1 "$name.$target.o"
			} >"$name.$target.layout.txt")
		fi
	done
done

{
	echo "image: $IMAGE"
	echo "snapshot: $SNAPSHOT"
	dpkg-query -W -f '${Package}=${Version}\n' clang-19 llvm-19 bpftool libbpf-dev linux-libc-dev | sort
} >/work/versions.txt

chown -R "$HOST_UID:$HOST_GID" /work
