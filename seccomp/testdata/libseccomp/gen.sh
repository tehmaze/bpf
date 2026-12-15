#!/bin/sh
# Regenerates seccomp/testdata/libseccomp/*.bin and *.golden inside a pinned Debian
# container with libseccomp v2.5.5 built from source. Needs docker only here;
# `go test` never does. Also writes P.oci.json per policy. Usage: sh seccomp/testdata/libseccomp/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
export DOCKER_DEFAULT_PLATFORM=linux/arm64
docker build -q -t bpf-seccomp-gen . >/dev/null
rm -f ./*.bin ./*.golden ./*.oci.json
docker run --rm -v "$here":/out bpf-seccomp-gen sh -eu -c '
	gcc -O1 -Wall -o /tmp/gen /out/gen.c -lseccomp
	mkdir /tmp/w && /tmp/gen /tmp/w
	cd /tmp/w
	for c in *.cases; do
		p=${c%.cases}
		sort -u "$c" > "$p.sorted"
		while read -r arch nr a0 a1 a2 a3 a4 a5; do
			case $arch in
			x86_64) av=0xc000003e;; aarch64) av=0xc00000b7;;
			x86) av=0x40000003;; arm) av=0x40000028;;
			x32) av=0xc000003e;; riscv64) av=0xc00000f3;;
			esac
			res=$(scmp_bpf_sim -f "$p.bin" -a "$arch" -s "$nr" -0 "$a0" -1 "$a1" -2 "$a2" -3 "$a3" -4 "$a4" -5 "$a5")
			echo "$av $nr 0x0 $a0 $a1 $a2 $a3 $a4 $a5 $res"
		done < "$p.sorted" > "$p.golden"
	done
	cp *.bin *.golden *.oci.json /out/
'
