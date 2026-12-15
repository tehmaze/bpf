#!/bin/sh
# Regenerates seccomp/testdata/kernel/{actions.tsv,level*.bin,level*.cases,level*.golden}
# inside the pinned libseccomp v2.5.5 container of testdata/seccomp (see its
# Dockerfile). The API levels of seccomp_api_set emulate kernels that lack the
# KILL_PROCESS, LOG and NOTIFY actions. Needs docker only here; `go test` never
# does. Usage: sh seccomp/testdata/kernel/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../../../testdata/seccomp"
export DOCKER_DEFAULT_PLATFORM=linux/arm64
docker build -q -t bpf-seccomp-gen "$src" >/dev/null
rm -f "$here"/actions.tsv "$here"/level*.bin "$here"/level*.cases "$here"/level*.golden
docker run --rm -v "$here":/out bpf-seccomp-gen sh -eu -c '
	gcc -O1 -Wall -o /tmp/gen /out/gen.c -lseccomp
	mkdir /tmp/w && /tmp/gen /tmp/w
	cd /tmp/w
	for c in level*.cases; do
		p=${c%.cases}
		while read -r arch nr; do
			case $arch in x86_64) av=0xc000003e;; x86) av=0x40000003;; aarch64) av=0xc00000b7;; esac
			res=$(scmp_bpf_sim -f "$p.bin" -a "$arch" -s "$nr" -0 0 -1 0 -2 0 -3 0 -4 0 -5 0 2>&1 || true)
			# scmp_bpf_sim v2.5.5 does not know SECCOMP_RET_USER_NOTIF and prints
			# ERROR for it; the only action in these filters it can be.
			if [ "$res" = ERROR ]; then res=NOTIFY; fi
			echo "$av $nr 0x0 0 0 0 0 0 0 $res"
		done < "$c" > "$p.golden"
	done
	cp actions.tsv level* /out/
'
