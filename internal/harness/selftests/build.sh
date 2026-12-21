#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Compile the Linux BPF verifier selftests (progs/verifier_*.c, and the
# dynptr tests progs/dynptr_success.c and progs/dynptr_fail.c) into BPF
# objects, inside a pinned Docker image.
#
#   sh internal/harness/selftests/build.sh OUTDIR
#
# The selftests are GPL-2.0, so they are fetched and compiled at build time and
# the objects are never committed. See README.md in this directory.
#
# Environment overrides:
#   SELFTESTS_PLATFORM   docker platform for the image (default linux/amd64)
#   SELFTESTS_KERNEL     kernel series to take vmlinux BTF from (default 7.3)
#   SELFTESTS_KERNELS_TXT path to the pinned kernel list
#   SELFTESTS_JOBS       parallel compiles (default: number of CPUs)
# shellcheck disable=SC2153
set -eu

# Pinned upstream source: Linux v7.3.
LINUX_URL=https://github.com/torvalds/linux.git
LINUX_TAG=v7.3
LINUX_COMMIT=c03c1a14507dfaf8b856c2608f9ac216021fc222

# Flags follow tools/testing/selftests/bpf/Makefile at that commit, for the
# default test_progs runner: BPF_CFLAGS + CLANG_CFLAGS + -DENABLE_ATOMICS_TESTS,
# built with CLANG_BPF_BUILD_RULE (-O2 --target=bpfel -mcpu=v3). The no_alu32
# runner uses -mcpu=v2 and the cpuv4 runner -mcpu=v4; neither is built here.
BPF_FLAGS_FIXED="-g -Wall -Werror -D__TARGET_ARCH_x86 -mlittle-endian \
 -std=gnu11 -fno-strict-aliasing -Wno-microsoft-anon-tag -fms-extensions \
 -Wno-compare-distinct-pointer-types -Wno-initializer-overrides \
 -DENABLE_ATOMICS_TESTS -O2 --target=bpfel -mcpu=v3"

here=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)

# Compile one source file; run by xargs through "build.sh __compile FILE".
compile_one() {
	src=$1
	name=$(basename "$src" .c)
	# shellcheck disable=SC2086
	if clang $CFLAGS -c "$src" -o "$OUT/$name.bpf.o.tmp" >"$WORK/logs/$name.log" 2>&1; then
		mv "$OUT/$name.bpf.o.tmp" "$OUT/$name.bpf.o"
		echo "selftests: compiled $name"
	else
		rm -f "$OUT/$name.bpf.o.tmp"
		echo 1 >"$WORK/logs/$name.failed"
		echo "selftests: failed $name (see work/logs/$name.log)"
	fi
}

if [ "${1:-}" = "__compile" ]; then
	compile_one "$2"
	exit 0
fi

if [ "${1:-}" != "__inner" ]; then
	# ---------------------------------------------------------------- host
	if [ $# -ne 1 ]; then
		echo "usage: sh $0 OUTDIR" >&2
		exit 2
	fi
	mkdir -p -- "$1"
	out=$(CDPATH="" cd -- "$1" && pwd)
	platform=${SELFTESTS_PLATFORM:-linux/amd64}
	series=${SELFTESTS_KERNEL:-7.3}
	kernels=${SELFTESTS_KERNELS_TXT:-$here/../vmrun/kernels.txt}

	pin=$(awk -v s="$series" '$1 == s { print $2, $3 }' "$kernels")
	if [ -z "$pin" ]; then
		echo "build.sh: no $series line in $kernels" >&2
		exit 1
	fi
	kver=${pin% *}
	kdigest=${pin#* }

	tag=tehmaze-bpf-selftests:$(cksum <"$here/Dockerfile" | cut -d' ' -f1)
	echo "selftests: building image $tag ($platform)"
	docker build --quiet --platform "$platform" -t "$tag" \
		-f "$here/Dockerfile" "$here" >/dev/null
	image_id=$(docker image inspect --format '{{.Id}}' "$tag")
	echo "selftests: running the build in $tag, output in $out"

	docker run --rm --platform "$platform" \
		-u "$(id -u):$(id -g)" -e HOME=/tmp \
		-e KVER="$kver" -e KDIGEST="$kdigest" -e IMAGE_ID="$image_id" \
		-e SELFTESTS_JOBS="${SELFTESTS_JOBS:-}" \
		-v "$out:/out" -v "$here/build.sh:/build.sh:ro" \
		"$tag" sh /build.sh __inner
	exit $?
fi

# ------------------------------------------------------------------ container
OUT=/out
SRC=$OUT/src
WORK=$OUT/work
BPFDIR=$SRC/tools/testing/selftests/bpf
mkdir -p "$WORK"

# Progress goes to stdout, so long CI steps show what they are working on.
log() { echo "selftests: $*"; }

# 1. Sparse, shallow, blob-filtered fetch of the pinned commit, cached in SRC.
fetch_source() {
	if [ -d "$SRC/.git" ] &&
		[ "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)" = "$LINUX_COMMIT" ] &&
		[ -f "$BPFDIR/progs/verifier_and.c" ] &&
		[ -d "$BPFDIR/libarena/include" ] &&
		[ -f "$BPFDIR/test_kmods/bpf_testmod_kfunc.h" ]; then
		log "source cached at $LINUX_COMMIT"
		return
	fi
	log "fetching $LINUX_TAG ($LINUX_COMMIT)"
	rm -rf "$SRC"
	mkdir -p "$SRC"
	git -C "$SRC" init -q .
	git -C "$SRC" remote add origin "$LINUX_URL"
	git -C "$SRC" sparse-checkout init --no-cone
	git -C "$SRC" sparse-checkout set \
		/COPYING /LICENSES/ \
		/scripts/bpf_doc.py /scripts/extract-vmlinux \
		/include/uapi/linux/bpf.h \
		/tools/build/ /tools/scripts/ /tools/lib/bpf/ /tools/include/ \
		'/tools/arch/*/include/' \
		/tools/testing/selftests/bpf/progs/ \
		/tools/testing/selftests/bpf/libarena/include/ \
		'/tools/testing/selftests/bpf/test_kmods/*.h' \
		'/tools/testing/selftests/bpf/*.h'
	n=0
	until git -C "$SRC" fetch -q --depth 1 --filter=blob:none origin "$LINUX_COMMIT"; do
		n=$((n + 1))
		[ "$n" -lt 4 ] || { log "fetch failed"; exit 1; }
		sleep 5
	done
	git -C "$SRC" checkout -q --detach FETCH_HEAD
	got=$(git -C "$SRC" rev-parse HEAD)
	if [ "$got" != "$LINUX_COMMIT" ]; then
		log "commit mismatch: got $got, want $LINUX_COMMIT"
		exit 1
	fi
}

# 2. libbpf headers, including the generated bpf_helper_defs.h.
install_headers() {
	inc=$WORK/include
	if [ -f "$inc/bpf/bpf_helper_defs.h" ] && [ -f "$WORK/.headers-$LINUX_COMMIT" ]; then
		log "libbpf headers cached"
		return
	fi
	log "installing libbpf headers"
	rm -rf "$inc" "$WORK/libbpf-build"
	mkdir -p "$WORK/libbpf-build"
	# Install to the container's own filesystem: bind mounts from macOS
	# hosts refuse the chmod that install(1) does.
	rm -rf /tmp/inst
	make -s -C "$SRC/tools/lib/bpf" srctree="$SRC" ARCH=x86 CC=clang HOSTCC=clang \
		OUTPUT="$WORK/libbpf-build/" DESTDIR=/tmp/inst prefix= \
		install_headers >&2
	cp -R /tmp/inst/include "$inc"
	touch "$WORK/.headers-$LINUX_COMMIT"
}

# 3. vmlinux.h from the BTF of the pinned ci-kernels image (amd64).
make_vmlinux() {
	kdir=$WORK/kernel
	stamp=$kdir/.done-$KDIGEST
	if [ -f "$stamp" ]; then
		log "vmlinux.h cached (ci-kernels:$KVER)"
		return 0
	fi
	log "generating vmlinux.h from ci-kernels:$KVER"
	rm -rf "$kdir"
	mkdir -p "$kdir"
	repo=cilium/ci-kernels
	reg=https://ghcr.io/v2/$repo
	token=$(curl -fsS "https://ghcr.io/token?service=ghcr.io&scope=repository:$repo:pull" | jq -r .token)
	auth="Authorization: Bearer $token"
	idx_types="application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json"
	img_types="application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"

	curl -fsS -H "$auth" -H "Accept: $idx_types" "$reg/manifests/$KDIGEST" >"$kdir/index.json"
	echo "${KDIGEST#sha256:}  $kdir/index.json" | sha256sum -c - >&2
	mdigest=$(jq -r '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest' "$kdir/index.json")
	curl -fsS -H "$auth" -H "Accept: $img_types" "$reg/manifests/$mdigest" >"$kdir/manifest.json"
	echo "${mdigest#sha256:}  $kdir/manifest.json" | sha256sum -c - >&2
	for layer in $(jq -r '.layers[].digest' "$kdir/manifest.json"); do
		log "downloading layer $layer"
		curl -fsSL -H "$auth" -o "$kdir/layer.tar" "$reg/blobs/$layer"
		echo "${layer#sha256:}  $kdir/layer.tar" | sha256sum -c - >&2
		tar -xf "$kdir/layer.tar" -C "$kdir" boot/vmlinuz 2>/dev/null || true
		rm -f "$kdir/layer.tar"
	done
	[ -f "$kdir/boot/vmlinuz" ] || { log "no boot/vmlinuz in image"; return 1; }
	log "extracting BTF from vmlinuz"
	sh "$SRC/scripts/extract-vmlinux" "$kdir/boot/vmlinuz" >"$kdir/vmlinux" || {
		log "could not extract vmlinux from vmlinuz"; return 1; }
	bpftool btf dump file "$kdir/vmlinux" format c >"$kdir/vmlinux.h" || {
		log "bpftool could not read BTF from vmlinux"; return 1; }
	cp "$kdir/vmlinux.h" "$WORK/include/vmlinux.h"
	rm -f "$kdir/vmlinux" "$kdir/boot/vmlinuz"
	touch "$stamp"
}

fetch_source
install_headers
if make_vmlinux; then
	VMLINUX=yes
	[ -f "$WORK/include/vmlinux.h" ] || cp "$WORK/kernel/vmlinux.h" "$WORK/include/vmlinux.h"
else
	VMLINUX=no
	rm -f "$WORK/include/vmlinux.h"
fi

# 4. Compile every source separately.

# sources lists the sources to compile, relative to BPFDIR, one per line.
sources() {
	find progs -name "verifier_*.c"
	for f in progs/dynptr_success.c progs/dynptr_fail.c; do
		[ -f "$f" ] && echo "$f"
	done
}
sysinc=$(clang -v -E - </dev/null 2>&1 |
	sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }' |
	tr '\n' ' ')
# Same order as the Makefile: BPF_CFLAGS, CLANG_CFLAGS, rule flags.
CFLAGS="-I$WORK/include -I$BPFDIR -I$SRC/tools/include/uapi \
 -I$SRC/tools/include -I$BPFDIR/libarena/include -I$WORK/usr/include \
 $BPF_FLAGS_FIXED $sysinc -ffile-prefix-map=$SRC=/linux"

rm -f "$OUT"/*.bpf.o
mkdir -p "$WORK/logs"
rm -f "$WORK"/logs/*
cd "$BPFDIR"

jobs=${SELFTESTS_JOBS:-}
[ -n "$jobs" ] || jobs=$(nproc)
log "compiling $(sources | wc -l | tr -d ' ') sources with $jobs jobs"
export CFLAGS OUT WORK
sources | sort | tr '\n' '\0' |
	xargs -0 -n 1 -P "$jobs" sh /build.sh __compile

# 5. BUILD.txt and SOURCES.txt, free of timestamps so reruns are comparable.
{
	echo "# commit $LINUX_COMMIT ($LINUX_TAG)"
	echo "# clang $(clang --version | sed -n 1p)"
	echo "# image $IMAGE_ID"
	for p in clang llvm make bpftool python3 git libc6-dev linux-libc-dev; do
		echo "# pkg $p $(dpkg-query -W -f='${Version}' "$p")"
	done
	echo "# bpftool $(bpftool version | sed -n 1p)"
	echo "# flags $CFLAGS"
	echo "# vmlinux.h $VMLINUX (ci-kernels:$KVER $KDIGEST, linux/amd64)"
	for src in $(sources | sort); do
		name=$(basename "$src" .c)
		if [ -f "$OUT/$name.bpf.o" ]; then
			echo "ok $name"
		else
			reason=$(grep -m1 'error' "$WORK/logs/$name.log" || sed -n 1p "$WORK/logs/$name.log")
			reason=$(echo "$reason" | sed "s|$SRC/||g; s|^[^ ]*/||" | tr -s '\t ' ' ' | cut -c1-200)
			echo "fail $name $reason"
		fi
	done
} >"$OUT/BUILD.txt"

cat >"$OUT/SOURCES.txt" <<SRCEOF
upstream: $LINUX_URL
tag: $LINUX_TAG
commit: $LINUX_COMMIT
paths: tools/testing/selftests/bpf/progs, tools/testing/selftests/bpf/*.h,
  tools/testing/selftests/bpf/libarena/include, tools/testing/selftests/bpf/test_kmods/*.h,
  tools/lib/bpf, tools/include, tools/arch/*/include, tools/scripts, tools/build,
  scripts/bpf_doc.py, scripts/extract-vmlinux, include/uapi/linux/bpf.h
vmlinux.h: generated from the BTF of ghcr.io/cilium/ci-kernels:$KVER@$KDIGEST (linux/amd64)

License: the Linux kernel BPF selftests are licensed GPL-2.0 (some files
GPL-2.0 OR BSD-2-Clause or similar; see the SPDX header of each source file
and COPYING in the upstream tree). The .bpf.o files in this directory are
derived works of those sources. They are build artifacts, are not part of the
tehmaze/bpf repository, and must not be committed or redistributed with it.
SRCEOF

ok=$(grep -c '^ok ' "$OUT/BUILD.txt" || true)
total=$(grep -c '^\(ok\|fail\) ' "$OUT/BUILD.txt" || true)
log "compiled $ok of $total; see $OUT/BUILD.txt"
