#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Build the kernel's BPF selftest module bpf_testmod for the pinned guest
# kernels, inside a pinned Docker image, so that the corpus programs that
# call its kfuncs can be judged in a qemu guest.
#
#   sh internal/harness/selftests/build_testmod.sh OUTDIR [SERIES...]
#
# SERIES are kernel series of internal/harness/vmrun/kernels.txt (default:
# every 7.x series). For each, the module is built from the kernel.org
# release that the series pins, with the configuration of its ci-kernels
# image (CONFIG_IKCONFIG), against the vmlinux of that image, and written to
# OUTDIR/<release>/bpf_testmod.ko. The kernel sources are GPL-2.0: they are
# fetched at build time and nothing built here is committed. See README.md.
#
# Environment overrides:
#   TESTMOD_PLATFORM      docker platform for the image (default linux/amd64)
#   SELFTESTS_KERNELS_TXT path to the pinned kernel list
# shellcheck disable=SC2153
set -eu

here=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)

if [ "${1:-}" != "__inner" ]; then
	# ---------------------------------------------------------------- host
	if [ $# -lt 1 ]; then
		echo "usage: sh $0 OUTDIR [SERIES...]" >&2
		exit 2
	fi
	mkdir -p -- "$1"
	out=$(CDPATH="" cd -- "$1" && pwd)
	shift
	platform=${TESTMOD_PLATFORM:-linux/amd64}
	kernels=${SELFTESTS_KERNELS_TXT:-$here/../vmrun/kernels.txt}
	series=$*
	[ -n "$series" ] || series=$(awk '$1 ~ /^7\./ { print $1 }' "$kernels")

	tag=tehmaze-bpf-testmod:$(cksum <"$here/Dockerfile.testmod" | cut -d' ' -f1)
	echo "testmod: building image $tag ($platform)"
	docker build --quiet --platform "$platform" -t "$tag" \
		-f "$here/Dockerfile.testmod" "$here" >/dev/null
	image_id=$(docker image inspect --format '{{.Id}}' "$tag")

	for s in $series; do
		pin=$(awk -v s="$s" '$1 == s { print $2, $3 }' "$kernels")
		if [ -z "$pin" ]; then
			echo "build_testmod.sh: no $s line in $kernels" >&2
			exit 1
		fi
		echo "testmod: $s (${pin% *})"
		docker run --rm --platform "$platform" \
			-u "$(id -u):$(id -g)" -e HOME=/tmp \
			-e KVER="${pin% *}" -e KDIGEST="${pin#* }" -e IMAGE_ID="$image_id" \
			-v "$out:/out" -v "$here/build_testmod.sh:/build_testmod.sh:ro" \
			"$tag" sh /build_testmod.sh __inner
	done
	exit 0
fi

# ------------------------------------------------------------------ container
log() { echo "testmod: $*"; }
WORK=/out/work
SRC=$WORK/linux-$KVER
KDIR=$WORK/kernel-$KVER
DEST=/out/$KVER
mkdir -p "$WORK" "$KDIR"

# 1. The kernel.org release, checked against kernel.org's sha256sums.
fetch_source() {
	if [ -f "$SRC/.done" ]; then
		log "source $KVER cached"
		return
	fi
	major=${KVER%%.*}
	url=https://cdn.kernel.org/pub/linux/kernel/v$major.x
	tarball=$WORK/linux-$KVER.tar.xz
	log "fetching linux-$KVER.tar.xz"
	curl -fsSL -o "$tarball" "$url/linux-$KVER.tar.xz"
	curl -fsSL "$url/sha256sums.asc" | grep " linux-$KVER.tar.xz\$" | sed "s| linux-| $WORK/linux-|" |
		sha256sum -c - >&2
	rm -rf "$SRC"
	tar -xf "$tarball" -C "$WORK"
	rm -f "$tarball"
	touch "$SRC/.done"
}

# 2. The vmlinuz of the pinned ci-kernels image (amd64), checked by digest.
fetch_vmlinuz() {
	if [ -f "$KDIR/.done-$KDIGEST" ]; then
		log "vmlinuz $KVER cached"
		return
	fi
	log "fetching vmlinuz of ci-kernels:$KVER"
	repo=cilium/ci-kernels
	reg=https://ghcr.io/v2/$repo
	token=$(curl -fsS "https://ghcr.io/token?service=ghcr.io&scope=repository:$repo:pull" | jq -r .token)
	auth="Authorization: Bearer $token"
	idx_types="application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json"
	img_types="application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"
	# The pin is an index of platform images, or (some series) one image.
	curl -fsS -H "$auth" -H "Accept: $idx_types,$img_types" "$reg/manifests/$KDIGEST" >"$KDIR/index.json"
	echo "${KDIGEST#sha256:}  $KDIR/index.json" | sha256sum -c - >&2
	if jq -e '.manifests' "$KDIR/index.json" >/dev/null; then
		mdigest=$(jq -r '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest' "$KDIR/index.json")
		curl -fsS -H "$auth" -H "Accept: $img_types" "$reg/manifests/$mdigest" >"$KDIR/manifest.json"
		echo "${mdigest#sha256:}  $KDIR/manifest.json" | sha256sum -c - >&2
	else
		cp "$KDIR/index.json" "$KDIR/manifest.json"
	fi
	for layer in $(jq -r '.layers[].digest' "$KDIR/manifest.json"); do
		curl -fsSL -H "$auth" -o "$KDIR/layer.tar" "$reg/blobs/$layer"
		echo "${layer#sha256:}  $KDIR/layer.tar" | sha256sum -c - >&2
		tar -xf "$KDIR/layer.tar" -C "$KDIR" boot/vmlinuz 2>/dev/null || true
		rm -f "$KDIR/layer.tar"
	done
	[ -f "$KDIR/boot/vmlinuz" ] || { log "no boot/vmlinuz in the image"; exit 1; }
	touch "$KDIR/.done-$KDIGEST"
}

# 3. The image's configuration and vmlinux, and modules_prepare.
prepare() {
	stamp=$SRC/.prepared-$KDIGEST
	if [ -f "$stamp" ]; then
		log "tree $KVER prepared"
		return
	fi
	cd "$SRC"
	sh scripts/extract-ikconfig "$KDIR/boot/vmlinuz" >.config || {
		log "the image has no embedded configuration (CONFIG_IKCONFIG)"; exit 1; }
	sh scripts/extract-vmlinux "$KDIR/boot/vmlinuz" >"$KDIR/vmlinux"
	make -s olddefconfig
	log "modules_prepare"
	make -s -j"$(nproc)" modules_prepare
	# Module BTF is split BTF on top of the image's own vmlinux.
	cp "$KDIR/vmlinux" vmlinux
	touch "$stamp"
}

# 4. bpf_testmod, from the release's own test_kmods. Without a
# Module.symvers the kernel's exports are unknown to modpost, which only
# warns; the kernel resolves them when it loads the module.
build_module() {
	m=$WORK/testmod-$KVER
	rm -rf "$m"
	mkdir -p "$m"
	cp "$SRC"/tools/testing/selftests/bpf/test_kmods/bpf_testmod* "$m"/
	# shellcheck disable=SC2016 # $(src) is for Kbuild
	printf 'obj-m := bpf_testmod.o\nCFLAGS_bpf_testmod.o = -I$(src)\n' >"$m/Kbuild"
	log "building bpf_testmod"
	make -s -C "$SRC" M="$m" KBUILD_MODPOST_WARN=1 -j"$(nproc)" modules >"$m/build.log" 2>&1 || {
		tail -20 "$m/build.log"; exit 1; }
	mkdir -p "$DEST"
	cp "$m/bpf_testmod.ko" "$DEST/"
	{
		echo "# linux $KVER (kernel.org, sha256sums.asc)"
		echo "# ci-kernels:$KVER $KDIGEST, linux/amd64"
		echo "# image $IMAGE_ID"
		echo "# gcc $(gcc --version | sed -n 1p)"
		echo "# kernel cc $(sed -n 's/^CONFIG_CC_VERSION_TEXT=//p' "$SRC/.config")"
		echo "# pahole $(pahole --version)"
		echo "# vermagic $(modinfo -F vermagic "$DEST/bpf_testmod.ko")"
		echo "ok bpf_testmod $(sha256sum "$DEST/bpf_testmod.ko" | cut -d' ' -f1)"
	} >"$DEST/BUILD.txt"
	log "wrote $DEST/bpf_testmod.ko"
}

fetch_source
fetch_vmlinuz
prepare
build_module
