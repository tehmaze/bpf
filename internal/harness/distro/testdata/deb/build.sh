#!/bin/sh
# Runs inside the container started by gen.sh.
set -eu

apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends zstd xz-utils >/dev/null
dpkg-query -W -f='${Package} ${Version}\n' dpkg zstd xz-utils > /work/dpkg-build.version

export SOURCE_DATE_EPOCH=1700000000
umask 022
cd /tmp
rm -rf root && mkdir root

# stub_image RELEASE > file: an x86 bzImage header (boot protocol 2.15) whose
# kernel_version string names RELEASE. Layout: Documentation/arch/x86/boot.rst.
stub_image() {
	{
		head -c 510 /dev/zero                   # 0x000: boot sector
		printf '\125\252'                       # 0x1fe: boot flag 0xaa55
		printf '\353\146'                       # 0x200: jump
		printf 'HdrS'                           # 0x202: setup header magic
		printf '\017\002'                       # 0x206: protocol 0x020f
		head -c 6 /dev/zero                     # 0x208
		printf '\020\000'                       # 0x20e: version string at 0x210
		printf '%s (stub@example.invalid) #1 SMP\000' "$1"
		head -c 1024 /dev/zero                  # the "kernel"
	}
}

# build PACKAGE VERSION RELEASE IMAGE-RELEASE FILES COMPRESSION OUT
#   FILES: image, config or both, as /boot/{vmlinuz,config}-RELEASE
#   COMPRESSION: an argument of dpkg-deb -Z (xz, zstd, gzip, none)
build() {
	pkg=$1 ver=$2 rel=$3 imgrel=$4 files=$5 comp=$6 out=$7
	d=/tmp/root/$pkg
	rm -rf "$d" && mkdir -p "$d/DEBIAN" "$d/boot"
	case $files in
	*image*) stub_image "$imgrel" > "$d/boot/vmlinuz-$rel"; chmod 0755 "$d/boot/vmlinuz-$rel" ;;
	esac
	case $files in
	*config*) cp /work/config-debian-12.txt "$d/boot/config-$rel"; chmod 0644 "$d/boot/config-$rel" ;;
	esac
	cat > "$d/DEBIAN/control" <<CTL
Package: $pkg
Source: linux
Version: $ver
Architecture: amd64
Maintainer: Stub <stub@example.invalid>
Installed-Size: 1
Section: kernel
Priority: optional
Description: stub kernel for the extractor tests
 Not a kernel: a bzImage header and a config.
CTL
	find "$d" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
	dpkg-deb --root-owner-group -Z"$comp" --build "$d" "/work/$out" >/dev/null
}

build linux-image-6.12.0+stub1-amd64-unsigned 6.12.1-1 6.12.0+stub1-amd64 6.12.0+stub1-amd64 image,config xz \
	linux-image-6.12.0+stub1-amd64-unsigned_6.12.1-1_amd64.deb
build linux-image-unsigned-6.8.0-1-generic 6.8.0-1.1 6.8.0-1-generic 6.8.0-1-generic image zstd \
	linux-image-unsigned-6.8.0-1-generic_6.8.0-1.1_amd64.deb
build linux-modules-6.8.0-1-generic 6.8.0-1.1 6.8.0-1-generic 6.8.0-1-generic config none \
	linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb
build linux-image-6.12.0+stub2-amd64-unsigned 6.12.2-1 6.12.0+stub2-amd64 6.12.0+stub2-amd64 image,config gzip \
	linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb
build linux-image-6.12.0+stub3-amd64-unsigned 6.12.3-1 6.12.0+stub3-amd64 6.12.0-other-amd64 image,config xz \
	linux-image-6.12.0+stub3-amd64-unsigned_6.12.3-1_amd64.deb

# One stub image is committed, the others are the same with another string.
stub_image 6.12.0+stub1-amd64 > /work/stub-vmlinuz.bin
