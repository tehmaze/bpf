#!/bin/sh
# Runs inside the container started by gen.sh.
set -eu

cat > /etc/yum.repos.d/pinned.repo <<'REPO'
[pinned-baseos]
name=AlmaLinux 9.4 BaseOS (vault)
baseurl=https://vault.almalinux.org/9.4/BaseOS/x86_64/os/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9
[pinned-appstream]
name=AlmaLinux 9.4 AppStream (vault)
baseurl=https://vault.almalinux.org/9.4/AppStream/x86_64/os/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9
REPO
dnf -y -q --disablerepo='*' --enablerepo='pinned-*' install rpm-build >/dev/null
rpm -q rpm-build > /work/rpm-build.version

export SOURCE_DATE_EPOCH=1700000000
cd /tmp
rm -rf top && mkdir top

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

# build NAME RELEASE-VERSION IMAGE-RELEASE PAYLOAD LAYOUT
build() {
	name=$1 ver=$2 rel=$3 imgrel=$4 payload=$5 layout=$6 out=$7
	krel="$ver-$rel.x86_64"
	mkdir -p top/SOURCES top/SPECS
	stub_image "$imgrel" > top/SOURCES/vmlinuz
	cp /work/config-rhel-9.4.txt top/SOURCES/config
	cat > top/SPECS/$name.spec <<SPEC
%global debug_package %{nil}
%global _build_id_links none
Name: $name
Version: $ver
Release: $rel
Summary: stub kernel for the extractor tests
License: GPL-2.0-only
BuildArch: x86_64
%description
Not a kernel: a bzImage header and a config.
%install
SPEC
	if [ "$layout" = boot ]; then
		cat >> top/SPECS/$name.spec <<SPEC
mkdir -p %{buildroot}/boot
install -m 0755 %{_sourcedir}/vmlinuz %{buildroot}/boot/vmlinuz-$krel
install -m 0644 %{_sourcedir}/config %{buildroot}/boot/config-$krel
%files
/boot/vmlinuz-$krel
/boot/config-$krel
SPEC
	else
		cat >> top/SPECS/$name.spec <<SPEC
mkdir -p %{buildroot}/lib/modules/$krel
install -m 0755 %{_sourcedir}/vmlinuz %{buildroot}/lib/modules/$krel/vmlinuz
install -m 0644 %{_sourcedir}/config %{buildroot}/lib/modules/$krel/config
%files
/lib/modules/$krel
SPEC
	fi
	rpmbuild -bb --quiet \
		--define "_topdir /tmp/top" \
		--define "_binary_payload $payload" \
		--define "_buildhost reproducible.invalid" \
		--define "use_source_date_epoch_as_buildtime 1" \
		--define "clamp_mtime_to_source_date_epoch 1" \
		--define "source_date_epoch_from_changelog 0" \
		top/SPECS/$name.spec
	cp top/RPMS/x86_64/$name-$ver-$rel.x86_64.rpm "/work/$out"
	cp top/SOURCES/vmlinuz /work/stub-vmlinuz.$out.bin
}

build kernel-core 5.14.0 1.stub.el9 5.14.0-1.stub.el9.x86_64 w9.xzdio lib stub-xz.rpm
build kernel-core 5.14.0 2.stub.el9 5.14.0-2.stub.el9.x86_64 w19.zstdio lib stub-zstd.rpm
build kernel-core 5.14.0 3.stub.el9 5.14.0-3.stub.el9.x86_64 w9.gzdio boot stub-gzip-boot.rpm
build kernel-core 5.14.0 4.stub.el9 5.14.0-999.other.el9.x86_64 w9.xzdio lib stub-mismatch.rpm

# One stub image is committed, the others are the same with another string.
cp /work/stub-vmlinuz.stub-xz.rpm.bin /work/stub-vmlinuz.bin
rm -f /work/stub-vmlinuz.*.rpm.bin
