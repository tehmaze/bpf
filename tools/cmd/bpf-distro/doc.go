// Command bpf-distro fetches and unpacks distro kernels for feature profiles.
//
// It is the networked half of Phase 13's distro acquisition. The formats and
// the logic live in the library's internal/distro package; this command adds
// HTTP, the sha256 checks, the cache, and the xz and zstd decompressors, which
// the library module avoids as dependencies. It is built from the tools module:
//
//	go run -C tools ./cmd/bpf-distro <command> [flags] [profile ...]
//
// Commands:
//
//	list       the manifest's profiles and whether their kernels are cached
//	fetch      download and verify the packages of profiles, then extract
//	           the kernel and config into the cache
//	extract    extract from packages already in the cache, offline
//	refresh    resolve the newest kernel of profiles and rewrite the manifest
//	userspace  print the systemd, libseccomp, runc and crun versions of
//	           profiles, read from the pinned package indexes, as JSON
//	boot       boot the extracted kernels in qemu and report the guest init's
//	           answer
//
// The sources are the RPM family's (almalinux, rocky, centos, oracle) and the
// deb family's: debian, through snapshot.debian.org, and launchpad, for Ubuntu.
// The snapshot services rate-limit, so downloads are paced and retried with
// backoff, and every download lands in the content-addressed cache.
//
// Profiles default to every profile in the manifest. A package is never used
// before its sha256 matches the manifest; the cache keeps files under their
// sha256, so a hit is its own proof.
//
// The cache is $LOADCHECK_CACHE, or the user cache directory's
// bpf-loadcheck, the directory "bpf-loadcheck run" reads kernels from:
//
//	pkgs/<sha256>             verified downloads
//	distro/<sha256>/vmlinuz   extracted kernel image
//	distro/<sha256>/config    extracted kernel config
//	distro/<sha256>/release   uname -r of the kernel
//
// where the sha256 is that of the profile's first package. "bpf-loadcheck run
// -profile NAME" boots distro/<sha256>/vmlinuz.
package main
