// Package distro finds, checks and unpacks the kernels of Linux distributions.
//
// It is the host-side, dependency-free half of the distro kernel profiles of
// Phase 13: the formats and the logic, with no network and no xz or zstd.
// The command internal/harness/cmd/bpf-distro supplies those two through the
// [Fetcher] and [Decompress] interfaces and drives the rest.
//
// The package holds:
//
//   - the manifest ([Manifest], kernels.txt), which pins one kernel package
//     per profile by sha256 and the package index its userspace versions are
//     read from;
//   - the interfaces a distro family implements: [Resolver] to find the newest
//     kernel, [Extractor] to unpack it, and [Fetcher] and [Decompress] for the
//     transport (distro.go);
//   - the RPM family: the RPM header and cpio readers ([RPMExtractor]),
//     repomd.xml and primary.xml parsers ([ParseRepomd], [ParsePrimary]),
//     rpmvercmp ([CompareRPM]) and [RPMResolver] for AlmaLinux, Rocky, CentOS
//     Stream and Oracle Linux (RHCK, UEK7 and UEK8);
//   - the deb family: the ar reader ([ArReader]) and [WalkDeb] over a .deb's
//     tar archives, deb822, Packages and Release parsers ([ParsePackages],
//     [ParseDebRelease]), dpkg's version order ([CompareDeb]), [DebExtractor],
//     [DebianResolver] (snapshot.debian.org, Debian 12 and 13) and
//     [UbuntuResolver] (Launchpad and snapshot.ubuntu.com, GA and HWE);
//   - the checks on what comes out: [BzImageRelease] reads the version string
//     of a bzImage, [ParseConfig] and [CheckBoot] read the packaged kernel
//     config and say whether our initramfs boot can work, and [Facts] picks
//     the BPF and seccomp options recorded in a profile.
//
// The package never trusts a package before its sha256 matches the manifest.
// The extracted kernel and config live in a cache directory laid out by
// [KernelDir].
package distro
