// Package kernelbtf supplies the vmlinux BTF of the pinned ci-kernels images to
// tests.
//
// The images are the ones listed in internal/harness/vmrun/kernels.txt. [Spec] returns
// the parsed BTF of one series, [Extract] pulls the .BTF section out of a
// vmlinuz (an x86 bzImage) or a vmlinux ELF, and [Versions] lists the series.
//
// Kernels come from the cache directory of bpf-loadcheck (the user cache
// directory plus "bpf-loadcheck", or $BPF_KERNEL_CACHE). A kernel that is not
// cached is fetched only when BPF_FETCH_KERNELS=1; otherwise the test is
// skipped. The extracted BTF is cached next to the vmlinuz as vmlinux.btf, so
// the kernel is decompressed once. A series without BTF (before 5.2, so 4.19)
// is recorded as vmlinux.nobtf and skips the test with a message; use [HasBTF]
// to assert it. [Cached] returns the BTF only when it is already extracted,
// for a test that should run, with less coverage, without it.
//
// Only gzip-compressed payloads are supported, which is what the pinned
// images use. The package is test support and lives under internal.
package kernelbtf
