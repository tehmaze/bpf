// Package vmrun runs a test binary inside a QEMU virtual machine.
//
// [Run] boots a pinned Linux kernel with an initramfs that holds a static
// guest init (cmd/bpf-loadcheck-init) and the test binary, runs the binary in
// the guest, and copies the requested files back over a second serial port,
// apart from the kernel console, using a line protocol (see [Marker]). A guest
// is amd64 by default; [Config.Arch] selects an arm64 virt machine, which has
// one serial port and sends the files over the console. The
// package also provides:
//
//   - the list of pinned kernel images from ghcr.io/cilium/ci-kernels
//     ([Kernels], [Find]) and a small anonymous OCI [Registry] client with
//     [Refresh] to resolve new patch releases;
//   - the aggregation of per-kernel loadcheck results into a [Matrix]
//     ([LoadDir], [Aggregate]).
//
// The bpf-loadcheck command uses it, and the loadcheck workflow runs it in CI.
package vmrun
