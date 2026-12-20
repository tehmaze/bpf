// Package tetragonobj fetches Tetragon's BPF objects for opt-in tests.
//
// Tetragon's eBPF objects are GPL-licensed. Tests fetch them at run time from
// the public release image, pinned by [Index], and read them in place.
// Nothing derived from them is committed, and they are never loaded into a
// kernel.
//
// The tests that use them are opt-in: [Require] skips a test unless
// BPF_TETRAGON_OBJECTS=1. The first [Dir] downloads the image layers (a few
// hundred MB) and keeps the extracted objects in
// os.UserCacheDir()/bpf-tetragon/<digest>/, so later runs are offline.
//
// [KernelBTF] returns the vmlinux BTF of a pinned ci-kernel when the VM
// runner's cache holds it, for reading the objects with a CO-RE target.
package tetragonobj
