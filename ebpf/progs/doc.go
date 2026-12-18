// Package progs names the eBPF program types and attach types.
//
// [Type] numbers the kernel's BPF_PROG_TYPE_* program types and [AttachType]
// numbers its BPF_* attach types, both as in include/uapi/linux/bpf.h. Their
// String methods return the kernel's names in lower case, without the
// prefix.
//
// The package sits beside [github.com/tehmaze/bpf/ebpf/maps] and imports
// nothing from this module, so the ebpf, features and loadcheck packages can
// all share these types without an import cycle.
package progs
