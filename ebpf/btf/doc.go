// Package btf reads BPF Type Format data and resolves CO-RE relocations.
//
// [Parse] reads a .BTF blob in either byte order and [LoadFile] reads one
// from a file: a raw blob such as /sys/kernel/btf/vmlinux, or an ELF file
// with a .BTF section. A [Spec] gives types by ID and by name, their sizes,
// and a C rendering for messages.
//
// [ParseExt] reads the .BTF.ext section of an object: func_info, line_info
// and CO-RE relocation records, keyed by ELF section. [Spec.Lines] turns
// line_info into a [LineTable] that maps an instruction to its source line,
// which run-time and verifier errors use.
//
// [CORERelocate] computes what a CO-RE relocation becomes on a target
// kernel, given that kernel's BTF. The ebpf/object package applies the
// result to the instructions.
package btf
