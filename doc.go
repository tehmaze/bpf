// Package bpf is a pure-Go Berkeley Packet Filter parser and runtime.
//
// The root package implements classic BPF (cBPF): decoding and encoding of
// sock_filter bytecode, kernel-compatible validation, and a virtual machine
// that runs programs over packets or arbitrary context buffers. Instruction
// types are shared with golang.org/x/net/bpf and re-exported here as aliases,
// so callers only need to import this package.
//
// Extended BPF (eBPF) lives in the [github.com/tehmaze/bpf/ebpf] subpackage.
//
// Where the Linux kernel and other references disagree on observable
// behaviour, this package follows the kernel.
package bpf
