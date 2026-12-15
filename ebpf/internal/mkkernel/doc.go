// Command mkkernel generates zkernel.go, the kernel version tables of ebpf.
//
// It reads testdata/kernel/helpers.txt and testdata/kernel/isa.txt, which
// testdata/kernel/gen.sh derives from the Linux sources, and writes zkernel.go
// in package ebpf.
//
// Run it through go generate in package ebpf.
package main
