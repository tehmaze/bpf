package ebpf

// The named opcode constants (zopcodes.go) are generated from one table, and
// the kernel-version tables (zkernel.go) from testdata/kernel. Run from the
// ebpf directory.
//
//go:generate go run ./internal/mkopcodes
//go:generate go run ./internal/mkkernel
