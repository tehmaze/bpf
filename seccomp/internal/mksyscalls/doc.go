// Command mksyscalls generates the syscall tables of package seccomp.
//
// It writes the per-architecture system call tables (zsyscalls_*.go) from the
// Linux v6.12 sources saved in seccomp/testdata/syscalls. The release of each
// call is not generated here: internal/since holds it, from every mainline
// tag. Output is deterministic.
//
// Run it from the seccomp directory with go generate.
//
// File names must not end in a GOARCH (zsyscalls_arm.go would build only on
// arm), so the ARM and RISC-V tables are zsyscalls_arm32.go and
// zsyscalls_rv64.go.
package main
