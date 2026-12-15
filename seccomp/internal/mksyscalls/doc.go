// Command mksyscalls generates the syscall tables of package seccomp.
//
// It writes the per-architecture system call tables (zsyscalls_*.go) from the
// Linux v6.12 sources saved in seccomp/testdata/syscalls. It also writes the
// since tables (zsince_*.go) from the per-release histories in
// seccomp/testdata/syscalls/history, which internal/mkhistory derives. Output
// is deterministic.
//
// Run it from the seccomp directory with go generate.
//
// File names must not end in a GOARCH (zsyscalls_arm.go would build only on
// arm), so the ARM and RISC-V tables are zsyscalls_arm32.go and
// zsyscalls_rv64.go.
package main
