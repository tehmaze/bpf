// Command mksystemd generates zsystemd.go, the system call group tables of
// package seccomp, one table per systemd release from 245 to the newest.
//
// The tables are the lists of names in syscall_filter_sets of
// src/shared/seccomp-util.c, plus the names of the syscall list that
// systemd includes into its @known group. Only names are taken, not code
// (systemd is LGPL-2.1-or-later; the generated file says so in its header).
//
// Each release is pinned by the commit its tag points at, and every source
// file by its SHA-256, so the output is reproducible and a tampered or
// moved file is an error. Sources are fetched from raw.githubusercontent.com
// once and kept in a cache directory (-cache, by default a bpf-mksystemd
// directory under the user cache directory); a run with a warm cache needs
// no network.
//
// Run it from the seccomp directory with
//
//	go generate -tags fixtures ./...
//
// To pin a new release, add a row to releases in main.go with the commit of
// the tag (git ls-remote https://github.com/systemd/systemd 'refs/tags/vN.M^{}')
// and run the command once with -print-sums to see the file hashes.
package main
