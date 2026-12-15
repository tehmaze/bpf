// Command mksince generates the since tables of package internal/since.
//
// It has two steps. Both run from the internal/since directory, in which
// testdata holds the intermediate tables.
//
// The derive step reads the Linux sources that gen.sh fetched into a cache
// directory, one subdirectory per mainline tag, and writes the tables of
// testdata: helpers, program, map and attach types, map flags, BTF kinds,
// ISA features, seccomp actions and filter flags, and the system calls of
// every architecture with their entry points. Every row is the first tag
// that has the thing. It also writes testdata/sources.sha256, the hash of
// every source file that was read, so that a rerun shows when the upstream
// bytes moved.
//
//	go run ../mksince derive -cache $CACHE
//
// The generate step, which go generate runs, turns testdata into ztables.go
// and zsyscalls.go. It needs no network.
//
//	go run ../mksince
//
// Both steps are deterministic.
package main
