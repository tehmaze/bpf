// Command mkhistory derives the per-architecture syscall history files.
//
// The history files are seccomp/testdata/syscalls/history/<arch>.txt. The
// command builds them from Linux sources fetched by history/fetch.sh. Run it
// from the seccomp directory:
//
//	sh testdata/syscalls/history/fetch.sh $CACHE
//	go run ./internal/mkhistory -cache $CACHE
//
// The flags are -cache, the directory populated by fetch.sh, and -out, the
// output directory (default testdata/syscalls/history).
//
// The command is not part of go generate. internal/mksyscalls reads the
// committed history files, so regenerating the Go tables needs no network.
//
// For every release tag from v4.19 through v6.12 it extracts each
// architecture's syscall name set, checks that every number equals its v6.12
// number, and writes one line per syscall:
//
//	<name> <nr> <tags>
//
// The <tags> field lists the releases that have the call, as comma separated
// ranges: v4.19-v6.12, or v5.1-v5.5,v5.8-v6.12 for a call that went away and
// came back. Numbers are those of v6.12, with the x32 bit set for x32.
package main
