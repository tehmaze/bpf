// Command bpf-census judges the programs of the Cilium CI objects and of the
// pinned Tetragon release with the tracking verifier, through
// [object.Collection.NewVM], on the kernels their loaders would load them on,
// and counts why each comes out verified, refused, unverified or out of time.
// The programs load in practice, so a refusal is a suspected verifier bug.
//
//	go run -C internal/harness ./cmd/bpf-census -source all -out build/census.tsv
//	go run -C internal/harness ./cmd/bpf-census -summary build/census.tsv
//
// -source picks cilium, tetragon or all. The Cilium CI objects come from
// -cilium, and the build suffix of each names its kernel: _510 is 5.10, _61
// is 6.1, and the net-next builds go on the newest pinned series. The
// Tetragon objects come from -tetragon, the cache of internal/tetragonobj. A
// Tetragon object runs on the kernels where the agent picks it: _v61 from
// 6.1, _v511 from 5.11 to 6.0, _v53 from 5.3 to 5.10, and the plain object
// below the first variant its family has. Families that need a newer program
// or attach type start later. The _v310 objects, for 3.10 kernels, never run.
//
// Each program goes through NewVM with the verifier, the mainline feature
// set of its kernel, the default kfuncs and the kernel's ksyms. CO-RE
// relocations and the verifier use the cached BTF of that kernel; 4.19 has
// none. Tetragon's generic LSM, fentry and fexit programs name a placeholder
// hook that the agent replaces from a policy, so they are judged at file_open
// and security_file_open instead.
//
// One worker process judges one object on one kernel. A program that gets
// no verdict within -timeout counts as a timeout, and a new process goes on
// from the next program. The table has one row per program and kernel:
// source, object, program, type, kernel, result, message and notes. The
// message is the full error, with the instruction number of a rejection.
// The notes say what of the loader the census leaves out, such as load-time
// constants, pinned maps and the programs a loader skips.
//
// -summary prints, per source and kernel, the count of each result, and for
// each result other than verified the reasons ranked by number of programs,
// with one program that shows each.
package main
