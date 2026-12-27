// Command bpf-verify says whether the verifier of a kernel accepts the
// programs of a BPF object, without that kernel.
//
// Usage:
//
//	bpf-verify [flags] FILE.o
//
// FILE.o is an object that clang built for the bpf target, or "-" for
// standard input. The verdicts are those of package ebpf/verifier.
//
// The flags are:
//
//   - -kernel LIST: the kernels to judge for, separated by commas: mainline
//     releases (5.10) and the names of distribution profiles (rhel-9.4). The
//     default is the newest mainline release that the module knows, and the
//     output names it. The patch level of a release is ignored.
//   - -btf FILE: the BTF of the kernel, see below. With several kernels, give
//     NAME=FILE for each kernel that has a file; NAME is as in -kernel. A file
//     name with an equals sign needs that form too.
//   - -set NAME=VALUE: set a global variable of the object before the check, as
//     a loader does. VALUE is a number (decimal, 0x, 0o or 0b, negative for a
//     signed variable), true, false, or "hex:" and the bytes of the variable.
//     Repeat the flag for more variables.
//   - -map NAME=ENTRIES: set max_entries of a map of the object before the
//     check, as a loader does, see below. It replaces a size that the object
//     gives, too. Repeat the flag for more maps.
//   - -attach PROGRAM=TARGET: judge a program as attached to TARGET, instead of
//     to what its section names: a kernel function for fentry, fexit, fmod_ret
//     and tp_btf, a hook without the prefix bpf_lsm_ for LSM, or the name of an
//     iterator. It is for programs whose loader chooses the target when it
//     runs. Repeat the flag for more programs.
//   - -prog NAME: judge one program. The default is every program of the
//     object, also those that a loader leaves out unless asked (SEC("?...")).
//   - -log: write the walk of the verifier to standard error, one line per
//     instruction with the state of the registers before it. It takes one
//     kernel and one program.
//   - -format FORMAT: text, the default, or json.
//
// # Kernel BTF
//
// CO-RE relocations, and programs that attach to a kernel function, an LSM hook
// or an iterator, are judged against the types of the kernel. Without them such
// a program is unverified. FILE is the BTF of the kernel, raw or in an ELF
// file, and may be compressed with gzip. A machine that runs the kernel has it
// in /sys/kernel/btf/vmlinux; a vmlinux with debug information has it as well.
//
// The command writes a warning to standard error when the file shows that it is
// from another kernel, and still gives the verdicts. A vmlinux names its
// release. Raw BTF does not: the command compares the helpers and the program,
// map and attach types in it with those of the kernel. That does not tell every
// release from the next, such as 7.2 from 7.3, nor two patch levels or two
// configurations of one release.
//
// The BTF of vmlinux does not describe what modules add. A program that needs a
// kernel function which is not in the file is unverified, unless it declares
// the function weak: then it is judged as on a kernel without the function.
//
// # Map sizes
//
// An object may leave max_entries of a map at 0 for the loader to fill in.
// Give the size with -map. A perf event array without one has an entry per CPU
// of the machine that runs the command, as libbpf gives it one per CPU. Other
// maps that a program uses are judged with a stand-in: 1 entry, 4096 bytes for
// a ring buffer, and for a stack trace map without a value size one of 127
// frames. The walk of the verifier reads the size of no map but an array, so a
// larger size does not take an acceptance away. The output names every
// stand-in of a program.
//
// Arrays and per-CPU arrays get no stand-in, and a program that uses one without
// a size is unverified. From Linux 6.18 the verifier follows the value of a
// constant key below the size of an array, so a program can pass with one entry
// and be too complex with more. The same holds for the inner map template of a
// map of maps, which -map does not reach. Maps that must have no entries, such
// as task storage, stay as they are.
//
// # Verdicts
//
// A program gets one verdict per kernel:
//
//   - accepted: the kernel's verifier accepts the program.
//   - refused: the kernel does not load the program. The output gives the
//     instruction and the message where the refusal is about one, and the
//     source line when the object has line information.
//   - unverified: the command cannot tell. The output gives the reason, and
//     names what is missing when an input would help, such as the BTF of the
//     kernel for a program with CO-RE relocations.
//
// A program is judged by itself, with the maps it uses. A loader that creates
// every map of the object fails on a kernel that lacks the type of any map,
// also for the programs that do not use it.
//
// On a kernel without bpf_probe_read_kernel (before Linux 5.5) a program is
// judged as libbpf and cilium/ebpf load it: with bpf_probe_read in place of
// bpf_probe_read_kernel and bpf_probe_read_user, and bpf_probe_read_str in place
// of their _str forms. The output says so for every program that this changes.
// A loader that passes the program on as it is gets a refusal there. Other
// changes that a loader makes for an older kernel are not made.
//
// The answer is about the load. Whether the program can be attached is not
// checked. A section that names no real function or hook, for the loader to
// fill in, leaves the program unverified until -attach gives one.
//
// A distribution profile says what the vendor kernel has: program types, map
// types, helpers and instructions. The rules of the verifier are those of the
// mainline release that the vendor started from, which the output names. A
// verifier change that the vendor backported can make the verdict differ from
// that of the real kernel.
//
// # Output
//
// The text output starts with the kernels, followed by a table with a row per
// program and a column per kernel. A paragraph for each refusal and each
// unverified program follows, shared by the kernels that give the same reason.
//
// The JSON output is one object:
//
//	{
//	  "object": "prog.o",
//	  "kernels": [{"name": "rhel-9.4", "release": "5.14.0-427.42.1.el9_4.x86_64", "rules": "5.14"}],
//	  "programs": [{
//	    "name": "count", "section": "xdp", "type": "xdp",
//	    "results": [{
//	      "kernel": "rhel-9.4", "verdict": "refused",
//	      "reason": "invalid access to packet, off=0 size=1, R1(id=0,off=0,r=0)",
//	      "insn": 3, "line": {"file": "prog.c", "line": 12, "column": 6, "text": "if (*p)"}
//	    }]
//	  }]
//	}
//
// The results are in the order of the kernels. A kernel that the command chose
// has "default": true. With -btf a kernel has "btf", the file, and "btfWarning"
// when the file looks like that of another kernel. A program that names a target
// has "attachTo", which -attach replaces. A result has "rewrites", a list of
// {"from": "bpf_probe_read_kernel", "to": "bpf_probe_read"}, when helpers were
// replaced before the check. A result has "sizes" when a map of the program was
// judged with a stand-in: a list of {"map": "rb", "maxEntries": 4096}, with
// "valueSize" for a value size, and "inner": true when the sizes are those of
// the inner map template of a map of maps. An unverified result has a "missing" list when it lacks
// an input: "kernel BTF", "kernel symbols", "kernel config", "program type",
// "attach target" or "function bodies". Members without a value are left out.
//
// # Exit status
//
//   - 0: every program is accepted on every kernel.
//   - 1: at least one program is refused.
//   - 2: a usage error, or an object that cannot be read or has no programs.
//   - 3: no program is refused, and at least one is unverified.
package main
