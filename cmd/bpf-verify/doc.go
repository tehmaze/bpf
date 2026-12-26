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
//   - -prog NAME: judge one program. The default is every program of the
//     object, also those that a loader leaves out unless asked (SEC("?...")).
//   - -format FORMAT: text, the default, or json.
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
// The answer is about the load. Whether the program can be attached is not
// checked.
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
// has "default": true. An unverified result has a "missing" list when it lacks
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
