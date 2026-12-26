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
//   - -kernel RELEASE: the mainline release to judge for, such as 5.10. The
//     default is the newest that the module knows, and the output names it.
//     The patch level is ignored.
//   - -prog NAME: judge one program. The default is every program of the
//     object, also those that a loader leaves out unless asked (SEC("?...")).
//
// # Verdicts
//
// A program gets one verdict:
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
// The output starts with the kernel, followed by a table of the programs. A
// paragraph for each refusal and each unverified program follows.
//
// # Exit status
//
//   - 0: every program is accepted.
//   - 1: at least one program is refused.
//   - 2: a usage error, or an object that cannot be read or has no programs.
//   - 3: no program is refused, and at least one is unverified.
package main
