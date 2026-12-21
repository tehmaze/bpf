# Usage

These examples are longer than the ones in the [README](../README.md). Each
package's `example_test.go` has more, as runnable examples.

## Classic BPF

Run bytecode as `tcpdump -dd 'tcp port 80'` prints it:

```go
package main

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/cbpf"
)

const dd = `
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 6, 0x000086dd },
{ 0x30, 0, 0, 0x00000014 },
{ 0x15, 0, 15, 0x00000006 },
{ 0x28, 0, 0, 0x00000036 },
{ 0x15, 12, 0, 0x00000050 },
{ 0x28, 0, 0, 0x00000038 },
{ 0x15, 10, 11, 0x00000050 },
{ 0x15, 0, 10, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 8, 0x00000006 },
{ 0x28, 0, 0, 0x00000014 },
{ 0x45, 6, 0, 0x00001fff },
{ 0xb1, 0, 0, 0x0000000e },
{ 0x48, 0, 0, 0x0000000e },
{ 0x15, 2, 0, 0x00000050 },
{ 0x48, 0, 0, 0x00000010 },
{ 0x15, 0, 1, 0x00000050 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0x00000000 },
`

func main() {
	prog, err := cbpf.ParseDD(strings.NewReader(dd))
	if err != nil {
		panic(err)
	}
	vm, err := cbpf.NewRaw(prog) // validates like the kernel, then compiles
	if err != nil {
		panic(err)
	}
	pkt := make([]byte, 54) // Ethernet + IPv4 + TCP
	pkt[12], pkt[13] = 0x08, 0x00
	pkt[14] = 0x45
	pkt[23] = 6
	pkt[37] = 80 // TCP destination port, low byte
	n, _ := vm.Run(pkt)
	fmt.Println(n) // 262144: accept this many bytes; 0 means reject
}
```

A program can also be a list of `Instruction` values. Here the VLAN tag, like
other ancillary data, comes with each packet:

```go
vm, err := cbpf.New([]cbpf.Instruction{
	cbpf.LoadExtension{Num: cbpf.ExtVLANTag},
	cbpf.ALUOpConstant{Op: cbpf.ALUOpAnd, Val: 0x0fff},
	cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 100, SkipFalse: 1},
	cbpf.Accept,
	cbpf.Drop,
})
// ...
md := &cbpf.Metadata{VLANPresent: true, VLANTag: 100, VLANProto: 0x8100}
n, err := vm.RunMeta(pkt, uint32(len(pkt)), md)
```

With `cbpf.Assembler` you name jump targets instead of counting skips. `""`
falls through, jumps only go forward, and a target more than 255 instructions
away gets a trampoline:

```go
var a cbpf.Assembler
a.Emit(cbpf.LoadAbsolute{Off: 12, Size: 2})
a.JumpIf(cbpf.JumpEqual, 0x0806, "arp", "drop")
a.Label("arp")
a.Emit(cbpf.Accept)
a.Label("drop")
a.Emit(cbpf.Drop)
prog, err := a.Assemble() // []cbpf.RawInstruction, validated
```

Seccomp filters run with `seccomp.NewFilter(prog, binary.LittleEndian)` and
`f.Run(&seccomp.Data{NR: 59})`, which returns the filter's `seccomp.Action`.
Any classic program can run over a fixed-size context the same way, through
`cbpf.WithContext` and `cbpf.WithValidator`. The runnable examples are in
`cbpf/example_test.go` and `seccomp/example_test.go`.

## Extended BPF

Sum the bytes of a buffer. `Run` follows the uBPF convention: `r1` points to
the buffer and `r2` holds its length.

```go
package main

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

func main() {
	var a ebpf.Assembler
	a.Emit(
		ebpf.Mov64Imm(ebpf.R0, 0),       // sum = 0
		ebpf.Mov64Reg(ebpf.R3, ebpf.R1), // end = ptr
		ebpf.Add64Reg(ebpf.R3, ebpf.R2), // end += len
	)
	a.Label("loop")
	a.Jump(ebpf.JgeReg(ebpf.R1, ebpf.R3, 0), "done") // if ptr >= end goto done
	a.Emit(
		ebpf.LdxB(ebpf.R4, ebpf.R1, 0),  // r4 = *(u8 *)ptr
		ebpf.Add64Reg(ebpf.R0, ebpf.R4), // sum += r4
		ebpf.Add64Imm(ebpf.R1, 1),       // ptr++
	)
	a.Jump(ebpf.JA(0), "loop") // goto loop
	a.Label("done")
	a.Emit(ebpf.Exit())

	prog, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	vm, err := ebpf.New(prog)
	if err != nil {
		panic(err)
	}
	sum, err := vm.Run([]byte{1, 2, 3, 4})
	fmt.Println(sum, err) // 10 <nil>
}
```

Every instruction form has a builder (`ebpf.Add64Imm`, `ebpf.JeqReg`,
`ebpf.LdxW`, ...) and a named opcode constant (`ebpf.OpAdd64Imm`, ...) for
building `ebpf.Instruction` values by hand. `ebpf.Assembler` adds labels:
`Label`, `Jump` and `Call` name targets, and `Assemble` computes the offsets
in slots (an `LD_IMM64` counts as two). `ebpf.WithLongJumps` rewrites jumps
that do not fit 16 bits into `gotol` sequences (cpu v4, Linux 6.6), and the
output is checked byte for byte against `llvm-mc` programs in
`ebpf/testdata/asm`.

`ebpf.Decode` reads raw bytecode (either byte order), and
`Instruction.String()` prints it in `llvm-objdump` syntax. `ebpf.WithMaps`
supplies maps and `ebpf.WithHelpers` supplies helpers. The `example_test.go`
files in `ebpf` and `ebpf/maps` show a counter in an array map updated with an
atomic add, a custom helper, a tail call through a program array, and a
program the verifier rejects.

## Compiling seccomp filters for other machines

A policy can be compiled on one host and the bytes shipped to others. The
sections below cover what the output depends on, how to give the compiler the
system call numbers of the target, and how to check the result. The runnable
versions of the snippets are in `seccomp/example_recipes_test.go`.

### Reproducible output

`Policy.CompileWith` returns a program that is a function of the policy, the
syscall table and the `CompileOptions`. The order of `Policy.Rules` does not
matter, and the tests pin golden digests of compiled programs
(`seccomp/determinism_test.go`). A digest of the encoded instructions
therefore identifies a filter; `ExamplePolicy_CompileWith_digest` shows one.

Set `CompileOptions.ByteOrder` explicitly. A nil value means the byte order of
the machine that compiles, and the order decides which half of a 64-bit
argument each load reads, so a filter built on a little-endian host is wrong
on a big-endian target.

### Syscall tables

The built-in tables are those of Linux v6.12 (`seccomp.DefaultSyscalls`).
`seccomp.NewSyscallTable` builds a table from names and numbers per
architecture, and `CompileOptions.Syscalls` selects it. A table entry means the
call exists on the target. Start from the built-in table and add what the
target has beyond it:

```go
table := map[seccomp.Arch]map[string]int32{seccomp.ArchX86_64: {}}
for name, nr := range seccomp.DefaultSyscalls().All(seccomp.ArchX86_64) {
	table[seccomp.ArchX86_64][name] = nr
}
table[seccomp.ArchX86_64]["nr_471"] = 471
syscalls, err := seccomp.NewSyscallTable(table)
// ...
prog, err := p.CompileWith(seccomp.CompileOptions{
	Syscalls:           syscalls,
	UnknownSyscalls:    seccomp.UnknownSyscallsNotInTable,
	UnresolvedSyscalls: seccomp.UnresolvedError,
	ByteOrder:          binary.LittleEndian,
})
```

A call with a number but no upstream name needs a name of your choosing, here
`nr_471`. `Policy.MarshalOCI` and `Policy.MarshalDocker` write that name into
the profile, and runc and libseccomp do not know it. Compile to a program when
the target is not an OCI runtime.

### Unknown system calls

Two modes decide what a number the policy does not mention gets:

- `seccomp.UnknownSyscallsErrno` follows runc. Numbers above the highest one
  the policy mentions fail with `CompileOptions.UnknownSyscallErrno`
  (ENOSYS by default) instead of `DefaultAction`. It has no effect when
  `DefaultAction` is allow, log or trace.
- `seccomp.UnknownSyscallsNotInTable` fails every number without an entry in
  the table of its architecture, for any `DefaultAction`, holes below the
  highest entry included. A table that lacks a real syscall of the target
  makes that call fail with ENOSYS, so the table must be complete.

The report lists the ranges each mode answers (`Report.Unknown`).
`docs/semantics.md` has the exact rules for x86_64, x32 and number -1.

### Strict names and the compile report

By default a rule whose name has no entry on an architecture is left out
there. `CompileOptions.UnresolvedSyscalls: seccomp.UnresolvedError` makes the
compile fail with a `*seccomp.UnresolvedSyscallError` naming the rule and the
architecture. Limit the rule to the architectures that have the call with
`Rule.Arches`; `ExampleUnresolvedSyscallError` shows both.

`Policy.CompileReport` returns the program and a `Report`:

| Field | Lists |
|---|---|
| `Skipped` | rules left out on an architecture because the name has no table entry there |
| `Duplicates` | rules that repeat an earlier rule on an architecture |
| `Shadowed` | rules that can never decide a call because another rule wins whenever they match |
| `Stubbed` | rules the unknown-syscall stub of `UnknownSyscallsErrno` answers first, so they are never consulted |
| `Unknown` | the number ranges answered with the unknown-syscall errno |

Rules are given by their index in `Policy.Rules`. The shadowing analysis
compares rules in pairs, so it can miss a rule that several others cover
together. `ExampleReport` and `ExamplePolicy_CompileReport` show the lists.

### Argument conditions

The kernel reads most arguments as 32-bit ints and ignores the upper half of
the register, so a condition on an `int` argument should set `Cond.Width` to
32. The AT_FDCWD constant is -100, and a width-32 condition on `0xffffff9c`
matches a register holding `0xffffffffffffff9c` and one holding
`0x00000000ffffff9c` (`ExampleCond_width`). A pointer argument is tested
against zero at the full 64 bits (`ExampleCond_pointer`). There is no
"one of these values" operator; write one rule per value
(`ExampleCond_anyOf`).

When the position of an argument differs between architectures, write one rule
per architecture with `Rule.Arches`. The raw `clone` system call passes
`child_tid` before `tls` on x86-64 and `tls` before `child_tid` on arm64
(clone(2)), see `ExampleRule_perArchitectureArgument`.

### Verifying the result

- `seccomp.Equivalent(a, b)` compares two programs over every possible input
  and returns a counterexample `*seccomp.Data` when they differ. The witness
  holds the architecture, the number and the arguments; map the number back to
  a name with `SyscallTable.Name`. No table is involved in the comparison. It
  is exact for the instructions the compiler and libseccomp emit and returns a
  `*seccomp.DecompileError` for anything else, such as arithmetic other than
  AND on an input word or a comparison of two input-derived values
  (`ExampleEquivalent`).
- A process can have several filters installed, and the kernel keeps the most
  restrictive verdict. `seccomp.NewFilter` and `Filter.Run` run each program
  over a `seccomp.Data`, and `seccomp.CombineVerdicts` folds the results in
  installation order (`ExampleCombineVerdicts`).
- `Policy.Evaluator` prepares a policy for replaying many calls. Each
  `Decision` says which rule, the default action, the bad-architecture action
  or the unknown-syscall handling decided it (`ExamplePolicy_Evaluator`).
  Build the input with `Arch.Data`.
- To explain a mismatch, run `seccomp.Decompile` on the program. Pass
  `seccomp.DecompileSyscalls` with your table so the numbers get your names.

### What the package does not do

The package does not install filters, does not read them from running
processes, and does not list the system calls of a kernel. The host does that.

- Installing a filter with `seccomp(2)` needs the `no_new_privs` bit on the
  thread or `CAP_SYS_ADMIN` in its user namespace, and a kernel built with
  `CONFIG_SECCOMP_FILTER`.
- Reading a filter back with `PTRACE_SECCOMP_GET_FILTER` needs
  `CAP_SYS_ADMIN`, a tracee in a ptrace-stop as for most ptrace requests, and
  a kernel built with `CONFIG_SECCOMP_FILTER` and `CONFIG_CHECKPOINT_RESTORE`
  (ptrace(2)).

### Installing a filter

This function installs a compiled filter on every thread of the calling
process with `golang.org/x/sys/unix`, including threads started before the
call.

```go
func installSeccomp(prog []cbpf.RawInstruction) error {
	if len(prog) == 0 || len(prog) > math.MaxUint16 {
		return fmt.Errorf("seccomp: %d instructions do not fit a sock_fprog", len(prog))
	}
	filter := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filter[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}

	// The kernel checks no_new_privs on the thread that calls seccomp(2),
	// and prctl sets it on the calling thread only, so both calls must
	// run on the same thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("seccomp: set no_new_privs: %w", err)
	}
	// TSYNC puts the filter on every thread of the process. On failure
	// the call returns the id of a thread that could not take it.
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: install filter: %w", errno)
	}
	if tid != 0 {
		return fmt.Errorf("seccomp: thread %d cannot take the filter", tid)
	}
	return nil
}
```

- Without `runtime.LockOSThread`, the Go scheduler can move the goroutine to
  another thread between the two calls. `seccomp(2)` then fails with `EACCES`
  unless the process has `CAP_SYS_ADMIN`.
- Without `SECCOMP_FILTER_FLAG_TSYNC` the filter covers only the calling
  thread. A Go program runs on several threads, and goroutines move between
  them.
- The filter also applies to the Go runtime's own threads, so the policy has
  to allow the calls the runtime makes, such as `futex`, `mmap`, `madvise`,
  `rt_sigreturn` and `sched_yield`. A runtime call that fails can crash or
  hang the process.
- A filter cannot be removed once installed. Test it in a child process or a
  VM first.

### systemd

`seccomp.SystemdBehaviorOf` returns, per systemd release, what systemd does
with the seccomp directives beyond what they say: which calls it adds or
exempts and how an allow list treats calls it does not list. Read it when you
write `SystemCallFilter=` lines yourself.

RHEL 9 and 10 and their clones ship systemd 252 and 257 with group tables that
differ from the upstream releases. Set `SystemdOptions.Build` to `"el9"` or
`"el10"` for those hosts; `seccomp.SystemdBuilds` lists the builds of a
release.

### Stability

The module is at v0 and its API can change between releases. Pin a version in
`go.mod`.
