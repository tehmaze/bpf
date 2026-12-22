<p align="center">
  <img src="./docs/readme/hero.svg" width="100%" alt="bpf: classic BPF, eBPF and seccomp, decoded, verified and run in user space. A cBPF filter for TCP port 80, disassembled by the library, with the path of one IPv4 TCP packet traced to ret #262144 (accept).">
</p>

`bpf` runs classic BPF, eBPF and seccomp programs in pure Go. Use it to test
packet filters, seccomp policies and Tetragon TracingPolicies in CI on any
operating system, to decode, assemble and inspect bytecode, to load clang-built
eBPF objects and check them as a given kernel's verifier would, or to compile
a seccomp policy and decompile one back. Where Linux and a naive
implementation disagree, it does what Linux does.

| Package | What it does |
|---|---|
| [`cbpf`](cbpf) | classic BPF: decode, validate, assemble, run |
| [`ebpf`](ebpf) | eBPF: decode, validate, assemble, run, with maps, helpers and tail calls |
| [`ebpf/object`](ebpf/object) | clang ELF objects: programs, maps, BTF and CO-RE relocations |
| [`ebpf/verifier`](ebpf/verifier) | a tracking verifier that judges programs as a given kernel release would |
| [`tetragon`](tetragon) | Tetragon TracingPolicies: parse, evaluate events, explain verdicts, measure coverage (a separate module) |
| [`seccomp`](seccomp) | seccomp filters, and policies that compile to classic BPF and decompile back |

## Install

```
go get github.com/tehmaze/bpf
```

Go 1.26 or later. The dependencies are `golang.org/x/net` and
`go.yaml.in/yaml/v3` (packages `seccomp/yamlprofile` and `seccomp/policy`).
The Tetragon layer, `tetragon`, and the cilium/ebpf adapter, `ebpf/ciliumebpf`,
are separate modules, so the main module depends on neither.

The module is in development: every v0 release can change the API, and
[CHANGELOG.md](CHANGELOG.md) lists what changed. The API becomes stable with
v1.

## Classic BPF

Accept IPv4 TCP packets to port 80, drop the rest:

```go
var a cbpf.Assembler
a.Emit(cbpf.LoadAbsolute{Off: 12, Size: 2})  // EtherType
a.JumpIf(cbpf.JumpEqual, 0x0800, "", "drop") // IPv4
a.Emit(cbpf.LoadAbsolute{Off: 23, Size: 1})  // IP protocol
a.JumpIf(cbpf.JumpEqual, 6, "", "drop")      // TCP
a.Emit(cbpf.LoadMemShift{Off: 14})           // X = IP header length
a.Emit(cbpf.LoadIndirect{Off: 16, Size: 2})  // TCP destination port
a.JumpIf(cbpf.JumpEqual, 80, "", "drop")
a.Emit(cbpf.Accept) // keep the whole packet
a.Label("drop")
a.Emit(cbpf.Drop)

prog, err := a.Assemble() // []cbpf.RawInstruction
if err != nil {
	panic(err)
}
vm, err := cbpf.NewRaw(prog) // validates like the kernel, then compiles
if err != nil {
	panic(err)
}

pkt := make([]byte, 54) // Ethernet + IPv4 + TCP
pkt[12], pkt[14], pkt[23], pkt[37] = 0x08, 0x45, 6, 80
n, err := vm.Run(pkt)
fmt.Println(n, err) // 4294967295 <nil>
```

`cbpf.ParseDD` reads `tcpdump -dd` output directly, and the instruction types
are aliases of those in `golang.org/x/net/bpf`, so programs built with either
package are interchangeable.

## Extended BPF

Sum the bytes of a buffer. `Run` passes the buffer in `r1` and its length in
`r2`:

```go
var a ebpf.Assembler
a.Emit(
	ebpf.Mov64Imm(ebpf.R0, 0),       // sum = 0
	ebpf.Mov64Reg(ebpf.R3, ebpf.R1), // end = ptr + len
	ebpf.Add64Reg(ebpf.R3, ebpf.R2),
)
a.Label("loop")
a.Jump(ebpf.JgeReg(ebpf.R1, ebpf.R3, 0), "done")
a.Emit(
	ebpf.LdxB(ebpf.R4, ebpf.R1, 0), // sum += *ptr
	ebpf.Add64Reg(ebpf.R0, ebpf.R4),
	ebpf.Add64Imm(ebpf.R1, 1), // ptr++
)
a.Jump(ebpf.JA(0), "loop")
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
```

`object.Load` reads a clang-built `.o` file. `Collection.NewVM` creates its
maps and returns a VM for one program. `ebpf.WithVerifier(verifier.New())`
makes `ebpf.New` judge the program as the kernel release set with
`ebpf.WithKernel` would.

## Tetragon policies

`bpf-tracing` reads a TracingPolicy as Tetragon does and checks events against
it: events exported by a Tetragon agent, or events written by hand in YAML.
`explain` shows which selector decided and why:

```
$ bpf-tracing explain -policy deny-shadow.yaml -name "cat reads shadow" events.yaml
== events.yaml:4: cat reads shadow (security_file_permission)
policy deny-shadow, kprobe security_file_permission (spec.kprobes[0], deny-shadow.yaml:7:7)
  selector 0: no match
    matchBinaries[0] In [/usr/bin/less]: "/usr/bin/cat" no match
    matchArgs[0] arg 0 (file) Equal [/etc/shadow]: "/etc/shadow" match
  selector 1: match  <- decides
    matchBinaries[0] In [/usr/bin/cat]: "/usr/bin/cat" match
    matchArgs[0] arg 0 (file) Equal [/etc/shadow]: "/etc/shadow" match
  actions: Sigkill
  result: posted, process killed
```

`test` compares each event with its expected verdict and exits non-zero on a
mismatch. `coverage` lists the selectors, values and actions that no event
exercised. `lint` checks a policy against a recorded kernel profile: that its
hooks exist, that Override targets allow error injection, and that the kernel
has the features the policy needs. `diff` searches for an event on which two
policies act differently. Kprobes, tracepoints, LSM hooks, uprobes and
USDT probes are evaluated; fentries are reported as not supported yet.

[docs/usage.md](docs/usage.md) has longer examples: running `tcpdump -dd`
output, ancillary data such as VLAN tags, seccomp filters, maps, helpers and
tail calls. Each package also has runnable examples in `example_test.go`.

## Testing

Each package is tested against an independent implementation. For classic
BPF that is the bytecode libpcap 1.10 and tcpdump 4.99 produce, together with
the frames tcpdump says each filter matches, plus the ancillary-data bytecode
that libpcap generates on Linux. The seccomp VM, compiler and decompiler must
reach the same verdicts as libseccomp 2.5.5's simulator, and the syscall
tables must agree with libseccomp's. For eBPF, disassembly is compared with the
text of `llvm-objdump` and assembler output with the bytes of `llvm-mc`; the
interpreter runs the 313 cases of
[bpf_conformance](https://github.com/Alan-Jowett/bpf_conformance), and C
programs compiled for BPF must compute what the same code computes natively.

Beyond the unit tests, the repository's test harness boots Linux 4.19 to 7.3
under qemu and loads what the library produces into each kernel. The new map
types and program contexts are checked there, and XDP, tc and socket filter
programs must give the same results as `BPF_PROG_TEST_RUN`. The verdicts of
`ebpf/verifier` are compared with the kernel verifier on the selftests and our
clang fixtures for 13 kernels, and CI fails if a program's result gets worse
than the recorded baseline. The harness is not part of the module.

The `tetragon` evaluator is checked two ways. A real Tetragon agent
(v1.8.0 and v1.7.1) runs recorded workloads under qemu, and its exported
events must match. Tetragon's own BPF programs also run in the eBPF
interpreter with the maps its sensor would fill, and their verdicts must
match too.

The fixtures are committed, so `go test ./...` needs none of these tools.
[docs/testing.md](docs/testing.md) has the counts, where each fixture comes
from, and how to regenerate them.

## Kernel behaviour

Some of the places where Linux differs from a straightforward implementation,
and from `golang.org/x/net/bpf`:

| Behaviour | Linux, and this library | `x/net/bpf` |
|---|---|---|
| cBPF shift by X | uses the low 5 bits of X | Go shift: 32 or more gives 0 |
| cBPF shift by a constant of 32 or more, or a scratch word read before it is written | rejected when the program is loaded | accepted |
| cBPF ancillary loads (`SKF_AD_*`) | all supported | `ExtLen` only |
| `LD LEN` of a truncated capture | the original wire length, as in libpcap (`RunPacket`) | `len(pkt)` |
| eBPF division by zero, modulo by zero | result 0; destination unchanged | n/a |

The full table, including where this library deliberately does not follow the
kernel, is in [docs/semantics.md](docs/semantics.md).

## Limitations

- `ebpf.Validate` is structural only. `ebpf/verifier` tracks types and ranges,
  but it judges socket filter, tc, XDP, cgroup, kprobe, tracepoint, raw
  tracepoint (also writable), perf event, flow dissector, LWT, socket,
  syscall, fentry, fexit and LSM programs only, and returns not implemented
  for the other program types. Both checkers still disagree with the kernel
  on some programs.
- No pcap-expression compiler.
- eBPF memory accesses are little endian, whatever the byte order of the
  bytecode.
- Many helpers are still missing: a program that calls one fails when it is
  loaded.
- `tetragon` evaluates kprobes, tracepoints, LSM hooks, uprobes and USDT
  probes, not fentries.
  It judges each event on its own, so Post rate limits are not applied.
- The seccomp compiler does not optimise for size the way libseccomp does:
  Docker's default profile compiles to 653 instructions on x86_64.

Everything each package provides, and the full list of limitations, is in
[docs/features.md](docs/features.md).
