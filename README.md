<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="bpf: classic BPF, eBPF and seccomp, decoded, verified and run in user space. A cBPF filter for TCP port 80, disassembled by the library, with the path of one IPv4 TCP packet traced to ret #262144 (accept).">
</p>

`bpf` runs classic BPF, eBPF and seccomp programs in pure Go. Use it to test
packet filters and seccomp policies in CI on any operating system, to decode,
assemble and inspect bytecode, or to compile a seccomp policy and decompile
one back. Where Linux and a naive implementation disagree, it does what Linux
does.

| Package | What it does |
|---|---|
| [`cbpf`](cbpf) | classic BPF: decode, validate, assemble, run |
| [`ebpf`](ebpf) | eBPF: decode, verify, assemble, run, with maps, helpers and tail calls |
| [`seccomp`](seccomp) | seccomp filters, and policies that compile to classic BPF and decompile back |

## Install

```
go get github.com/tehmaze/bpf
```

Go 1.26 or later. The dependencies are `golang.org/x/net`, `golang.org/x/sys`
(package `loadcheck` and its VM tooling) and `go.yaml.in/yaml/v3` (package
`seccomp/yamlprofile` and `seccomp/policy`).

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

Beyond the unit tests, `bpf-loadcheck` boots Linux 4.19 to 7.3 under qemu and
loads what the library produces into each kernel, and a separate run counts
how often `ebpf.Verify` agrees with the kernel's verifier selftests.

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

- The eBPF verifier is structural only. It does no type or range tracking
  and accepts loops, so it passes programs the kernel would refuse; memory
  safety comes from run-time bounds checks and an instruction limit.
- No public ELF loader, no BTF or kfunc calls, and no pcap-expression
  compiler.
- eBPF memory accesses are little endian, whatever the byte order of the
  bytecode.
- Four map types (array, hash, program array, jump table) and eleven helpers.
- The seccomp compiler does not optimise for size the way libseccomp does:
  Docker's default profile compiles to 653 instructions on x86_64.

Everything each package provides, and the full list of limitations, is in
[docs/features.md](docs/features.md).
