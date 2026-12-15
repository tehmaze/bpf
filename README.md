# bpf

A pure-Go implementation of classic BPF (cBPF) and extended BPF (eBPF):
decoders, validators and interpreters that run programs in user space. No cgo,
no kernel interface, no operating system dependency.

```
github.com/tehmaze/bpf            shared types: sentinel errors, InstructionError, KernelVersion
github.com/tehmaze/bpf/cbpf       classic BPF: codec, validation, VM, ancillary loads, assembler
github.com/tehmaze/bpf/ebpf       extended BPF: codec, disassembler, verifier, interpreter, helpers
github.com/tehmaze/bpf/ebpf/maps  eBPF maps: array, hash, program array
github.com/tehmaze/bpf/seccomp    seccomp: filter VM, policies, compiler, decompiler, profiles
```

Where the Linux kernel and other implementations disagree on observable
behaviour, this library follows the kernel. The instruction types of `cbpf`
are aliases of those in `golang.org/x/net/bpf`, so programs built with
either package are interchangeable.

## Install

```
go get github.com/tehmaze/bpf
```

Requires Go 1.27.3 or later (see `go.mod`). The only dependency is
`golang.org/x/net`.

## Quick start: classic BPF

Run the program that `tcpdump -dd 'tcp port 80'` prints:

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

Programs can also be written as `Instruction` values, with a VLAN or other
ancillary datum supplied per packet:

```go
vm, err := cbpf.New([]cbpf.Instruction{
	cbpf.LoadExtension{Num: cbpf.ExtVLANTag},
	cbpf.ALUOpConstant{Op: cbpf.ALUOpAnd, Val: 0x0fff},
	cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 100, SkipFalse: 1},
	cbpf.RetConstant{Val: 0xffff},
	cbpf.RetConstant{Val: 0},
})
// ...
md := &cbpf.Metadata{VLANPresent: true, VLANTag: 100, VLANProto: 0x8100}
n, err := vm.RunMeta(pkt, uint32(len(pkt)), md)
```

Or with labels, which saves counting skips (`""` falls through; jumps are
forward-only, and targets beyond 255 instructions get a trampoline):

```go
var a cbpf.Assembler
a.Emit(cbpf.LoadAbsolute{Off: 12, Size: 2})
a.JumpIf(cbpf.JumpEqual, 0x0806, "arp", "drop")
a.Label("arp")
a.Emit(cbpf.RetConstant{Val: 0xffff})
a.Label("drop")
a.Emit(cbpf.RetConstant{Val: 0})
prog, err := a.Assemble() // []cbpf.RawInstruction, validated
```

Seccomp filters run with `seccomp.NewFilter(prog, binary.LittleEndian)` and
`f.Run(&seccomp.Data{NR: 59})`, which returns the filter's `seccomp.Action`.
The same fixed-size-context mode is available to any classic program through
`cbpf.WithContext` and `cbpf.WithValidator`. See the runnable examples in
`cbpf/example_test.go` and `seccomp/example_test.go`.

## Quick start: extended BPF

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
`Instruction.String()` prints it in `llvm-objdump` syntax. Maps are given with
`ebpf.WithMaps`, helpers with `ebpf.WithHelpers`; `example_test.go` in the
`ebpf` and `ebpf/maps` directories shows an array-map counter with an atomic
add, a custom helper, a tail call through a program array, and a rejected
program.

## Features

Package `bpf`: the sentinel errors, `*InstructionError` with the failing
program counter, and `KernelVersion`, shared by the other packages and free of
dependencies.

Package `cbpf` (classic BPF):

- `Decode`, `Encode` (either byte order) and `ParseDD` for `tcpdump -dd` text.
- `Validate`: the kernel's `bpf_check_classic` rules (program length, opcodes,
  forward jumps in range, scratch memory index, constant division by zero,
  constant shifts, scratch words read before written, ancillary load numbers,
  final return).
- `VM` (`Run`, `RunPacket`, `RunMeta`): immutable, safe for concurrent use,
  `Run` does not allocate (checked by `TestRunZeroAllocs`).
- All Linux ancillary loads (`SKF_AD_*`) through `Metadata`: protocol, packet
  type, interface index, mark, queue, hardware type, RX hash, CPU, VLAN tag,
  tag present, TPID, payload offset, netlink attributes, random, XOR X.
  Negative `SKF_LL_OFF` and `SKF_NET_OFF` offsets.
- Fixed-size contexts (`WithContext`): loads in a given byte order, `LEN`
  is the context size, out-of-context loads rejected; extra checks with
  `WithValidator`.
- `Assembler`: labels, forward jumps with automatic trampolines beyond 255
  instructions, every `JumpTest`, collected `*AsmError`s; compared with the
  kernel's `bpf_asm`.

Package `ebpf`:

- `Decode`/`Encode` that round-trip every input exactly, including unknown
  opcodes; `Instruction.String()` in LLVM syntax.
- All instruction classes of the instruction set up to the v4 CPU level: ALU and
  ALU64 (including signed division, sign-extending moves and loads, byte
  swaps), JMP and JMP32, `gotol`, atomics (add, or, and, xor, fetch variants,
  xchg, cmpxchg), LD_IMM64 with map pseudo sources, legacy `LD_ABS`/`LD_IND`,
  bpf-to-bpf calls.
- `Verify`: structural verifier (see Limitations).
- Bounds-checked memory model; per-run instruction limit (default 1,000,000);
  at most 8 call frames of 512 bytes each.
- Helpers: map lookup, update and delete, `ktime_get_ns`, `trace_printk`,
  `get_prandom_u32`, `get_smp_processor_id`, `tail_call`, `get_current_pid_tgid`;
  custom helpers via `HelperSet.Register`; `Call.Bytes`, `CString`, `Map`,
  `MapValue`, `Exit` for helper authors.
- `VM` is immutable and safe for concurrent use.

Package `ebpf/maps`:

- `Array`, `Hash`, `ProgArray` behind a common `Map` interface, with the
  kernel's update flags (`UpdateAny`, `UpdateNoExist`, `UpdateExist`) and
  error conditions, and `Errno` to map errors to Linux errno values.
- Safe for concurrent use; `Array.All` and `Hash.All` iterate with `iter.Seq2`.
- `Type` names the kernel map types, but only the three above are implemented.

Package `seccomp`:

- `Filter` (`NewFilter`, `Run`): the seccomp VM over `Data`
  (`struct seccomp_data`) in the target's byte order; `Run` does not
  allocate. `ValidateFilter` applies `seccomp_check_filter`. `Action` has the
  `SECCOMP_RET_*` values, masks and `Kind`/`Data` helpers.
- `Policy`: a default action, a bad-architecture action, architectures, and
  per-syscall `Rule`s with 64-bit argument conditions (`Op`: NE, LT, LE, EQ,
  GE, GT, masked EQ). When several rules match, the most restrictive action
  wins.
- `Policy.Compile` / `CompileWith` produce classic BPF that passes
  `ValidateFilter`: architecture dispatch (x86_64 and x32 share an audit
  value and are told apart by the x32 bit), a binary search on the syscall
  number, exact 64-bit comparisons from 32-bit words, and `JA` trampolines
  for jumps longer than 255 instructions.
- `Policy.Evaluate`: a pure-Go reference evaluator of the same semantics.
- `Decompile`: recovers a `Policy` from a seccomp program, including
  libseccomp output, by symbolic execution. Programs that use constructs a
  `Policy` cannot express fail with `ErrNotRepresentable`.
- `ParseOCI` / `MarshalOCI` (runtime-spec `LinuxSeccomp`) and `ParseDocker`
  (moby profiles with `archMap`, capability and kernel-version
  includes/excludes).
- Syscall tables generated from Linux v6.12 for x86_64, x32, i386, aarch64,
  arm and riscv64 (`Arch.Syscall`, `Arch.SyscallName`, `Arch.Syscalls`).
- libseccomp compatibility: on i386, socket and SysV IPC calls also match
  their `socketcall`/`ipc` multiplexed forms; on 32-bit ABIs (i386, arm, x32)
  only the low 32 bits of arguments are compared; nr -1 is native on an
  x86_64-only filter.

## Semantics

Behaviour where the kernel or libpcap differ from a naive implementation or
from `golang.org/x/net/bpf`. The x/net column is what that package's source
does (read from the module version in `go.mod`); "-" means it has no equivalent.

| Behaviour | Kernel / libpcap | This library | x/net/bpf |
|---|---|---|---|
| cBPF load outside the packet | verdict 0, not an error | same (`VM.Run`) | same |
| cBPF division or modulus by zero X | verdict 0 | same | same |
| cBPF division or modulus by constant 0 | rejected at attach | `Validate` rejects | `NewVM` rejects |
| cBPF shift by X | low 5 bits of X | same | Go shift: counts of 32 or more give 0 |
| cBPF shift by constant >= 32 | rejected at attach | `Validate` rejects | not rejected |
| cBPF scratch word read before written | rejected at attach | `Validate` rejects | not checked |
| `LD LEN` of a snap-truncated packet | original wire length (libpcap) | `RunPacket(pkt, wireLen)`; `Run` uses `len(pkt)` | `len(pkt)` only |
| Ancillary loads (`SKF_AD_*`) | all supported | all supported, data from `Metadata` | `ExtLen` only; others rejected |
| `IfIndex` 0 (no device) on IFINDEX/HATYPE load | program ends, verdict is A | same | - |
| `VLAN_TAG_PRESENT` | tests the 32 bits of tag and TPID | 1 if `VLANPresent` or tag or TPID non-zero | - |
| `PktType` | low 3 bits used | same | - |
| `SKF_AD_PAY_OFFSET` | flow dissector | `Metadata.PayloadOffset`, or a small built-in dissector (no tunnels, MPLS, PPPoE) | - |
| seccomp `LD W ABS` | word in target machine byte order | `seccomp.NewFilter(prog, order)`; same | - |
| seccomp `LD LEN` | `sizeof(struct seccomp_data)` = 64 | same | - |
| seccomp ALU `MOD`, `LD H/B ABS`, `LD IND`, `LDX MSH`, ancillary loads | rejected by `seccomp_check_filter` | `seccomp.ValidateFilter` rejects | - |
| eBPF division by zero | result 0 | same | - |
| eBPF modulo by zero | dst unchanged | same | - |
| eBPF signed `INT_MIN / -1` | wraps, no trap | same | - |
| eBPF shift count | masked to operand width | `& 63` (64-bit), `& 31` (32-bit) | - |
| eBPF `LD_ABS`/`LD_IND` out of bounds | program ends with r0 = 0 | same | - |
| eBPF helper failure (map ops) | negative errno in r0 | same (`maps.Errno`) | - |
| eBPF tail call failure | r0 = -ENOENT, -E2BIG or -EINVAL, continue | same | - |
| eBPF verifier | type and range tracking, loop bounds | structural only, accepts loops; safety by run-time checks | - |
| eBPF tail calls combined with bpf-to-bpf calls | restricted before Linux 5.10 on x86-64 | allowed; caller frames discarded | - |

Not every row above is a deviation from the kernel: several document that
the library matches it. The deviations are the last two rows (eBPF verifier,
tail-call combination) and the `PAY_OFFSET` dissector.

libpcap quirk visible in the goldens: `not vlan and tcp` matches nothing,
because libpcap applies the VLAN offset shift to the later `tcp`. The library
reproduces what the bytecode does.

## Correctness

The test suite compares against independent oracles, not only hand-written
expectations. All fixtures are committed; `go test ./...` needs none of the
tools that produced them. Counts below are the number of subtests that run
(`go test -v ./...`).

| Area | Oracle | Count |
|---|---|---|
| cBPF filters | libpcap 1.10.1 / tcpdump 4.99.1 `-dd` bytecode, with the matching frames reported by tcpdump itself over hand-written pcaps | 20 filters x 6 captures = 120 subtests, 44 frames (`TestFixtures`) |
| cBPF extension bytecode | Linux libpcap 1.10.3 (Debian bookworm) compiled on live handles so it emits `SKF_AD_*` loads; VLAN filters checked against tcpdump matches on tagged frames, run both through metadata and through the in-band fallback | 19 programs, 10 with tcpdump goldens over 16 frames (`TestExtVLANOracle`); the rest are semantic vectors derived from kernel behaviour |
| cBPF kernel vectors | cBPF cases transcribed from the kernel's `lib/test_bpf.c` (Linux v6.12): ancillary data and negative offsets | 32 cases (`TestKernelAncillary`) |
| seccomp VM | filters exported by libseccomp 2.5.5 (`seccomp_export_bpf`); verdicts from libseccomp's own simulator `scmp_bpf_sim` | 10 policies, 8932 cases (`TestSeccompFixtures`) |
| seccomp compiler and decompiler | the same policies as OCI JSON, written by the generator from the rules it gives libseccomp; `ParseOCI` → `Compile`/`Evaluate`, and `Decompile` of libseccomp's bytecode → `Compile`/`Evaluate`, must match every `scmp_bpf_sim` verdict | 10 policies, 8932 cases each (`TestLibseccompOCI`, `TestLibseccompDecompile`) |
| seccomp syscall tables | libseccomp 2.5.5's resolver, name by name, on all six architectures; any number mismatch fails | 2182 names (`TestLibseccompCrossCheck`) |
| eBPF codec | `llvm-objdump -d --print-imm-hex` text for clang-compiled objects: little and big endian, CPU v1 to v4 | 94 section pairs (`TestClangFixtures`) |
| eBPF interpreter, conformance | the `bpf_conformance` suite, vendored from https://github.com/Alan-Jowett/bpf_conformance at commit `698e379525f44cf422bc1dbd43efe8495a76ab87` | 313 cases (`TestConformance`) |
| eBPF interpreter, compiler output | clang-compiled programs (fib, crc32, insertion sort, popcount, call chain, signed arithmetic; CPU v1 to v4) against the same C source built and run natively under ASan and UBSan | 6 programs, 94 input vectors, 4 CPU levels = 376 subtests (`TestCompute`) |
| eBPF maps, helpers, tail calls | three clang-built programs over the same pcaps; expected final map contents extracted independently with tshark | 24 subtests (`TestXDPFixtures`) |

Provenance notes:

- All packets are hand-written hexdumps (documentation addresses, zero
  checksums); none was captured from live traffic. See `testdata/SOURCES.md`.
- The `bpf_conformance` files are copied unmodified under the MIT license of
  that repository (`ebpf/testdata/conformance/LICENSE`); individual files carry
  their own SPDX headers (Apache-2.0 for those inherited from uBPF, MIT for
  Microsoft additions). `scmp_bpf_sim` cannot print `USER_NOTIF`, so that
  action is not covered by fixtures. Details in
  `ebpf/testdata/conformance/SOURCES.md`.
- The `lib/test_bpf.c` cases are transcribed into Go, not run from the kernel
  source; only the ancillary and negative-offset cases are covered.
- `ebpf/testdata/clang/README.md` lists the clang combinations that were
  skipped because clang rejects them (`sdiv` before v4, 32-bit atomics before
  v3) and the instructions clang never emits (`gotol`, kfunc calls, pseudo
  LD_IMM64 sources, JMP32 movsx), which are covered by table tests instead.

There are also fuzz tests (`fuzz_test.go`, `fuzz_ext_test.go` and the fuzz
tests in `ebpf`) and benchmarks (`bench_test.go`).

## Checking against real kernels

The unit tests compare this library with other implementations. The
`bpf-loadcheck` tool asks the real thing: it boots a pinned Linux kernel in
qemu, runs the `loadcheck` test binary as root inside it, and collects what
that kernel did with the programs the library produced (see `loadcheck/`).

```
make loadcheck KERNEL=6.1     # one kernel
make loadcheck-matrix         # every pinned kernel, then the matrix
go run ./cmd/bpf-loadcheck list
```

or by hand:

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o loadcheck.test ./loadcheck
bpf-loadcheck run -kernel 6.1 -kernel 5.4 -test-binary loadcheck.test -out results \
    -data cbpf/testdata -data seccomp/testdata/libseccomp -data seccomp/testdata/kernel -data loadcheck/testdata/logs \
    -workdir /src/loadcheck -env LOADCHECK_ROOT=/src -- -test.v -test.short
bpf-loadcheck matrix -results results
```

The tests read fixtures from the repository, so `-data` copies directories
into the guest (a relative path lands at `/src/<path>`) and `-workdir` and
`-env` say where to run and where the module root is.

`run` writes `<series>.jsonl` (the results the test binary wrote to
`$LOADCHECK_RESULTS`), `<series>.console.log` and `<series>.json` (a summary:
guest kernel release, accelerator, boot time, exit status) per kernel. `matrix`
turns those into a table with one row per check and one column per kernel, and
flags every check whose observed behaviour disagrees with its predicted
`since`: a check is consistent if it loads on every kernel at or above `since`
and is rejected on every kernel below it. Skipped checks (no privileges) are
ignored. Checks without a prediction that behave the same on every kernel are
summarised in one line (`-all` lists them). `matrix` exits non-zero on a disagreement or a failed test binary;
`-fail-disagreements=false` and `-fail-tests=false` relax that.

`-dump-logs dir` asks the guest to record the verifier logs the tests see
(it sets `LOADCHECK_DUMP_LOGS` and copies that directory back to
`dir/<series>/`), for replacing hand-written log samples with recordings.
`matrix` also prints, per feature with a predicted `since`, the bracket
`(absent on, present on]` that the pinned kernels observed.

**Kernels.** Images come from [cilium's ci-kernels](https://github.com/cilium/ci-kernels)
(`ghcr.io/cilium/ci-kernels`, the kernels cilium/ebpf tests with, built with
virtio and BPF in). They are pinned by index digest in
`internal/vmrun/kernels.txt`: 4.19, 5.4, 5.10, 5.15, 6.1, 6.6, 6.12 and
6.18. `make loadcheck-refresh` re-resolves the newest patch release of each
series and rewrites the file. The registry has no 4.20, 5.0, 5.1, 5.11, 5.12,
5.13 or 6.5, so the feature boundaries are bracketed, not bisected: JMP32
(5.1) and SECCOMP_RET_USER_NOTIF (5.0) between 4.19 and 5.4, atomics (5.12)
between 5.10 and 5.15, cpu v4 (6.6) between 6.1 and 6.6.

**How it boots.** `internal/vmrun` pulls the kernel from the registry with the
standard library (the digest of every manifest and layer is verified), writes
a cpio initramfs holding the static test binary and a tiny init
(`cmd/bpf-loadcheck-init`), and starts `qemu-system-x86_64` with that kernel
and initramfs, a serial console and no disk or network. The init mounts proc,
sysfs, devtmpfs, bpffs, debugfs, tracefs and cgroup2, lifts RLIMIT_MEMLOCK,
runs the binary, sends the results file back over the serial console (framed
and checksummed) and restarts the machine, which `-no-reboot` turns into
qemu exiting. There is no dependency beyond qemu itself: not vimto, not
virtme-ng, not docker on Linux. The test binary must be static
(`CGO_ENABLED=0`) and linux/amd64.

**Where it runs.**

- Linux: qemu runs directly, with KVM if `/dev/kvm` is usable, otherwise TCG (software emulation). Install `qemu-system-x86`.
- macOS: `make loadcheck` runs qemu in a docker container (`cmd/bpf-loadcheck/Dockerfile`),
  because Docker Desktop has no KVM. The guest is software-emulated (TCG);
  on Apple silicon the container is arm64 so that only the guest is
  emulated. A kernel boots in about two seconds, but CPU-heavy tests are
  many times slower than under KVM; `-timeout` (default 20m per kernel)
  bounds a run. With Homebrew qemu installed, `LOADCHECK_DOCKER=0 make
  loadcheck` runs it natively instead.
- CI: `.github/workflows/loadcheck.yml` (manual and weekly, not on every
  push) runs one job per pinned kernel with KVM enabled, uploads each
  kernel's results as an artifact and aggregates them with `bpf-loadcheck
  matrix`.

## Regenerating fixtures

`go generate -tags fixtures ./...` (run from the repository root) regenerates
every fixture set, root first because the eBPF xdp goldens read
`testdata/pcap`. Afterwards `git status --porcelain testdata cbpf/testdata ebpf/testdata seccomp/testdata`
must be empty, because all outputs are byte-reproducible. The reference outputs
were made with tcpdump 4.99.1 / libpcap 1.10.1 and text2pcap from Wireshark
4.6.9.

Each script can also be run on its own from the repository root:

| Script | Needs |
|---|---|
| `sh testdata/gen.sh` | `text2pcap` (Wireshark), `python3` (`TEXT2PCAP=`, `PYTHON=`) |
| `sh cbpf/testdata/gen.sh` | `tcpdump` (`TCPDUMP=`), after `testdata/gen.sh` has written `testdata/pcap` |
| `sh seccomp/testdata/libseccomp/gen.sh` | docker (libseccomp 2.5.5 is built in the image defined by `seccomp/testdata/libseccomp/Dockerfile`) |
| `sh cbpf/testdata/asm/gen.sh` | docker (the kernel's `bpf_asm` at v6.12 is built in the image defined by `cbpf/testdata/asm/Dockerfile`) |
| `sh cbpf/testdata/ext/gen.sh` | docker, a host `tcpdump`, `python3` |
| `sh ebpf/testdata/clang/gen.sh` | clang, `llvm-objcopy`, `llvm-objdump` with the BPF target (default path `/opt/homebrew/opt/llvm/bin`, override with `LLVM_BIN`) |
| `sh ebpf/testdata/compute/gen.sh` | the same LLVM tools plus `llvm-nm` and a host C compiler (`BPF_CC`, `OBJCOPY`, `LLVM_NM`, `HOST_CC`) |
| `sh ebpf/testdata/xdp/gen.sh` | clang with the BPF target and `tshark` (`BPF_CC`, `TSHARK`) |
| `sh ebpf/testdata/conformance/gen.sh [sha]` | `git` and network access; update the pin in `SOURCES.md` if you change it |

Outputs are deterministic. Several defaults are Homebrew paths on macOS.

## Limitations

- No ELF loader, no assembler and no tcpdump-expression (pcap filter)
  compiler in the public API. Obtain cBPF bytecode from `tcpdump -dd` or
  libpcap; for eBPF, extract the instructions yourself and pass them to
  `ebpf.Decode`. The ELF loader and assembler used by the tests are
  internal packages (`internal/testelf`, `internal/testasm`).
- No BTF: `PseudoBTFID` loads are not supported, and kfunc calls are
  rejected.
- The eBPF verifier is structural only. It does no type, range or reachability
  tracking and accepts loops and back edges. Memory safety rests on run-time
  bounds checks and the instruction limit. A program that the kernel would
  refuse may run here, and a program that Verify accepts can still fail at
  run time.
- The eBPF guest is little endian regardless of the host. Big-endian bytecode
  can be decoded and disassembled (the clang fixtures cover `bpfeb`), but
  memory accesses are little endian.
- Only the array, hash and program array map types are implemented, and
  tail calls follow only `*ebpf.VM` entries.
- Helpers are limited to the nine listed above; `get_smp_processor_id` and
  `get_current_pid_tgid` always return 0.
- The built-in payload-offset dissector for `SKF_AD_PAY_OFFSET` does not parse
  tunnels, MPLS or PPPoE; set `Metadata.PayloadOffset` to override it.
- `ErrRegionLimit`: one run can map at most 256 distinct map values.
- `seccomp` syscall tables come from Linux v6.12 only and do not record
  which kernel version introduced each syscall. `Decompile` checks that rules shared across
  architectures agree on probe values, not by proof, and a decompiled policy
  of overlapping rules can exceed 4096 instructions when recompiled.
- The seccomp compiler does not reorder or merge rules for size the way
  libseccomp's optimiser does; the Docker default profile compiles to 653
  instructions for x86_64.

## License

MIT, copyright (c) 2026 Wijnand Modderman-Lenstra. See [LICENSE.md](LICENSE.md).

The vendored bpf_conformance test data in `ebpf/testdata/conformance/` keeps
its own MIT license; see `ebpf/testdata/conformance/LICENSE`.
