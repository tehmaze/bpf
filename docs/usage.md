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
