package docexamples_test

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfContext runs a program with RunContext: r1 points to a
// read-write context, and LD_ABS reads the packet in network byte order.
// The program stores the packet's EtherType in the context and returns 1 for
// IPv4.
func Example_ebpfContext() {
	vm, err := ebpf.New([]ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1), // r6 = ctx, as the kernel requires for LD_ABS
		ebpf.LdAbsH(12),                 // r0 = EtherType, from the packet
		ebpf.StxH(ebpf.R6, ebpf.R0, 0),  // ctx[0:2] = r0
		ebpf.JeqImm(ebpf.R0, 0x0800, 2), // IPv4?
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := make([]byte, 8)
	verdict, err := vm.RunContext(ctx, frame(80))
	fmt.Println(verdict, err)
	fmt.Printf("ctx: %#04x\n", binary.LittleEndian.Uint16(ctx))
	// Output:
	// 1 <nil>
	// ctx: 0x0800
}
