package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfFirstProgram assembles a program that sums the bytes of its
// input, prints it, and runs it.
func Example_ebpfFirstProgram() {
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
	a.Jump(ebpf.JA(0), "loop")
	a.Label("done")
	a.Emit(ebpf.Exit())

	prog, err := a.Assemble()
	if err != nil {
		fmt.Println(err)
		return
	}
	for i, ins := range prog {
		fmt.Printf("%d: %v\n", i, ins)
	}

	vm, err := ebpf.New(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	sum, err := vm.Run([]byte{1, 2, 3, 4})
	fmt.Println("sum:", sum, err)
	// Output:
	// 0: r0 = 0x0
	// 1: r3 = r1
	// 2: r3 += r2
	// 3: if r1 >= r3 goto +0x4
	// 4: w4 = *(u8 *)(r1 + 0x0)
	// 5: r0 += r4
	// 6: r1 += 0x1
	// 7: goto -0x5
	// 8: exit
	// sum: 10 <nil>
}
