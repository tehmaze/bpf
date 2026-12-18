package docexamples_test

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfFaults shows how a run fails: a load outside its memory, and a
// loop that the instruction limit stops. Verify accepts both programs.
func Example_ebpfFaults() {
	outside := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R0, ebpf.R1, 8), // 4 bytes at offset 8
		ebpf.Exit(),
	}
	vm, err := ebpf.New(outside)
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = vm.Run(make([]byte, 10))
	fmt.Println(err)
	fmt.Println(errors.Is(err, bpf.ErrOutOfBounds))

	forever := []ebpf.Instruction{
		ebpf.JA(-1), // jump to itself
		ebpf.Exit(),
	}
	vm, err = ebpf.New(forever, ebpf.WithInstructionLimit(1000))
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = vm.Run(nil)
	fmt.Println(err)
	fmt.Println(errors.Is(err, bpf.ErrInstructionLimit))
	// Output:
	// pc 0: bpf: out of bounds access: load of 4 bytes at 0x100000008
	// true
	// pc 0: bpf: instruction limit exceeded
	// true
}
