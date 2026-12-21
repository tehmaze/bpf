package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfValidate shows programs that the kernel refuses to attach, and
// that cbpf refuses for the same reasons.
func Example_cbpfValidate() {
	programs := map[string][]cbpf.Instruction{
		"scratch read before write": {
			cbpf.LoadScratch{Dst: cbpf.RegA, N: 3},
			cbpf.RetA{},
		},
		"constant shift of 32": {
			cbpf.ALUOpConstant{Op: cbpf.ALUOpShiftLeft, Val: 32},
			cbpf.RetA{},
		},
		"no return at the end": {
			cbpf.LoadAbsolute{Off: 0, Size: 1},
		},
	}
	for _, name := range []string{"scratch read before write", "constant shift of 32", "no return at the end"} {
		_, err := cbpf.New(programs[name])
		fmt.Printf("%s:\n  %v\n", name, err)
	}
	// Output:
	// scratch read before write:
	//   pc 0: bpf: invalid instruction: read of uninitialised scratch word 3
	// constant shift of 32:
	//   pc 0: bpf: invalid instruction: shift by constant 32
	// no return at the end:
	//   pc 0: bpf: invalid program: program does not end with a return
}
