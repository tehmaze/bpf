package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfVerdicts runs a program that loads past the end of a short
// packet. The run ends with the verdict 0, not with an error.
func Example_cbpfVerdicts() {
	vm, err := cbpf.New([]cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 100, Size: 4}, // past the end of a short packet
		cbpf.RetConstant{Val: 1},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	n, err := vm.Run(make([]byte, 200))
	fmt.Println("long packet:", n, err)
	n, err = vm.Run(make([]byte, 60))
	fmt.Println("short packet:", n, err)
	// Output:
	// long packet: 1 <nil>
	// short packet: 0 <nil>
}
