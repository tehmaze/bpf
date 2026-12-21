package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfHelper registers a helper written in Go and calls it from a
// program. The helper reads guest memory through the Call it receives.
func Example_ebpfHelper() {
	const helperSum = 1000 // an ID that the default helpers do not use

	helpers := ebpf.DefaultHelpers()
	helpers.Register(helperSum, func(c *ebpf.Call) (uint64, error) {
		mem, err := c.Bytes(c.R1, c.R2) // bounds-checked
		if err != nil {
			return 0, err
		}
		var sum uint64
		for _, b := range mem {
			sum += uint64(b)
		}
		return sum, nil
	})

	vm, err := ebpf.New([]ebpf.Instruction{
		ebpf.CallImm(helperSum), // r1 and r2 still describe the input
		ebpf.Exit(),
	}, ebpf.WithHelpers(helpers))
	if err != nil {
		fmt.Println(err)
		return
	}
	sum, err := vm.Run([]byte{1, 2, 3, 4})
	fmt.Println(sum, err)
	// Output:
	// 10 <nil>
}
