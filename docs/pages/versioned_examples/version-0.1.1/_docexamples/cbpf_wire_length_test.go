package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfWireLength runs a program that returns the packet length over a
// capture of 64 bytes of a 1500-byte packet.
func Example_cbpfWireLength() {
	vm, err := cbpf.New([]cbpf.Instruction{
		cbpf.LoadExtension{Num: cbpf.ExtLen},
		cbpf.RetA{},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	captured := make([]byte, 64)
	n, _ := vm.Run(captured)
	fmt.Println("Run:", n)
	n, _ = vm.RunPacket(captured, 1500)
	fmt.Println("RunPacket:", n)
	// Output:
	// Run: 64
	// RunPacket: 1500
}
