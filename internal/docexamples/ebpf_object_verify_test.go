package docexamples_test

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// Example_ebpfObjectVerify asks for a verdict on every program of two objects,
// for Linux 6.1.
func Example_ebpfObjectVerify() {
	for _, name := range []string{"count.o", "bad-count.o"} {
		coll, err := object.LoadFile("../../docs/pages/examples/verifier/" + name)
		if err != nil {
			fmt.Println(err)
			return
		}
		for _, p := range coll.Programs {
			vm, err := coll.NewVM(p.Name,
				ebpf.WithKernel(bpf.KernelVersion{Major: 6, Minor: 1}),
				ebpf.WithVerifier(verifier.New()))

			var refused *verifier.Error
			switch {
			case errors.As(err, &refused):
				fmt.Printf("%s %s: refused: %v\n", name, p.Name, refused)
			case err != nil:
				fmt.Printf("%s %s: %v\n", name, p.Name, err) // not a verdict
			case vm.Unverified() != nil:
				fmt.Printf("%s %s: unverified: %v\n", name, p.Name, vm.Unverified())
			default:
				fmt.Printf("%s %s: accepted\n", name, p.Name)
			}
		}
	}
	// Output:
	// count.o count: accepted
	// bad-count.o count: refused: insn 13: R0 invalid mem access 'map_value_or_null'
}
