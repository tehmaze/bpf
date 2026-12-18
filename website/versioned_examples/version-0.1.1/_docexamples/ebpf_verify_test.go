package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfVerify shows programs that New refuses before they run.
func Example_ebpfVerify() {
	programs := []struct {
		name string
		prog []ebpf.Instruction
	}{
		{"unknown helper", []ebpf.Instruction{ebpf.CallImm(4242), ebpf.Exit()}},
		{"jump past the end", []ebpf.Instruction{ebpf.JA(5), ebpf.Exit()}},
		{"write to r10", []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R10, 0), ebpf.Exit()}},
		{"no exit", []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0)}},
	}
	for _, p := range programs {
		_, err := ebpf.New(p.prog)
		fmt.Printf("%s:\n  %v\n", p.name, err)
	}
	// Output:
	// unknown helper:
	//   pc 0: bpf: unknown helper: helper 4242
	// jump past the end:
	//   pc 0: bpf: invalid program: jump target 6 out of range
	// write to r10:
	//   pc 0: bpf: invalid instruction: write to r10
	// no exit:
	//   pc 0: bpf: invalid program: program does not end in exit or unconditional jump
}
