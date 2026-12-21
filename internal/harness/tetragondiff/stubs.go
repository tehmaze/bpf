package tetragondiff

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// stubs are the stand-ins for the cel_expr_* functions that the sensor links
// in at load time, which match nothing. The machine loads the same bodies.
func stubs() map[string][]ebpf.Instruction {
	out := map[string][]ebpf.Instruction{}
	for i := range 8 {
		out[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	return out
}
