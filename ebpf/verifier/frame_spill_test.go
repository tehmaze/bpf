package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestStackPointerInCallersFrame checks that a function cannot store a stack
// pointer in the frame of its caller.
func TestStackPointerInCallersFrame(t *testing.T) {
	// The function gets fp-8 of the main program in R1.
	callee := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8))
			a.Call("f")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			a.Label("f")
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	const refused = "cannot spill pointers to stack into stack frame of the caller"
	var cases []unsoundCase
	for _, kernel := range []string{"4.19", "6.1", "7.3"} {
		cases = append(cases,
			unsoundCase{name: "own stack on " + kernel, typ: progs.TypeSchedCLS, kernel: kernel, prog: callee(ebpf.StxDW(r1, r10, 0)), want: refused, kind: KindMemAccess},
			unsoundCase{name: "caller's stack on " + kernel, typ: progs.TypeSchedCLS, kernel: kernel, prog: callee(ebpf.StxDW(r1, r1, 0)), want: refused, kind: KindMemAccess},
			unsoundCase{name: "caller's stack in the own frame on " + kernel, typ: progs.TypeSchedCLS, kernel: kernel, prog: callee(ebpf.StxDW(r10, r1, -8))},
			unsoundCase{name: "number on " + kernel, typ: progs.TypeSchedCLS, kernel: kernel, prog: callee(ebpf.Mov64Imm(r2, 7), ebpf.StxDW(r1, r2, 0))},
		)
	}
	runUnsound(t, cases)
}
