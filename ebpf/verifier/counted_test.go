package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCountedLoopRanges covers loops that two counters meeting end long
// before the compare that closes them would. Linux 7.4 gives the counters the
// range that compare allows, and checks the loop body with it.
func TestCountedLoopRanges(t *testing.T) {
	// The loop reads the byte at R7 of a value of 16 bytes. R7 counts up and
	// closes the loop while it is below bound; R6 counts down from 3 and the
	// loop ends once R7 reaches it.
	loop := func(bound int32, guard bool, down int32) []ebpf.Instruction {
		var a ebpf.Assembler
		a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r8, r0), ebpf.Mov64Imm(r7, 0), ebpf.Mov64Imm(r6, 3))
		a.Label("loop")
		if guard {
			a.Jump(ebpf.JgtImm(r7, 15, 0), "out")
		}
		a.Emit(ebpf.Mov64Reg(r1, r8), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r2, r1, 0),
			ebpf.Add64Imm(r7, 1), ebpf.Add64Imm(r6, down))
		a.Jump(ebpf.JgeReg(r7, r6, 0), "out")
		a.Jump(ebpf.JltImm(r7, bound, 0), "loop")
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		insns, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		return insns
	}
	for _, c := range []struct {
		name  string
		insns []ebpf.Instruction
		open  bool // Linux 7.4 leaves the program open
	}{
		{name: "range past the value", insns: loop(100, false, -1), open: true},
		{name: "range within the value", insns: loop(16, false, -1)},
		{name: "index checked before the read", insns: loop(100, true, -1)},
		// A counter that does not move by a constant keeps the loop followed.
		{name: "counter that is shifted", insns: shifted(t)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, minor := range []uint16{3, 4} {
				p := &Program{Instructions: c.insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true}
				_, err := Verify(p, onKernel(7, minor)...)
				switch {
				case minor == 4 && c.open:
					if !errors.Is(err, ErrNotImplemented) {
						t.Errorf("Linux 7.%d: %v", minor, err)
					}
				case err != nil:
					t.Errorf("Linux 7.%d: %v", minor, err)
				}
			}
		})
	}
}

// shifted is a loop whose other counter doubles, so that its values are not
// ones that Linux 7.4 computes: the loop is followed.
func shifted(t *testing.T) []ebpf.Instruction {
	var a ebpf.Assembler
	a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(r8, r0), ebpf.Mov64Imm(r7, 0), ebpf.Mov64Imm(r6, 1))
	a.Label("loop")
	a.Emit(ebpf.Mov64Reg(r1, r8), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r2, r1, 0),
		ebpf.Add64Imm(r7, 1), ebpf.Lsh64Imm(r6, 1))
	a.Jump(ebpf.JgtImm(r6, 8, 0), "out")
	a.Jump(ebpf.JltImm(r7, 100, 0), "loop")
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}
