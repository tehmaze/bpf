//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleCountedLoops loads loops that two counters meeting ends long
// before the compare that closes them would. Linux 7.4 gives the counters the
// range that compare allows.
func TestOracleCountedLoops(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}}
	for _, c := range []struct {
		name        string
		bound, down int32
		guard       bool
	}{
		{name: "the range of the compare runs past the value", bound: 100, down: 3},
		{name: "the range of the compare fits the value", bound: 16, down: 3},
		{name: "the index is checked before the read", bound: 100, down: 3, guard: true},
	} {
		traceProbe{name: c.name, typ: progs.TypeSchedCLS, insns: countedLoop(t, c.bound, c.down, c.guard), maps: specs, stricter: true}.check(t, k, rel, nil)
	}
}

// countedLoop builds a loop that reads the byte at R7 of a map value of 16
// bytes. R7 counts up and closes the loop while it is below bound; R6 counts
// down from down and the loop ends once R7 reaches it.
func countedLoop(t *testing.T, bound, down int32, guard bool) []ebpf.Instruction {
	var a ebpf.Assembler
	a.Emit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(cR8, cR0), ebpf.Mov64Imm(cR7, 0), ebpf.Mov64Imm(cR6, down))
	a.Label("loop")
	if guard {
		a.Jump(ebpf.JgtImm(cR7, 15, 0), "out")
	}
	a.Emit(ebpf.Mov64Reg(cR1, cR8), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR2, cR1, 0),
		ebpf.Add64Imm(cR7, 1), ebpf.Add64Imm(cR6, -1))
	a.Jump(ebpf.JgeReg(cR7, cR6, 0), "out")
	a.Jump(ebpf.JltImm(cR7, bound, 0), "loop")
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}
