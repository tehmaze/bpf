//go:build linux

package loadcheck

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleFrameSpill loads programs in which a function stores a value in
// its own stack frame or in that of one of its callers.
func TestOracleFrameSpill(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}}
	at := func(dst, src ebpf.Register, off int32) kpList {
		return kpList{ebpf.Mov64Reg(dst, src), ebpf.Add64Imm(dst, off)}
	}
	// The last function gets fp-32 of the main program in R1, fp-32 of its
	// caller in R2 and the context in R3. The two are the same frame if the
	// main program is the caller.
	values := []struct {
		name string
		set  kpList
	}{
		{"its frame pointer", at(cR7, cR10, 0)},
		{"its stack", at(cR7, cR10, -8)},
		{"the main program's stack", at(cR7, cR1, 0)},
		{"another slot of the main program's stack", at(cR7, cR1, 8)},
		{"its caller's stack", at(cR7, cR2, 0)},
		{"the context", at(cR7, cR3, 0)},
		{"a number", kpList{ebpf.Mov64Imm(cR7, 7)}},
		{"a map value", kpList{ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR7, cR0)}},
	}
	slots := []struct {
		name string
		set  kpList
	}{
		{"its own frame", at(cR8, cR10, -32)},
		{"the main program's frame", at(cR8, cR1, 0)},
		{"its caller's frame", at(cR8, cR2, 0)},
	}
	stores := []struct {
		name string
		emit kpList
	}{
		{"8 bytes", kpList{ebpf.StxDW(cR8, cR7, 0)}},
		{"4 bytes", kpList{ebpf.StxW(cR8, cR7, 0)}},
		{"8 bytes and back", kpList{ebpf.StxDW(cR8, cR7, 0), ebpf.LdxDW(cR7, cR8, 0)}},
		{"8 bytes, then a number", kpList{ebpf.StxDW(cR8, cR7, 0), ebpf.StDW(cR8, 0, 0)}},
	}
	for _, depth := range []int{1, 2} {
		for _, v := range values {
			for _, s := range slots {
				for _, st := range stores {
					var a ebpf.Assembler
					a.Emit(ebpf.StDW(cR10, -32, 0), ebpf.StDW(cR10, -24, 0), ebpf.Mov64Reg(cR3, cR1))
					a.Emit(at(cR1, cR10, -32)...)
					a.Emit(ebpf.Mov64Reg(cR2, cR1))
					if depth == 2 {
						a.Call("middle")
					} else {
						a.Call("last")
					}
					a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
					if depth == 2 {
						a.Label("middle")
						a.Emit(ebpf.StDW(cR10, -32, 0), ebpf.StDW(cR10, -24, 0))
						a.Emit(at(cR2, cR10, -32)...)
						a.Call("last")
						a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
					}
					a.Label("last")
					a.Emit(kpCat(s.set, v.set, st.emit, kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()})...)
					insns, err := a.Assemble()
					if err != nil {
						t.Fatal(err)
					}
					name := fmt.Sprintf("spill, depth %d; %s into %s, %s", depth, v.name, s.name, st.name)
					traceProbe{name: name, typ: progs.TypeSchedCLS, insns: insns, maps: specs}.check(t, k, rel, nil)
				}
			}
		}
	}
}
