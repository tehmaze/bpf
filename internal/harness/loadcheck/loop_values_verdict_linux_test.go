//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// loopSize is an access size of the callbacks in TestOracleLoopValues.
type loopSize struct {
	name        string
	load, store func(dst, src ebpf.Register, off int16) ebpf.Instruction
}

// TestOracleLoopValues passes values from one iteration of bpf_loop to the
// next through the stack of the caller, and uses what is left there as an
// offset into a map value of 8 bytes, or 256 bytes for values of one byte. The kernel gives up the bounds of a value
// that changes between iterations, unless a check relied on it.
func TestOracleLoopValues(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
		t.Skipf("the verifier does not judge callbacks on Linux %s", rel)
	}
	sizes := []loopSize{{"double word", ebpf.LdxDW, ebpf.StxDW}, {"word", ebpf.LdxW, ebpf.StxW}, {"byte", ebpf.LdxB, ebpf.StxB}}
	// The callbacks get R6 as the pointer to three slots: at 0, 8 and 16.
	random := func(a *ebpf.Assembler, mask int32) {
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, mask))
	}
	bodies := []struct {
		name string
		emit func(a *ebpf.Assembler, s loopSize, mask int32)
	}{
		{"new value", func(a *ebpf.Assembler, s loopSize, mask int32) {
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 0))
		}},
		{"value of the iteration before", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8), s.store(cR6, cR7, 0))
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 8))
		}},
		{"value of two iterations before", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8), s.store(cR6, cR7, 0), s.load(cR7, cR6, 16), s.store(cR6, cR7, 8))
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 16))
		}},
		{"constant of the iteration before", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8), s.store(cR6, cR7, 0), ebpf.Mov64Imm(cR7, mask), s.store(cR6, cR7, 8))
		}},
		{"value after a flag", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8))
			a.Jump(ebpf.JeqImm(cR7, 0, 0), "first")
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 0))
			a.Label("first")
			a.Emit(ebpf.Mov64Imm(cR7, 1), s.store(cR6, cR7, 8))
		}},
		{"constant and a flag", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.Mov64Imm(cR7, mask), s.store(cR6, cR7, 0), ebpf.Mov64Imm(cR7, 1), s.store(cR6, cR7, 8))
		}},
		{"value on one path", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "skip")
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 0))
			a.Label("skip")
		}},
		{"counter", func(a *ebpf.Assembler, s loopSize, _ int32) {
			a.Emit(s.load(cR7, cR6, 0), ebpf.Add64Imm(cR7, 1), s.store(cR6, cR7, 0))
		}},
		{"counter up to the mask", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 0))
			a.Jump(ebpf.JgeImm(cR7, mask, 0), "skip")
			a.Emit(ebpf.Add64Imm(cR7, 1), s.store(cR6, cR7, 0))
			a.Label("skip")
		}},
		{"read in the callback when taken, large value first", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "read")
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Imm(cR7, 1))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "store")
			a.Emit(ebpf.Mov64Imm(cR7, mask))
			a.Label("store")
			a.Emit(s.store(cR6, cR7, 0))
			a.Jump(ebpf.JA(0), "done")
			a.Label("read")
			a.Emit(s.load(cR7, cR6, 0), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
			a.Label("done")
		}},
		{"read in the callback when taken, small value first", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "read")
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Imm(cR7, mask))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "store")
			a.Emit(ebpf.Mov64Imm(cR7, 1))
			a.Label("store")
			a.Emit(s.store(cR6, cR7, 0))
			a.Jump(ebpf.JA(0), "done")
			a.Label("read")
			a.Emit(s.load(cR7, cR6, 0), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
			a.Label("done")
		}},
		{"read in the callback when not taken, large value first", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "write")
			a.Emit(s.load(cR7, cR6, 0), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
			a.Jump(ebpf.JA(0), "done")
			a.Label("write")
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Imm(cR7, 1))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "store")
			a.Emit(ebpf.Mov64Imm(cR7, mask))
			a.Label("store")
			a.Emit(s.store(cR6, cR7, 0))
			a.Label("done")
		}},
		{"read in the callback when not taken, small value first", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "write")
			a.Emit(s.load(cR7, cR6, 0), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
			a.Jump(ebpf.JA(0), "done")
			a.Label("write")
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Imm(cR7, mask))
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "store")
			a.Emit(ebpf.Mov64Imm(cR7, 1))
			a.Label("store")
			a.Emit(s.store(cR6, cR7, 0))
			a.Label("done")
		}},
		{"carried value compared in the callback", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8), s.store(cR6, cR7, 0))
			a.Jump(ebpf.JgtImm(cR7, 5, 0), "large")
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 8))
			a.Label("large")
		}},
		{"carried value as an offset in the callback", func(a *ebpf.Assembler, s loopSize, mask int32) {
			a.Emit(s.load(cR7, cR6, 8), s.store(cR6, cR7, 0), ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
			random(a, mask)
			a.Emit(s.store(cR6, cR0, 8))
		}},
		{"masked sum", func(a *ebpf.Assembler, s loopSize, mask int32) {
			random(a, 1)
			a.Emit(s.load(cR7, cR6, 0), ebpf.Add64Reg(cR7, cR0), ebpf.And64Imm(cR7, mask), s.store(cR6, cR7, 0))
		}},
	}
	// The slots start as 8 bytes or in the size of the callback's accesses.
	inits := []struct {
		name string
		emit func(a *ebpf.Assembler, s loopSize)
	}{
		{"zeros", func(a *ebpf.Assembler, _ loopSize) {
			a.Emit(ebpf.StDW(cR10, -24, 0), ebpf.StDW(cR10, -16, 0), ebpf.StDW(cR10, -8, 0))
		}},
		{"ones", func(a *ebpf.Assembler, _ loopSize) {
			a.Emit(ebpf.StDW(cR10, -24, 1), ebpf.StDW(cR10, -16, 1), ebpf.StDW(cR10, -8, 1))
		}},
		{"sized zeros", func(a *ebpf.Assembler, s loopSize) {
			a.Emit(ebpf.Mov64Imm(cR7, 0), s.store(cR10, cR7, -24), s.store(cR10, cR7, -16), s.store(cR10, cR7, -8))
		}},
		{"sized ones", func(a *ebpf.Assembler, s loopSize) {
			a.Emit(ebpf.Mov64Imm(cR7, 1), s.store(cR10, cR7, -24), s.store(cR10, cR7, -16), s.store(cR10, cR7, -8))
		}},
	}
	build := func(s loopSize, start func(*ebpf.Assembler, loopSize), body func(*ebpf.Assembler, loopSize, int32), mask, count int32, nested bool, use string) ([]ebpf.Instruction, []int) {
		a := &ebpf.Assembler{}
		start(a, s)
		a.Emit(ebpf.Mov64Imm(cR1, count))
		a.LdFunc(cR2, "callback")
		a.Emit(ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -24), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
		if use != "never" {
			if use == "as an offset behind a flag" {
				// The first path past the loop does not use the value.
				a.Emit(s.load(cR7, cR10, -16))
				a.Jump(ebpf.JneImm(cR7, 1, 0), "end")
			}
			a.Emit(s.load(cR7, cR10, -24))
			if use == "compared" {
				a.Jump(ebpf.JgtImm(cR7, 7, 0), "end")
			}
			a.Emit(ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
		}
		a.Label("end")
		a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
		at := []int{0, a.Len()}
		a.Label("callback")
		a.Emit(ebpf.Mov64Reg(cR6, cR2))
		if nested {
			a.Emit(ebpf.Mov64Imm(cR1, count))
			a.LdFunc(cR2, "inner")
			a.Emit(ebpf.Mov64Reg(cR3, cR6), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
			at = append(at, a.Len())
			a.Label("inner")
			a.Emit(ebpf.Mov64Reg(cR6, cR2))
		}
		body(a, s, mask)
		a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
		insns, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range at {
			at[i] = 0
			for _, in := range insns[:n] {
				at[i] += in.Slots()
			}
		}
		return insns, at
	}
	for _, b := range bodies {
		for _, s := range sizes {
			for _, mask := range []int32{7, 15} {
				for _, count := range []int32{1, 2, 4, 100} {
					for _, nested := range []bool{false, true} {
						if nested && count == 100 {
							continue // 10,000 iterations take minutes in an emulated guest
						}
						for _, use := range []string{"as an offset", "as an offset into 256 bytes", "as an offset behind a flag", "compared", "never"} {
							val := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
							if use == "as an offset into 256 bytes" {
								// Every byte is a valid offset, whatever its bounds.
								if s.name != "byte" {
									continue
								}
								val.ValueSize = 256
							}
							for _, init := range inits {
								name := fmt.Sprintf("%s, from %s, %s, mask %d, %d iterations, nested %v, used %s", b.name, init.name, s.name, mask, count, nested, use)
								insns, at := build(s, init.emit, b.emit, mask, count, nested, use)
								t.Run(name, func(t *testing.T) { checkLoopValues(t, k, rel, name, insns, at, val) })
							}
						}
					}
				}
			}
		}
	}
}

// checkLoopValues compares the verifier with the running kernel on a program
// whose functions start at the slots at.
func checkLoopValues(t *testing.T, k bpf.KernelVersion, rel, name string, insns []ebpf.Instruction, at []int, m MapSpec) {
	t.Helper()
	blob, ids := btfFuncs([]string{"main", "callback", "inner"}[:len(at)]...)
	spec := ProgramSpec{Type: progs.TypeSchedCLS, License: "GPL", Instructions: insns, Maps: []MapSpec{m}, BTF: blob}
	for i, slot := range at {
		spec.FuncInfo = append(spec.FuncInfo, FuncInfo{InsnOff: uint32(slot), TypeID: ids[i]})
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else if why = tailLog(res.Log, 3); res.Log == "" {
		t.Skipf("Linux %s refuses the load without a verifier log (%v)", rel, res.Errno)
	}
	vp := &verifier.Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true,
		Maps: []verifier.MapSpec{{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries}}}
	if vp.BTF, err = btf.Parse(blob); err != nil {
		t.Fatal(err)
	}
	for _, f := range spec.FuncInfo {
		vp.FuncInfo = append(vp.FuncInfo, btf.FuncInfo{InsnOff: f.InsnOff, TypeID: f.TypeID})
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k))
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		t.Logf("CILH loop %s [%s] accepts=%v, not judged: %v; %s", rel, name, accepts, err, why)
	case accepts && err != nil:
		t.Logf("CILH loop %s [%s] accepts=%v, stricter: %v; %s", rel, name, accepts, err, why)
	case !accepts && err == nil:
		t.Errorf("CILH loop %s [%s] accepts=%v, DISAGREE the verifier says ok; %s", rel, name, accepts, why)
	default:
		t.Logf("CILH loop %s [%s] accepts=%v, agreed: %v; %s", rel, name, accepts, errOrOK(err), why)
	}
}
