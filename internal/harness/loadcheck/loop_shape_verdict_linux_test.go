//go:build linux

package loadcheck

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleLoopShapes loads loops that close with the target or with the
// fall-through of a conditional jump, and with a goto.
func TestOracleLoopShapes(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	specs := []MapSpec{{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}}
	// Linux 7.4 refuses these shapes, which run their loop once: see "Loop
	// counters on Linux 7.4" in docs/verifier.md.
	widened := map[uint64]bool{29: true, 1010: true, 1301: true}
	for seed := range uint64(1500) {
		insns, desc := loopShape(t, rand.New(rand.NewPCG(7, seed)))
		gap := widened[seed] && k.AtLeast(bpf.KernelVersion{Major: 7, Minor: 4})
		traceProbe{name: fmt.Sprintf("shape; %d: %s", seed, desc), typ: progs.TypeSchedCLS, insns: insns, maps: specs, stricter: true, knownGap: gap}.check(t, k, rel, nil)
	}
}

// loopShape builds a program of blocks that jump to one another in any order.
// R6 counts the blocks that ran, R7 is an unknown number and R8 points to a map
// value of 16 bytes.
func loopShape(t *testing.T, rng *rand.Rand) ([]ebpf.Instruction, string) {
	var a ebpf.Assembler
	n := 2 + rng.IntN(4)
	bound := int32(1 + rng.IntN(20)) //nolint:gosec // a small number
	label := func(i int) string { return fmt.Sprintf("b%d", i) }
	desc := fmt.Sprintf("bound %d", bound)
	a.Emit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(cR8, cR0), ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Imm(cR6, 0))
	if first := rng.IntN(n); first != 0 {
		a.Jump(ebpf.JA(0), label(first))
		desc += fmt.Sprintf(", enters b%d", first)
	}
	for i := range n {
		a.Label(label(i))
		desc += fmt.Sprintf("; b%d", i)
		if rng.IntN(3) == 0 {
			a.Emit(ebpf.Mov64Reg(cR1, cR8), ebpf.Add64Reg(cR1, cR6), ebpf.LdxB(cR2, cR1, 0))
			desc += " reads"
		}
		if rng.IntN(5) != 0 {
			a.Emit(ebpf.Add64Imm(cR6, 1))
			desc += " counts"
		}
		if rng.IntN(5) != 0 {
			// The exit is at times the fall-through and not the target.
			if rng.IntN(2) == 0 {
				a.Jump(ebpf.JgtImm(cR6, bound, 0), "out")
				desc += " leaves"
			} else {
				to := rng.IntN(n)
				a.Jump(ebpf.JltImm(cR6, bound, 0), label(to))
				a.Jump(ebpf.JA(0), "out")
				desc += fmt.Sprintf(" to b%d or leaves", to)
				continue
			}
		}
		to := rng.IntN(n)
		switch rng.IntN(4) {
		case 0:
			a.Jump(ebpf.JA(0), label(to))
			desc += fmt.Sprintf(" goto b%d", to)
		case 1:
			a.Jump(ebpf.JeqImm(cR7, int32(i), 0), label(to)) //nolint:gosec // a small number
			desc += fmt.Sprintf(" R7 to b%d", to)
		case 2:
			a.Jump(ebpf.JgtImm(cR6, int32(rng.IntN(8)), 0), label(to)) //nolint:gosec // a small number
			desc += fmt.Sprintf(" R6 to b%d", to)
		}
	}
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns, desc
}

// TestOracleCallbackOnce loads programs that call bpf_loop and are sensitive
// to how often the kernel walks the callback: Linux 6.1 does so exactly once.
func TestOracleCallbackOnce(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}) {
		t.Skipf("needs Linux 6.1, this is %v", k)
	}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	ret := func(v int32) kpList { return kpList{ebpf.Mov64Imm(cR0, v), ebpf.Exit()} }
	val := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	index := func(reg ebpf.Register) kpList {
		return kpList{ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, reg), ebpf.LdxB(cR1, cR1, 0)}
	}
	bad := kpList{ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}
	counts := []struct {
		name string
		set  kpList
	}{
		{"0", kpList{ebpf.Mov64Imm(cR1, 0)}},
		{"1", kpList{ebpf.Mov64Imm(cR1, 1)}},
		{"2", kpList{ebpf.Mov64Imm(cR1, 2)}},
		{"0 or 1", kpList{random, ebpf.And64Imm(cR0, 1), ebpf.Mov64Reg(cR1, cR0)}},
		{"any", kpList{random, ebpf.Mov64Reg(cR1, cR0)}},
	}
	// The callback gets fp-16 of the main program in R2; the slot holds 0. R9
	// of the main program is a random number.
	type cbCase struct {
		name            string
		callback, after kpList
	}
	cases := []cbCase{
		{"returns 0", ret(0), nil},
		{"returns 1", ret(1), nil},
		{"returns 2", ret(2), nil},
		{"returns -1", ret(-1), nil},
		{"returns nothing", kpList{ebpf.Exit()}, nil},
		{"returns a pointer", kpList{ebpf.Mov64Reg(cR0, cR2), ebpf.Exit()}, nil},
		{"returns the lowest bit", kpList{random, ebpf.And64Imm(cR0, 1), ebpf.Exit()}, nil},
		{"returns the second bit", kpList{random, ebpf.And64Imm(cR0, 2), ebpf.Exit()}, nil},
		{"returns anything", kpList{random, ebpf.Exit()}, nil},
		{"returns a number checked to be at most 1", kpList{random, ebpf.JleImm(cR0, 1, 1), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}, nil},
		{"returns a number checked to be below 2 as a word", kpList{random, ebpf.Jlt32Imm(cR0, 2, 1), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}, nil},
		{"returns 1 less than 1 or 2", kpList{random, ebpf.And64Imm(cR0, 1), ebpf.Add64Imm(cR0, 1), ebpf.Sub64Imm(cR0, 1), ebpf.Exit()}, nil},
		{"returns 2 less than 2 or 3", kpList{random, ebpf.And64Imm(cR0, 3), ebpf.JgeImm(cR0, 2, 1), ebpf.Mov64Imm(cR0, 2), ebpf.Sub64Imm(cR0, 2), ebpf.Exit()}, nil},

		{"bad load in the callback", kpCat(bad, ret(0)), nil},
		{"bad load after the loop", ret(0), bad},
		{"bad load after the loop when the callback never ran", kpCat(kpList{ebpf.StDW(cR2, 0, 1)}, ret(0)),
			kpCat(kpList{ebpf.LdxDW(cR7, cR10, -16), ebpf.JneImm(cR7, 0, 2)}, bad)},
		{"bad load after the loop when the callback ran", kpCat(kpList{ebpf.StDW(cR2, 0, 1)}, ret(0)),
			kpCat(kpList{ebpf.LdxDW(cR7, cR10, -16), ebpf.JeqImm(cR7, 0, 2)}, bad)},
		{"bad load in the second iteration", kpCat(kpList{ebpf.LdxDW(cR7, cR2, 0), ebpf.StDW(cR2, 0, 1), ebpf.JeqImm(cR7, 0, 2)}, bad, ret(0)), nil},
		{"offset that the callback sets", kpCat(kpList{ebpf.StDW(cR2, 0, 7)}, ret(0)), kpCat(kpList{ebpf.LdxDW(cR7, cR10, -16)}, index(cR7))},
		{"offset past the end that the callback sets", kpCat(kpList{ebpf.StDW(cR2, 0, 8)}, ret(0)), kpCat(kpList{ebpf.LdxDW(cR7, cR10, -16)}, index(cR7))},
		{"offset that the callback counts", kpCat(kpList{ebpf.LdxDW(cR7, cR2, 0), ebpf.Add64Imm(cR7, 1), ebpf.StxDW(cR2, cR7, 0)}, ret(0)), kpCat(kpList{ebpf.LdxDW(cR7, cR10, -16)}, index(cR7))},
		{"offset that the callback counts and uses", kpCat(kpList{ebpf.Mov64Reg(cR6, cR2), ebpf.LdxDW(cR7, cR6, 0)}, index(cR7), kpList{ebpf.Add64Imm(cR7, 1), ebpf.StxDW(cR6, cR7, 0)}, ret(0)), nil},
		{"iteration as an offset", kpCat(kpList{ebpf.Mov64Reg(cR7, cR1)}, index(cR7), ret(0)), nil},
		{"iteration as an offset, checked", kpCat(kpList{ebpf.Mov64Reg(cR7, cR1), ebpf.JgtImm(cR7, 7, 4)}, index(cR7), ret(0)), nil},

		{"R0 after the loop", ret(0), kpList{ebpf.Mov64Reg(cR7, cR0)}},
		{"R0 after the loop as an offset", ret(0), kpCat(kpList{ebpf.Mov64Reg(cR7, cR0)}, index(cR7))},
		{"R1 after the loop", ret(0), kpList{ebpf.Mov64Reg(cR7, cR1)}},
		{"R9 after the loop", ret(0), kpList{ebpf.Mov64Reg(cR7, cR9)}},
		{"R9 in the callback", kpCat(kpList{ebpf.Mov64Reg(cR7, cR9)}, ret(0)), nil},
		{"R3 in the callback", kpCat(kpList{ebpf.Mov64Reg(cR7, cR3)}, ret(0)), nil},
		{"R4 in the callback", kpCat(kpList{ebpf.Mov64Reg(cR7, cR4)}, ret(0)), nil},
		{"past the context slot", kpCat(kpList{ebpf.StDW(cR2, 16, 0)}, ret(0)), nil},
		{"unset stack below the context slot", kpCat(kpList{ebpf.LdxDW(cR7, cR2, -8)}, ret(0)), nil},
		{"stack that the callback sets", kpCat(kpList{ebpf.StDW(cR2, -8, 1)}, ret(0)), kpList{ebpf.LdxDW(cR7, cR10, -24)}},
		{"pointer to its own stack in the slot", kpCat(kpList{ebpf.StxDW(cR2, cR10, 0)}, ret(0)), kpList{ebpf.LdxDW(cR7, cR10, -16)}},
		{"pointer to its own stack in the slot, loaded from", kpCat(kpList{ebpf.StDW(cR10, -8, 1), ebpf.StxDW(cR2, cR10, 0)}, ret(0)), kpList{ebpf.LdxDW(cR7, cR10, -16), ebpf.LdxDW(cR7, cR7, -8)}},
		{"endless loop in the callback", kpList{ebpf.JA(-1)}, nil},
		{"bounded loop in the callback", kpCat(kpList{ebpf.Mov64Imm(cR7, 0), ebpf.Add64Imm(cR7, 1), ebpf.JltImm(cR7, 5, -2)}, ret(0)), nil},
		{"large frame", kpCat(kpList{ebpf.StDW(cR10, -480, 0)}, ret(0)), nil},
		{"frame that is too large", kpCat(kpList{ebpf.StDW(cR10, -504, 0)}, ret(0)), nil},
		{"tail call in the callback", kpCat(kpList{ebpf.Mov64Reg(cR1, cR2), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0)), nil},
	}
	args := []struct {
		name string
		set  kpList
	}{
		{"", nil},
		{", flags 1", kpList{ebpf.Mov64Imm(cR4, 1)}},
		{", flags unknown", kpList{ebpf.Mov64Reg(cR4, cR9)}},
		{", flags are a pointer", kpList{ebpf.Mov64Reg(cR4, cR10)}},
		{", no context", kpList{ebpf.Mov64Imm(cR3, 0)}},
		{", context is a number", kpList{ebpf.Mov64Imm(cR3, 1)}},
		{", context is a map value", kpList{ebpf.LdMapValue(cR3, 0, 0)}},
		{", context is the program's", kpList{ebpf.Mov64Reg(cR3, cR6)}},
		{", count is a pointer", kpList{ebpf.Mov64Reg(cR1, cR10)}},
	}
	for _, c := range cases {
		for _, n := range counts {
			for _, arg := range args {
				if arg.name != "" && c.name != "returns 0" && c.name != "offset that the callback sets" {
					continue
				}
				for _, nested := range []bool{false, true} {
					var a ebpf.Assembler
					a.Emit(ebpf.Mov64Reg(cR6, cR1), random, ebpf.Mov64Reg(cR9, cR0), ebpf.StDW(cR10, -16, 0), ebpf.StDW(cR10, -8, 0))
					a.Emit(n.set...)
					a.LdFunc(cR2, "callback")
					a.Emit(ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -16), ebpf.Mov64Imm(cR4, 0))
					a.Emit(arg.set...)
					a.Emit(ebpf.CallImm(ebpf.HelperLoop))
					a.Emit(kpCat(c.after, ret(0))...)
					lens := []int{0, a.Len()}
					a.Label("callback")
					if nested {
						a.Emit(ebpf.Mov64Reg(cR3, cR2), ebpf.Mov64Imm(cR1, 1))
						a.LdFunc(cR2, "inner")
						a.Emit(ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
						a.Emit(ret(0)...)
						lens = append(lens, a.Len())
						a.Label("inner")
					}
					a.Emit(c.callback...)
					insns, err := a.Assemble()
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					at := make([]int, len(lens))
					for i, l := range lens {
						for _, in := range insns[:l] {
							at[i] += in.Slots()
						}
					}
					name := fmt.Sprintf("%s%s, count %s, nested %v", c.name, arg.name, n.name, nested)
					t.Run(name, func(t *testing.T) { checkLoopValues(t, k, rel, name, insns, at, val) })
				}
			}
		}
	}
}
