package loopgen

import (
	"fmt"
	"math/rand/v2"

	"github.com/tehmaze/bpf/ebpf"
)

const (
	r0  = ebpf.R0
	r1  = ebpf.R1
	r2  = ebpf.R2
	r3  = ebpf.R3
	r4  = ebpf.R4
	r6  = ebpf.R6
	r10 = ebpf.R10
)

// MapValueSize is the value size of map 2, the one the programs read.
const MapValueSize = 8

// Program writes a random program with loops, in the form of callbacks of
// bpf_loop, at times one in another, and of may_goto. All of them work on four
// stack slots of the main program that hold constants, so that the iterations
// converge.
func Program(rng *rand.Rand) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		small := func() int32 { return []int32{0, 0, 1, 7, 8, 64}[rng.IntN(6)] }
		slot := func() int16 { return int16(8 * rng.IntN(4)) }
		labels := 0
		// body emits code that works on the slots R6 points to. It leaves R6
		// to R9 alone.
		body := func(use int) {
			for range 1 + rng.IntN(5) {
				skip := fmt.Sprintf("skip%d", labels)
				labels++
				switch rng.IntN(5) {
				case 0:
					a.Emit(ebpf.StDW(r6, slot(), small()))
				case 1:
					a.Emit(ebpf.LdxDW(r1, r6, slot()), ebpf.StxDW(r6, r1, slot()))
				case 2:
					a.Emit(ebpf.LdxDW(r1, r6, slot()))
					a.Jump(ebpf.JeqImm(r1, small(), 0), skip)
					a.Emit(ebpf.StDW(r6, slot(), small()))
				case 3:
					a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
					a.Jump(ebpf.JeqImm(r0, 0, 0), skip)
					a.Emit(ebpf.StDW(r6, slot(), small()))
				case 4:
					if rng.IntN(use) == 0 {
						a.Emit(ebpf.LdMapValue(r1, 2, 0), ebpf.LdxDW(r2, r6, slot()), ebpf.Add64Reg(r1, r2), ebpf.LdxB(r1, r1, 0))
					}
				}
				a.Label(skip)
			}
		}
		// The kernel refuses a function that nothing refers to.
		called := map[string]bool{}
		loop := func(cb string) {
			called[cb] = true
			a.Emit(ebpf.Mov64Imm(r1, 4))
			a.LdFunc(r2, cb)
			a.Emit(ebpf.Mov64Reg(r3, r6), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperLoop))
		}
		nested := rng.IntN(3) == 0

		a.Emit(ebpf.Mov64Reg(r6, r10), ebpf.Add64Imm(r6, -32))
		for off := int16(0); off < 32; off += 8 {
			a.Emit(ebpf.StDW(r6, off, small()))
		}
		body(4)
		if rng.IntN(3) == 0 {
			a.Label("head")
			a.Jump(ebpf.MayGoto(0), "done")
			body(4)
			if rng.IntN(2) == 0 {
				loop("inner")
			}
			a.Jump(ebpf.JA(0), "head")
			a.Label("done")
		} else {
			loop("outer")
		}
		body(3)
		body(1)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())

		for _, cb := range []string{"outer", "inner"} {
			if !called[cb] {
				continue
			}
			a.Label(cb)
			a.Emit(ebpf.Mov64Reg(r6, r2))
			body(4)
			if cb == "outer" && nested {
				loop("inner")
				body(4)
			}
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
}
