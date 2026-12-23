package verifier

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// withoutPruning makes the walk follow every path to its end.
func withPruning(m pruneMode) Option { return func(c *config) { c.pruning = m } }

// pruneProgram writes a random program full of points where paths meet again:
// forward jumps over moves, arithmetic, spills and fills of every size, and
// calls of a subprogram that reads and writes the caller's stack. Now and then
// it uses a scalar as an offset into an 8-byte map value, which is safe on some
// of the paths only.
func pruneProgram(rng *rand.Rand) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		// R9 holds the context and R0 to R8 scalars.
		reg := func() ebpf.Register { return ebpf.Register(rng.IntN(9)) }
		small := func() int32 { return []int32{0, 0, 1, 2, 3, 4, 7, 8, 9, 64, -1}[rng.IntN(11)] }
		unknown := func(r ebpf.Register) {
			a.Emit(ebpf.LdxW(r, r9, 0))
			if rng.IntN(3) > 0 {
				a.Emit(ebpf.And64Imm(r, []int32{1, 3, 7, 15}[rng.IntN(4)]))
			}
		}
		slot := func(size int) int16 { return -int16(size * (1 + rng.IntN(32/size))) }
		// clobbered sets the registers that a call leaves unreadable.
		clobbered := func() {
			for r := r1; r <= r5; r++ {
				a.Emit(ebpf.Mov64Imm(r, small()))
			}
		}
		blocks := 6 + rng.IntN(10)
		label := func(i int) string { return fmt.Sprintf("b%d", i) }

		a.Emit(ebpf.Mov64Reg(r9, r1))
		for r := range ebpf.Register(9) {
			if rng.IntN(2) == 0 {
				a.Emit(ebpf.Mov64Imm(r, small()))
			} else {
				unknown(r)
			}
		}
		for off := int16(-32); off < 0; off += 8 {
			a.Emit(ebpf.StxDW(r10, reg(), off))
		}
		for b := range blocks {
			a.Label(label(b))
			for range 1 + rng.IntN(4) {
				d, s := reg(), reg()
				op := rng.IntN(50)
				if op >= 30 {
					// The uses of 13 to 15 refuse many programs, so they
					// are the rarer ones.
					op %= 13
				}
				switch op {
				case 0, 1:
					a.Emit(ebpf.Mov64Imm(d, small()))
				case 2:
					unknown(d)
				case 3:
					a.Emit(ebpf.Mov64Reg(d, s))
				case 4:
					a.Emit(ebpf.Mov32Reg(d, s))
				case 5:
					a.Emit(ebpf.Add64Imm(d, small()))
				case 6:
					a.Emit(ebpf.Add64Reg(d, s))
				case 7:
					a.Emit(ebpf.And64Reg(d, s))
				case 8:
					a.Emit([]ebpf.Instruction{
						ebpf.StxDW(r10, s, slot(8)), ebpf.StxW(r10, s, slot(4)),
						ebpf.StxH(r10, s, slot(2)), ebpf.StxB(r10, s, slot(1)),
					}[rng.IntN(4)])
				case 9:
					a.Emit(ebpf.StxDW(r10, s, slot(8)))
				case 10:
					a.Emit([]ebpf.Instruction{
						ebpf.LdxDW(d, r10, slot(8)), ebpf.LdxW(d, r10, slot(4)),
						ebpf.LdxH(d, r10, slot(2)), ebpf.LdxB(d, r10, slot(1)),
					}[rng.IntN(4)])
				case 11:
					a.Emit(ebpf.LdxDW(d, r10, slot(8)))
				case 12:
					a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, int32(slot(8))))
					a.Call("sub")
					clobbered()
				case 13:
					// The value of the array has eight bytes.
					p := ebpf.Register(rng.IntN(6))
					o := ebpf.Register(6 + rng.IntN(3))
					a.Emit(ebpf.LdMapValue(p, 2, 0), ebpf.Add64Reg(p, o), ebpf.LdxB(p, p, 0))
				case 14:
					// The helper fills as many bytes as a scalar says.
					o := ebpf.Register(6 + rng.IntN(3))
					a.Emit(ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10),
						ebpf.Add64Imm(r3, int32(slot(8))), ebpf.Mov64Reg(r4, o), ebpf.CallImm(26))
					clobbered()
				case 15:
					// From Linux 6.18 a known key makes the null check
					// needless.
					a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, int32(slot(4))), ebpf.LdMapFD(r1, 0),
						ebpf.CallImm(1))
					skip := fmt.Sprintf("null%d", a.Len())
					if rng.IntN(3) > 0 {
						a.Jump(ebpf.JeqImm(r0, 0, 0), skip)
					}
					a.Emit(ebpf.LdxB(r0, r0, 0))
					a.Label(skip)
					clobbered()
				case 16:
					a.Emit([]ebpf.Instruction{
						ebpf.LdxsB(d, r10, slot(1)), ebpf.LdxsW(d, r10, slot(4)),
						ebpf.StDW(r10, slot(8), small()), ebpf.StW(r10, slot(4), small()),
						ebpf.AtomicFetchAdd64(r10, d, slot(8)), ebpf.AtomicFetchAdd32(r10, d, slot(4)),
					}[rng.IntN(6)])
				case 17:
					// The helper writes or reads somewhere in the four slots, which
					// may hold a zero that is used afterwards.
					zero, after := slot(8), rng.IntN(2) == 0
					if after {
						a.Emit([]ebpf.Instruction{ebpf.StDW(r10, zero, 0), ebpf.StW(r10, zero, 0), ebpf.StB(r10, zero, 0)}[rng.IntN(3)])
					}
					a.Emit(ebpf.Mov64Reg(r7, s), ebpf.And64Imm(r7, 24), ebpf.Add64Reg(r7, r10), ebpf.Add64Imm(r7, -32))
					if rng.IntN(3) > 0 {
						a.Emit(ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r7),
							ebpf.Mov64Imm(r4, int32(1+rng.IntN(8))), ebpf.CallImm(ebpf.HelperSkbLoadBytes))
					} else {
						a.Emit(ebpf.Mov64Reg(r1, r7), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
							ebpf.Mov64Imm(r5, 0), ebpf.CallImm(ebpf.HelperCsumDiff))
					}
					a.Emit(ebpf.Mov64Imm(r7, small()))
					clobbered()
					if after {
						a.Emit(ebpf.LdxB(r2, r10, zero), ebpf.LdMapValue(r1, 2, 0), ebpf.Add64Reg(r1, r2), ebpf.LdxB(r1, r1, 0))
					}
				default:
					t := label(b + 1 + rng.IntN(blocks-b))
					switch rng.IntN(9) {
					case 0:
						a.Jump(ebpf.JeqImm(d, small(), 0), t)
					case 1:
						a.Jump(ebpf.JgtImm(d, small(), 0), t)
					case 2:
						a.Jump(ebpf.JgtReg(d, s, 0), t)
					case 3:
						a.Jump(ebpf.JeqReg(d, s, 0), t)
					case 4:
						a.Jump(ebpf.JneImm(d, small(), 0), t)
					case 5:
						a.Jump(ebpf.JsgtImm(d, small(), 0), t)
					case 6:
						a.Jump(ebpf.Jgt32Imm(d, small(), 0), t)
					case 7:
						a.Jump(ebpf.Jeq32Reg(d, s, 0), t)
					case 8:
						a.Jump(ebpf.Jset32Imm(d, small(), 0), t)
					}
				}
			}
		}
		a.Label(label(blocks))
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())

		// The subprogram gets a pointer to one of the caller's slots.
		a.Label("sub")
		a.Emit(ebpf.LdxDW(r2, r1, 0))
		a.Jump(ebpf.JgtImm(r2, small(), 0), "subout")
		if rng.IntN(2) == 0 {
			a.Emit(ebpf.StxDW(r1, r2, 0))
		} else {
			a.Emit(ebpf.StDW(r1, 0, small()))
		}
		a.Label("subout")
		a.Emit(ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	}
}

// loopKernels are releases that run callbacks and may_goto loops in ways that
// differ for the walk.
var loopKernels = []bpf.KernelVersion{{Major: 6, Minor: 12}, {Major: 6, Minor: 18}, {Major: 7, Minor: 3}}

// loopProgram writes a random program with loops, in the form of callbacks of
// bpf_loop, at times one in another, and of may_goto. All of them work on four
// stack slots of the main program that hold constants, so that the iterations
// converge.
func loopProgram(rng *rand.Rand) func(a *ebpf.Assembler) {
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
		loop := func(cb string) {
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

// checkPruning verifies the program of seed as it is and without pruning, and
// fails when only the walk without pruning finds the program unsafe.
func checkPruning(t testing.TB, program func(*rand.Rand) func(*ebpf.Assembler), reference pruneMode, seed uint64, kernel bpf.KernelVersion) (accepted, refused bool) {
	insns := build(t, program(rand.New(rand.NewPCG(seed, 0))))
	verify := func(opts ...Option) error {
		p := callbackFuncs(&Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true})
		_, err := Verify(p, append(opts, WithKernel(kernel), WithComplexityLimit(20_000))...)
		return err
	}
	if err := verify(); err != nil {
		return false, true
	}
	err := verify(withPruning(reference))
	var e *Error
	if errors.Is(err, ErrNotImplemented) || errors.As(err, &e) && e.Kind == KindComplexity {
		return false, false
	}
	if err != nil {
		t.Fatalf("seed %d on %v: pruning missed %q\n%v", seed, kernel, err, insns)
	}
	return true, false
}

var pruneKernels = []bpf.KernelVersion{
	{Major: 5, Minor: 10}, {Major: 6, Minor: 1}, {Major: 6, Minor: 6}, {Major: 6, Minor: 12}, {Major: 6, Minor: 18},
	{Major: 7, Minor: 3},
}

// TestPruningMissesNothing checks on random programs that pruning never hides
// an error that the walk of every path finds.
func TestPruningMissesNothing(t *testing.T) {
	t.Run("forward", func(t *testing.T) {
		pruningMissesNothing(t, pruneProgram, pruneNever, pruneKernels)
	})
	// A walk that never prunes does not get out of a loop.
	t.Run("loops", func(t *testing.T) {
		pruningMissesNothing(t, loopProgram, pruneExact, loopKernels)
	})
}

func pruningMissesNothing(t *testing.T, program func(*rand.Rand) func(*ebpf.Assembler), reference pruneMode, kernels []bpf.KernelVersion) {
	accepted, refused := 0, 0
	for seed := range uint64(pruneSeeds) {
		a, r := checkPruning(t, program, reference, seed, kernels[seed%uint64(len(kernels))])
		if a {
			accepted++
		}
		if r {
			refused++
		}
	}
	t.Logf("%d programs accepted, %d refused", accepted, refused)
	if accepted < pruneSeeds/20 || refused < pruneSeeds/20 {
		t.Errorf("of %d programs %d were accepted and %d refused: the test shows little", pruneSeeds, accepted, refused)
	}
}

// TestPruningCountsWhatMatters checks programs with two paths that meet with
// different values, the safe one walked first. A later use of the value decides
// about the second path, so it has to be walked too.
func TestPruningCountsWhatMatters(t *testing.T) {
	kernel := func(major, minor uint16) []Option {
		return []Option{WithKernel(bpf.KernelVersion{Major: major, Minor: minor})}
	}
	// differ leaves 0 in R6 on the first path and 64 on the second.
	differ := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r8, r1, 4), ebpf.Mov64Imm(r6, 64))
		a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
		a.Emit(ebpf.Mov64Imm(r6, 0))
		a.Label("met")
	}
	// viaPruned leaves R6 as differ does, after a path with 0 in R6 that skips
	// the label "met". The first path through that label is pruned later on, so
	// only the path that pruned it tells what matters there.
	viaPruned := func(a *ebpf.Assembler, store func()) {
		a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r8, r1, 4), ebpf.Mov64Imm(r6, 0))
		a.Jump(ebpf.JneImm(r8, 0, 0), "second")
		store()
		a.Jump(ebpf.JA(0), "end")
		a.Label("second")
		a.Emit(ebpf.Mov64Imm(r6, 64))
		a.Jump(ebpf.JeqImm(r7, 1, 0), "store")
		a.Emit(ebpf.Mov64Imm(r6, 0))
		a.Label("store")
		store()
		a.Jump(ebpf.JA(0), "met")
		a.Label("met")
		a.Emit(ebpf.Mov64Imm(r8, 0), ebpf.Mov64Imm(r7, 0))
		a.Label("end")
	}
	// use reads the map value at the offset in r.
	use := func(a *ebpf.Assembler, r ebpf.Register) {
		a.Emit(ebpf.LdMapValue(r1, 2, 0), ebpf.Add64Reg(r1, r), ebpf.LdxB(r0, r1, 0),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	const outside = "invalid access to map value"
	cases := []walkCase{
		{name: "register", prog: func(a *ebpf.Assembler) {
			differ(a)
			use(a, r6)
		}},
		{name: "copy", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.Mov32Reg(r2, r6), ebpf.Add64Imm(r2, 1))
			use(a, r2)
		}},
		{name: "sum of two", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.Mov64Imm(r2, 1), ebpf.Add64Reg(r2, r6))
			use(a, r2)
		}},
		{name: "spill", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.LdxDW(r2, r10, -8))
			use(a, r2)
		}},
		{name: "zero stored as bytes", opts: kernel(6, 1), prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.LdxDW(r2, r10, -8))
			use(a, r2)
		}},
		{name: "spilled zero read in part", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.LdxB(r2, r10, -5))
			use(a, r2)
		}},
		{name: "spilled zero in place of zero bytes", opts: kernel(6, 6), prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Jump(ebpf.JeqImm(r8, 1, 0), "spill")
			a.Emit(ebpf.StDW(r10, -8, 0))
			a.Jump(ebpf.JA(0), "stored")
			a.Label("spill")
			a.Emit(ebpf.StxDW(r10, r6, -8))
			a.Label("stored")
			a.Emit(ebpf.LdxDW(r2, r10, -8))
			use(a, r2)
		}},
		{name: "branch taken one way", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.Mov64Imm(r2, 0))
			a.Jump(ebpf.JeqImm(r6, 0, 0), "use")
			a.Emit(ebpf.Mov64Imm(r2, 64))
			a.Label("use")
			use(a, r2)
		}},
		{name: "other side of a comparison", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r2, r1, 4), ebpf.Mov64Imm(r6, 200))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.Mov64Imm(r6, 7))
			a.Label("met")
			a.Jump(ebpf.JleReg(r2, r6, 0), "small")
			a.Emit(ebpf.Mov64Imm(r2, 0))
			a.Label("small")
			use(a, r2)
		}},
		{name: "other side of a comparison, source register", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r2, r1, 4), ebpf.Mov64Imm(r6, 200))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.Mov64Imm(r6, 7))
			a.Label("met")
			a.Jump(ebpf.JgeReg(r6, r2, 0), "small")
			a.Emit(ebpf.Mov64Imm(r2, 0))
			a.Label("small")
			use(a, r2)
		}},
		{name: "register of a path that was pruned", prog: func(a *ebpf.Assembler) {
			viaPruned(a, func() {})
			use(a, r6)
		}},
		{name: "spill of a path that was pruned", prog: func(a *ebpf.Assembler) {
			viaPruned(a, func() { a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.Mov64Imm(r6, 0)) })
			a.Emit(ebpf.LdxDW(r2, r10, -8))
			use(a, r2)
		}},
		{name: "part of a wider value", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdImm64(r6, 1<<32|64))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.LdImm64(r6, 1<<32))
			a.Label("met")
			a.Emit(ebpf.StxW(r10, r6, -8), ebpf.LdxW(r2, r10, -8))
			use(a, r2)
		}},
		{name: "sign extension", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.MovSX64(r2, r6, 8))
			use(a, r2)
		}},
		{name: "copy of the compared register", want: "unbounded memory access", prog: func(a *ebpf.Assembler) {
			// On the first path R2 is a copy of R6, on the second R3 is.
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r6, r1, 4))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "other")
			a.Emit(ebpf.Mov64Reg(r2, r6), ebpf.Mov64Imm(r3, 0))
			a.Jump(ebpf.JA(0), "met")
			a.Label("other")
			a.Emit(ebpf.Mov64Reg(r3, r6), ebpf.Mov64Imm(r2, 0))
			a.Label("met")
			a.Jump(ebpf.JleImm(r2, 7, 0), "small")
			a.Emit(ebpf.Mov64Imm(r6, 0))
			a.Label("small")
			use(a, r6)
		}},
		{name: "slot read at a variable offset", want: "invalid size of register fill", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.LdxW(r8, r1, 4), ebpf.StxDW(r10, r1, -8))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.StDW(r10, -8, 0))
			a.Label("met")
			a.Emit(ebpf.And64Imm(r8, 7), ebpf.Mov64Reg(r2, r10), ebpf.Add64Reg(r2, r8), ebpf.LdxB(r0, r2, -8),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "slot read by a helper", opts: kernel(5, 10), want: "invalid indirect read from stack", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.StDW(r10, -8, 0))
			a.Label("met")
			a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.LdMapFD(r1, 1), ebpf.CallImm(1),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "size of a helper's buffer", want: "invalid indirect access to stack", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.Mov64Imm(r6, 64))
			a.Jump(ebpf.JeqImm(r7, 1, 0), "met")
			a.Emit(ebpf.Mov64Imm(r6, 8))
			a.Label("met")
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Reg(r4, r6),
				ebpf.CallImm(26), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "constant key", opts: kernel(6, 18), want: "invalid mem access 'map_value_or_null'", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxW(r10, r6, -8), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.LdMapFD(r1, 0),
				ebpf.CallImm(1), ebpf.LdxB(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "upper half of a spilled zero as key", opts: kernel(6, 18), want: "invalid mem access 'map_value_or_null'", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.LdMapFD(r1, 0),
				ebpf.CallImm(1), ebpf.LdxB(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "return value", typ: progs.TypeCgroupSKB, want: "R0 has", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.Mov64Reg(r0, r6), ebpf.Exit())
		}},
		{name: "return value of a callback", want: "At callback return", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.StxDW(r10, r6, -8), ebpf.Mov64Imm(r1, 4))
			a.LdFunc(r2, "callback")
			a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperLoop),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			a.Label("callback")
			a.Emit(ebpf.LdxDW(r0, r2, 0), ebpf.Exit())
		}},
		{name: "fetched by an atomic", prog: func(a *ebpf.Assembler) {
			differ(a)
			a.Emit(ebpf.Mov64Imm(r2, 1), ebpf.StxDW(r10, r6, -8), ebpf.AtomicFetchAdd64(r10, r2, -8))
			use(a, r2)
		}},
	}
	for i := range cases {
		if cases[i].want == "" {
			cases[i].want, cases[i].kind = outside, KindMemAccess
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			typ := tc.typ
			if typ == 0 {
				typ = progs.TypeSocketFilter
			}
			p := callbackFuncs(&Program{Instructions: build(t, tc.prog), Type: typ, Maps: testMaps(), GPL: true})
			_, err := Verify(p, tc.opts...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestPruningIgnoresWhatDoesNotMatter checks that values and stack slots that
// nothing relies on do not multiply the paths.
func TestPruningIgnoresWhatDoesNotMatter(t *testing.T) {
	const diamonds, iterations = 30, 300
	// Each diamond leaves another constant behind on one of its two paths.
	chain := func(leave func(a *ebpf.Assembler, i int)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.Mov64Imm(r6, 0), ebpf.StDW(r10, -8, 0))
			for i := range diamonds {
				next := fmt.Sprintf("d%d", i)
				a.Jump(ebpf.JsetImm(r7, 1<<i, 0), next)
				leave(a, i)
				a.Label(next)
			}
			a.Emit(ebpf.StxDW(r10, r6, -16), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)
	}{
		{"scalar only stored", chain(func(a *ebpf.Assembler, i int) { a.Emit(ebpf.Add64Imm(r6, int32(1+i))) })},
		{"spill never read", chain(func(a *ebpf.Assembler, i int) { a.Emit(ebpf.StDW(r10, -8, int32(1+i))) })},
		// Each path writes a pointer to other slots.
		{"slot only written", chain(func(a *ebpf.Assembler, i int) { a.Emit(ebpf.StxDW(r10, r1, int16(-24-8*i))) })},
		{"in a loop", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r7, r1, 0), ebpf.Mov64Imm(r6, 0), ebpf.Mov64Imm(r8, 0))
			a.Label("head")
			a.Jump(ebpf.JsetImm(r7, 1, 0), "next")
			a.Emit(ebpf.Add64Imm(r6, 1))
			a.Label("next")
			a.Emit(ebpf.LdxW(r7, r1, 4), ebpf.Add64Imm(r8, 1))
			a.Jump(ebpf.JltImm(r8, iterations, 0), "head")
			a.Emit(ebpf.StxDW(r10, r6, -16), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s walkStats
			p := callbackFuncs(&Program{Instructions: build(t, tc.prog), Type: progs.TypeSocketFilter, GPL: true})
			if _, err := Verify(p, withStats(&s)); err != nil {
				t.Fatal(err)
			}
			if limit := 10 * iterations; s.processed > limit {
				t.Errorf("processed %d instructions, want at most %d", s.processed, limit)
			}
		})
	}
}

// pruneSeeds is the number of programs that TestPruningMissesNothing tries.
const pruneSeeds = 4000

func FuzzPruningMissesNothing(f *testing.F) {
	f.Add(uint64(1), uint8(0))
	f.Fuzz(func(t *testing.T, seed uint64, kernel uint8) {
		checkPruning(t, pruneProgram, pruneNever, seed, pruneKernels[int(kernel)%len(pruneKernels)])
		checkPruning(t, loopProgram, pruneExact, seed, loopKernels[int(kernel)%len(loopKernels)])
	})
}

// TestNeedsReachEarlierPaths marks a value of a state that was still being
// explored when two paths ended there: it counts in both.
func TestNeedsReachEarlierPaths(t *testing.T) {
	var stored, first, second origin
	stored.passTo(&first, false)
	stored.passTo(&second, false)
	if first.needed || second.needed {
		t.Fatal("the values count before a check relied on the stored one")
	}
	stored.need()
	if !first.needed || !second.needed {
		t.Errorf("counts in the first path: %v, in the second: %v, want both", first.needed, second.needed)
	}
}

// TestPendingFollowsTheChain ends the states of nested loops from the inside
// out: the inner one is known only when the outer one is.
func TestPendingFollowsTheChain(t *testing.T) {
	outer := &stored{live: 1}
	inner := &stored{live: 1, parent: outer}
	body := &stored{live: 1, parent: inner}
	body.waitFor(inner)
	body.waitFor(outer)
	for _, s := range []*stored{body, inner} {
		s.live = 0
		if got := s.pending(); got == nil || got.live == 0 {
			t.Fatalf("the state waits for %v, want one that is still being explored", got)
		}
	}
	if body.pending() != outer {
		t.Error("the body does not wait for the outer loop")
	}
	outer.live = 0
	if body.pending() != nil || inner.pending() != nil {
		t.Error("states wait after the outer loop ended")
	}
}

// TestSweepKeepsWhatIsInUse makes room among stored states: those still being
// explored stay, and so do those that pruned a path.
func TestSweepKeepsWhatIsInUse(t *testing.T) {
	state := func() *verifierState { return &verifierState{Frames: make([]*funcState, 2)} }
	live, used, idle := &stored{st: state(), live: 1}, &stored{st: state(), hits: 1}, &stored{st: state()}
	w := &walker{states: [][]*stored{{live, idle}, nil, {used}}, nstates: 3, nframes: 6}
	w.sweep()
	if got := w.states; len(got[0]) != 1 || got[0][0] != live || len(got[2]) != 1 || got[2][0] != used {
		t.Errorf("states after the sweep: %v", got)
	}
	if w.nstates != 2 || w.nframes != 4 {
		t.Errorf("%d states with %d frames counted, want 2 with 4", w.nstates, w.nframes)
	}
}
