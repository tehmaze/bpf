package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// loopCall calls bpf_loop with n iterations of the callback at label cb and
// the stack slot at fp-16 as its context, then returns the 8 bytes there.
func loopCall(n int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, n))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.LdxDW(r0, r10, -16), ebpf.Exit())
		a.Label("cb")
	}
}

// withCallback returns a program that calls bpf_loop n times with the
// callback body.
func withCallback(n int32, body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		loopCall(n)(a)
		a.Emit(body...)
	}
}

// callbackCases are the walk cases of bpf_loop callbacks.
var callbackCases = []walkCase{
	{name: "counting callback", prog: withCallback(4,
		ebpf.LdxDW(r0, r2, 0), ebpf.Add64Imm(r0, 1), ebpf.StxDW(r2, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())},
	{name: "callback that stops the loop", prog: withCallback(4, ebpf.Mov64Imm(r0, 1), ebpf.Exit())},
	{name: "loop count from a helper", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.Mov64Reg(r1, r0))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	// The callback indexes a 16-byte map value with a counter that it
	// keeps in its context: 16 iterations stay inside, 17 do not.
	{name: "iterations bounded by the loop count", prog: indexedLoop(16)},
	{name: "one iteration too many", prog: indexedLoop(17), want: "invalid access to map value", insn: 23, kind: KindMemAccess},
	// The first iteration replaces the pointer in the context with the
	// scalar it points to, which the second iteration dereferences.
	{name: "unsafe on the second iteration", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.StxDW(r10, r1, -8),
			ebpf.Mov64Imm(r1, 2))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.LdxDW(r1, r2, 0), ebpf.LdxDW(r0, r1, 0), ebpf.StxDW(r2, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 invalid mem access 'scalar'", insn: 14, kind: KindMemAccess},
	{name: "callback returns 2", prog: withCallback(1, ebpf.Mov64Imm(r0, 2), ebpf.Exit()),
		want: "At callback return the register R0", insn: 12, kind: KindReturn},
	{name: "callback returns a pointer", prog: withCallback(1, ebpf.Mov64Reg(r0, r2), ebpf.Exit()),
		want: "R0 not a scalar value", insn: 12, kind: KindReturn},
	{name: "callback without R0", prog: withCallback(1, ebpf.Exit()), want: "R0 !read_ok", insn: 11, kind: KindUninit},
	{name: "infinite loop in a callback", prog: withCallback(1, ebpf.JA(-1)),
		want: "infinite loop detected", insn: 11, kind: KindLoop},
	{name: "loop count is a pointer", prog: func(a *ebpf.Assembler) {
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 type=ctx expected=scalar", insn: 4, kind: KindHelper},
	{name: "callback is not a function", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
			ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 type=scalar expected=func", insn: 4, kind: KindHelper},
	{name: "context is the program context", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r3, r1), ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R3 type=ctx expected=fp", insn: 5, kind: KindHelper},
	{name: "null context read", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.LdxDW(r0, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 invalid mem access 'scalar'", insn: 8, kind: KindMemAccess},
	{name: "pointer flags unprivileged", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r4, r10), ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{WithUnprivileged()}, want: "R4 leaks addr into helper function", insn: 5, kind: KindPointerArith},
	// The first loop sets a flag that makes the second loop index the map
	// value. Past the first loop the second starts counting afresh, so it
	// reaches index 16.
	{name: "second loop after a callback ran", prog: func(a *ebpf.Assembler) {
		lookupValue(a)
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "set")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -24), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r1, 17))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -24), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("set")
		a.Emit(ebpf.StDW(r2, 16, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.LdxDW(r4, r2, 16), ebpf.JneImm(r4, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		indexStep(a, 0)
	}, want: "invalid access to map value", insn: 38, kind: KindMemAccess},
	// A second path reaches the loop with the counter at 1, as a stored
	// state from the first path's iterations has it, but with both
	// iterations still ahead: the second one writes past the value.
	{name: "path with more iterations ahead", prog: func(a *ebpf.Assembler) {
		lookupValue(a)
		a.Emit(ebpf.CallImm(hKtime))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "one")
		a.Jump(ebpf.JA(0), "loop")
		a.Label("one")
		a.Emit(ebpf.StDW(r10, -16, 1))
		a.Label("loop")
		a.Emit(ebpf.Mov64Imm(r1, 2))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -24), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		indexStep(a, 14)
	}, want: "invalid access to map value", insn: 27, kind: KindMemAccess},
	// Nothing relies on the counter, so it does not keep the iterations apart.
	{name: "counter that nothing relies on", prog: unendingLoop(), opts: []Option{WithComplexityLimit(5000)}},
	// Here the counter goes into the offset of a pointer, which does.
	{name: "iterations that do not converge", prog: unendingLoop(ebpf.And64Imm(r1, 7), ebpf.LdMapValue(r3, 5, 0),
		ebpf.Add64Reg(r3, r1), ebpf.LdxB(r3, r3, 0)), opts: []Option{WithComplexityLimit(5000)}, want: "not implemented"},
	{name: "value of the iteration before as an offset", prog: carryingLoop(ebpf.LdxDW, ebpf.StxDW, false),
		want: "unbounded", insn: 12, kind: KindPointerArith},
	{name: "word of the iteration before as an offset", prog: carryingLoop(ebpf.LdxW, ebpf.StxW, false),
		want: "unbounded", insn: 13, kind: KindMemAccess},
	{name: "byte of the iteration before as an offset", prog: carryingLoop(ebpf.LdxB, ebpf.StxB, false),
		want: "invalid access to map value", insn: 13, kind: KindMemAccess},
	{name: "value of the iteration before after a check", prog: carryingLoop(ebpf.LdxDW, ebpf.StxDW, true)},
	{name: "byte of the iteration before after a check", prog: carryingLoop(ebpf.LdxB, ebpf.StxB, true)},
	// The first path past the loop does not use the value at fp-16, so the code
	// after the loop finds it unknown once an iteration has changed it.
	{name: "value that a callback sets, behind a flag", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.LdxDW(r7, r10, -8))
		a.Jump(ebpf.JneImm(r7, 1, 0), "end")
		a.Emit(ebpf.LdxDW(r7, r10, -16), ebpf.LdMapValue(r1, 5, 0), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r0, r1, 0))
		a.Label("end")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.StDW(r2, 0, 5), ebpf.StDW(r2, 8, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "unbounded", insn: 14, kind: KindPointerArith},
	{name: "callback on 6.1", prog: withCallback(1, ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
		opts: onSixOne},
	// Linux 6.1 walks the callback once, also for a loop count of 0.
	{name: "bad callback of no iterations", prog: withCallback(0, ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r3, r3, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())},
	{name: "bad callback of no iterations on 6.1", prog: withCallback(0, ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r3, r3, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
		opts: onSixOne, want: "R3 invalid mem access 'scalar'", insn: 12, kind: KindMemAccess},
	{name: "callback returns 2 on 6.1", prog: withCallback(1, ebpf.Mov64Imm(r0, 2), ebpf.Exit()),
		opts: onSixOne, want: "At callback return the register R0", insn: 12, kind: KindReturn},
	// It accepts these two, which fail without an iteration and in the second
	// one.
	{name: "unsafe without an iteration on 6.1", prog: unsafeBeforeCallback, opts: onSixOne, want: "not implemented"},
	{name: "one iteration too many on 6.1", prog: indexedLoop(17), opts: onSixOne, want: "not implemented"},
	{name: "iterations bounded by the loop count on 6.1", prog: indexedLoop(16), opts: onSixOne},
	{name: "bad load after the loop on 6.1", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r0, r3, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: onSixOne, want: "not implemented"},
	{name: "pointer as the loop count on 6.1", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: onSixOne, want: "not implemented"},
}

var onSixOne = []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 1})}

// unsafeBeforeCallback loads through 0 after a loop whose callback did not
// run.
func unsafeBeforeCallback(a *ebpf.Assembler) {
	a.Emit(ebpf.StDW(r10, -16, 0), ebpf.Mov64Imm(r1, 1))
	a.LdFunc(r2, "cb")
	a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop), ebpf.LdxDW(r1, r10, -16))
	a.Jump(ebpf.JneImm(r1, 0, 0), "end")
	a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r3, r3, 0))
	a.Label("end")
	a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	a.Label("cb")
	a.Emit(ebpf.StDW(r2, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

// unendingLoop counts in the callback context for a number of iterations that
// is not known, and runs use with the counter in R1.
func unendingLoop(use ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.CallImm(hKtime), ebpf.Mov64Reg(r1, r0))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.LdxDW(r1, r2, 0), ebpf.Mov64Reg(r0, r1), ebpf.Add64Imm(r0, 1), ebpf.StxDW(r2, r0, 0))
		a.Emit(use...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// carryingLoop has a callback that moves the value at fp-8 to fp-16 and writes
// a value up to 7 at fp-8. After the loop the value at fp-16 is the offset of a
// read from a map value, behind a check of that value if checked is set.
func carryingLoop(load, store func(dst, src ebpf.Register, off int16) ebpf.Instruction, checked bool) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 4))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			load(r7, r10, -16))
		if checked {
			a.Jump(ebpf.JgtImm(r7, 7, 0), "end")
		}
		a.Emit(ebpf.LdMapValue(r1, 5, 0), ebpf.Add64Reg(r1, r7), ebpf.LdxB(r0, r1, 0))
		a.Label("end")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		a.Emit(ebpf.Mov64Reg(r6, r2), load(r7, r6, 8), store(r6, r7, 0), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 7),
			store(r6, r0, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// lookupValue looks up key 0 of the array, returns when it is absent and
// otherwise stores the value pointer at fp-24 and a zero counter at fp-16.
func lookupValue(a *ebpf.Assembler) {
	a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
		ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		ebpf.StxDW(r10, r0, -24), ebpf.StDW(r10, -16, 0))
}

// indexStep is a callback body that writes the byte off past the counter
// into the map value and counts up; R2 points to the value pointer, then
// the counter.
func indexStep(a *ebpf.Assembler, off int16) {
	a.Emit(ebpf.LdxDW(r1, r2, 0), ebpf.LdxDW(r3, r2, 8), ebpf.Add64Reg(r1, r3), ebpf.StB(r1, off, 1),
		ebpf.Add64Imm(r3, 1), ebpf.StxDW(r2, r3, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

// indexedLoop stores a map value pointer and a counter in the callback
// context and runs n iterations that each write the byte the counter
// indexes and count up.
func indexedLoop(n int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		lookupValue(a)
		a.Emit(ebpf.Mov64Imm(r1, n))
		a.LdFunc(r2, "cb")
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -24), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("cb")
		indexStep(a, 0)
	}
}

func TestCallbacks(t *testing.T) { runWalkCases(t, callbackCases) }

// TestFunctionAddressNeedsFuncInfo checks that taking the address of a
// function is refused in a program without func_info, unless it is never
// reached.
func TestFunctionAddressNeedsFuncInfo(t *testing.T) {
	for name, prog := range map[string]func(a *ebpf.Assembler){
		"missing btf func_info": withCallback(1, ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
		"": func(a *ebpf.Assembler) {
			skipped(func(a *ebpf.Assembler) { a.LdFunc(r8, "cb") })(a)
			exit0(a)
			a.Label("cb")
			exit0(a)
		},
	} {
		_, err := Verify(&Program{Instructions: build(t, prog), Type: progs.TypeSchedCLS, Maps: testMaps(), GPL: true})
		if name == "" && err != nil || name != "" && (err == nil || !strings.Contains(err.Error(), name)) {
			t.Errorf("got %v, want %q", err, name)
		}
	}
}
