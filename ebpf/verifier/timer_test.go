package verifier

import (
	"errors"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The maps of the timer tests, after testMaps: an array and a hash map whose
// 40-byte values hold a timer at offset 8, and an array whose inner maps do.
const (
	timerMap   = 6
	timerHash  = 7
	timerInner = 8
)

func timerMaps() []MapSpec {
	spec := MapSpec{Name: "timers", Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, HasTimer: true, TimerOff: 8}
	hash := spec
	hash.Type = maps.TypeHash
	return append(testMaps(), spec, hash,
		MapSpec{Name: "outer", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: &hash})
}

// onTimer calls helper id on the timer at off of the array's value.
func onTimer(id int32, off uint32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, off))
		switch id {
		case ebpf.HelperTimerInit:
			a.Emit(ebpf.LdMapFD(r2, timerMap), ebpf.Mov64Imm(r3, 1))
		case ebpf.HelperTimerSetCallback:
			a.LdFunc(r2, "cb")
		case ebpf.HelperTimerStart:
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0))
		}
		a.Emit(ebpf.CallImm(id))
	}
}

// withTimer returns a program that sets a callback with the given body, and
// returns 0.
func withTimer(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		onTimer(ebpf.HelperTimerSetCallback, 8)(a)
		exit0(a)
		a.Label("cb")
		a.Emit(body...)
	}
}

// ret0 is body and a return of 0.
func ret0(body ...ebpf.Instruction) []ebpf.Instruction {
	return append(slices.Clone(body), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

// useTimer runs parts and returns 0.
func useTimer(parts ...func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		for _, p := range parts {
			p(a)
		}
		exit0(a)
	}
}

// timerCases are programs whose verdicts TestOracleTimer of the harness has
// from the kernels.
var timerCases = []walkCase{
	{name: "init", prog: useTimer(onTimer(ebpf.HelperTimerInit, 8))},
	{name: "start", prog: useTimer(onTimer(ebpf.HelperTimerStart, 8))},
	{name: "cancel", prog: useTimer(onTimer(ebpf.HelperTimerCancel, 8))},
	{name: "wrong offset", prog: useTimer(onTimer(ebpf.HelperTimerStart, 0)),
		want: "off 0 doesn't point to 'struct bpf_timer' that is at 8", insn: 4, kind: KindHelper},
	{name: "variable offset", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 8), ebpf.LdMapValue(r1, timerMap, 0), ebpf.Add64Reg(r1, r0), ebpf.CallImm(ebpf.HelperTimerCancel))
		exit0(a)
	}, want: "R1 doesn't have constant offset", insn: 5, kind: KindHelper},
	{name: "map of another timer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 8), ebpf.LdMapFD(r2, timerHash), ebpf.Mov64Imm(r3, 1), ebpf.CallImm(ebpf.HelperTimerInit))
		exit0(a)
	}, want: "doesn't match map pointer in R2", insn: 5, kind: KindHelper},
	{name: "flags not set", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 8), ebpf.LdMapFD(r2, timerMap), ebpf.CallImm(ebpf.HelperTimerInit))
		exit0(a)
	}, want: "R3 !read_ok", insn: 4, kind: KindUninit},
	{name: "load of the timer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 0), ebpf.LdxDW(r0, r1, 16), ebpf.Exit())
	}, want: "bpf_timer cannot be accessed directly", insn: 2, kind: KindMemAccess},
	{name: "load across the start of the timer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 0), ebpf.LdxDW(r0, r1, 1), ebpf.Exit())
	}, want: "bpf_timer cannot be accessed directly", insn: 2, kind: KindMemAccess},
	{name: "loads beside the timer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 0), ebpf.LdxDW(r0, r1, 0), ebpf.LdxDW(r0, r1, 24))
		exit0(a)
	}},
	{name: "load of the timer before the type existed", opts: onKernel(5, 10), prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, timerMap, 0), ebpf.LdxDW(r0, r1, 16))
		exit0(a)
	}},
	{name: "timer of an inner map", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, timerInner))
		exit0(a)
	}, want: "not implemented"},
	{name: "kprobe on 6.19", typ: progs.TypeKprobe, opts: onKernel(6, 19), prog: useTimer(onTimer(ebpf.HelperTimerStart, 8)),
		want: "tracing progs cannot use bpf_timer yet", insn: 0, kind: KindOther},
	{name: "kprobe on 7.0", typ: progs.TypeKprobe, opts: onKernel(7, 0), prog: useTimer(onTimer(ebpf.HelperTimerStart, 8))},
	{name: "sk_lookup", typ: progs.TypeSKLookup, prog: useTimer(onTimer(ebpf.HelperTimerStart, 8))},

	// The callback gets the map, the key and the value, and nothing else.
	{name: "callback", prog: withTimer(ret0(ebpf.LdxW(r4, r2, 0), ebpf.LdxDW(r5, r3, 32), ebpf.StxDW(r3, r4, 24))...)},
	{name: "callback uses the map", prog: withTimer(ret0(ebpf.CallImm(hMapLookup))...)},
	{name: "callback reads past the key", prog: withTimer(ret0(ebpf.LdxW(r4, r2, 4))...),
		want: "invalid access to map key", insn: 7, kind: KindMemAccess},
	{name: "callback writes the key", prog: withTimer(ret0(ebpf.StW(r2, 0, 1))...), want: "R2", insn: 7, kind: KindMemAccess},
	{name: "callback reads past the value", prog: withTimer(ret0(ebpf.LdxDW(r4, r3, 40))...),
		want: "invalid access to map value", insn: 7, kind: KindMemAccess},
	{name: "callback reads its timer", prog: withTimer(ret0(ebpf.LdxDW(r4, r3, 8))...),
		want: "bpf_timer cannot be accessed directly", insn: 7, kind: KindMemAccess},
	{name: "callback reads R4", prog: withTimer(ret0(ebpf.Mov64Reg(r5, r4))...), want: "R4 !read_ok", insn: 7, kind: KindUninit},
	{name: "callback reads R6", prog: withTimer(ret0(ebpf.Mov64Reg(r5, r6))...), want: "R6 !read_ok", insn: 7, kind: KindUninit},
	{name: "callback returns 1", prog: withTimer(ebpf.Mov64Imm(r0, 1), ebpf.Exit()),
		want: "At async callback return the register R0 has smin=1 smax=1", insn: 8, kind: KindReturn},
	{name: "callback returns 0 or 1", prog: withTimer(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 1), ebpf.Exit()),
		want: "At async callback return the register R0 has smin=0 smax=1", insn: 9, kind: KindReturn},
	{name: "callback returns a pointer", prog: withTimer(ebpf.Mov64Reg(r0, r3), ebpf.Exit()),
		want: "At async callback return the register R0 is not a known value", insn: 8, kind: KindReturn},
	{name: "callback returns nothing", prog: withTimer(ebpf.Exit()), want: "R0 !read_ok", insn: 7, kind: KindUninit},
	{name: "callback sets itself again", prog: func(a *ebpf.Assembler) {
		onTimer(ebpf.HelperTimerSetCallback, 8)(a)
		exit0(a)
		a.Label("cb")
		onTimer(ebpf.HelperTimerSetCallback, 8)(a)
		exit0(a)
	}},
	{name: "callback set by a bad callback", prog: func(a *ebpf.Assembler) {
		onTimer(ebpf.HelperTimerSetCallback, 8)(a)
		exit0(a)
		a.Label("cb")
		a.Emit(ebpf.LdMapValue(r1, timerMap, 8))
		a.LdFunc(r2, "next")
		a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		exit0(a)
		a.Label("next")
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "At async callback return", insn: 15, kind: KindReturn},

	// A callback has a stack of its own.
	{name: "full stacks in the program and the callback", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -512, 0))
		withTimer(ret0(ebpf.StDW(r10, -512, 0))...)(a)
	}},
	{name: "callback calls too deep", opts: onKernel(7, 3), prog: timerDeep, want: "combined stack size of 2 calls", insn: 8, kind: KindLimit},
	{name: "callback calls too deep on 5.15", opts: onKernel(5, 15), prog: timerDeep, want: "not implemented"},
}

// timerDeep has a callback that uses 256 bytes of stack and calls a function
// that uses 400.
func timerDeep(a *ebpf.Assembler) {
	onTimer(ebpf.HelperTimerSetCallback, 8)(a)
	exit0(a)
	a.Label("cb")
	a.Emit(ebpf.StDW(r10, -256, 0))
	a.Call("f")
	exit0(a)
	a.Label("f")
	a.Emit(ebpf.StDW(r10, -400, 0))
	exit0(a)
}

func TestTimer(t *testing.T) {
	for _, c := range timerCases {
		t.Run(c.name, func(t *testing.T) {
			typ := c.typ
			if typ == progs.TypeUnspec {
				typ = progs.TypeSchedCLS
			}
			checkWalk(t, c, callbackFuncs(&Program{Instructions: build(t, c.prog), Type: typ, Maps: timerMaps(), GPL: true}))
		})
	}
}

// TestTimerSleeps checks which helpers that sleep a timer callback of a
// syscall program may call.
func TestTimerSleeps(t *testing.T) {
	for _, tc := range []struct {
		major, minor uint16
		copied       string
		closed       string
	}{
		{5, 15, "ok", "ok"}, {6, 12, "ok", "ok"}, {6, 15, "open", "open"}, {6, 18, "refused", "refused"},
		{6, 19, "refused", "ok"}, {7, 1, "refused", "ok"}, {7, 2, "refused", "refused"},
	} {
		verdict := func(body ...ebpf.Instruction) string {
			p := callbackFuncs(&Program{Instructions: build(t, withTimer(ret0(body...)...)), Type: progs.TypeSyscall, Flags: FlagSleepable, Maps: timerMaps(), GPL: true})
			_, err := Verify(p, onKernel(tc.major, tc.minor)...)
			switch {
			case err == nil:
				return "ok"
			case errors.Is(err, ErrNotImplemented):
				return "open"
			}
			return "refused"
		}
		if got := verdict(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperCopyFromUser)); got != tc.copied {
			t.Errorf("copy_from_user on %d.%d: %s, want %s", tc.major, tc.minor, got, tc.copied)
		}
		if got := verdict(ebpf.Mov64Imm(r1, 0), ebpf.CallImm(168)); got != tc.closed {
			t.Errorf("sys_close on %d.%d: %s, want %s", tc.major, tc.minor, got, tc.closed)
		}
	}
}

// TestTimerSetOften checks that a callback set so often that the kernel, which
// walks it each time, may reach a limit is left unjudged.
func TestTimerSetOften(t *testing.T) {
	prog := func(n int32) []ebpf.Instruction {
		return build(t, func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r6, 0))
			a.Label("again")
			onTimer(ebpf.HelperTimerSetCallback, 8)(a)
			a.Emit(ebpf.Add64Imm(r6, 1))
			a.Jump(ebpf.JltImm(r6, n, 0), "again")
			exit0(a)
			a.Label("cb")
			exit0(a)
		})
	}
	verify := func(n int32) error {
		_, err := Verify(callbackFuncs(&Program{Instructions: prog(n), Type: progs.TypeSchedCLS, Maps: timerMaps(), GPL: true}))
		return err
	}
	if err := verify(100); err != nil {
		t.Errorf("set 100 times: %v", err)
	}
	if err := verify(maxJmpSeq); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("set %d times: %v, want ErrNotImplemented", maxJmpSeq, err)
	}
}

// TestTimerZeroSize passes a helper no bytes of a timer, and of the key that a
// callback gets.
func TestTimerZeroSize(t *testing.T) {
	for off, ok := range map[int32]bool{8: true, 9: false, 23: false, 24: true} {
		insns := []ebpf.Instruction{ebpf.LdMapValue(r1, timerMap, 0), ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0),
			ebpf.CallImm(ebpf.HelperProbeReadKernel), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
		_, err := Verify(callbackFuncs(&Program{Instructions: insns, Type: progs.TypeSchedCLS, Maps: timerMaps(), GPL: true}))
		if (err == nil) != ok {
			t.Errorf("offset %d: %v, want accepted=%v", off, err, ok)
		}
	}
	// A key has no room for zero bytes either.
	for n, ok := range map[int32]bool{0: false, 4: true} {
		prog := withTimer(ret0(ebpf.Mov64Reg(r3, r2), ebpf.Mov64Imm(r4, n), ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r5, 0),
			ebpf.CallImm(ebpf.HelperCsumDiff))...)
		_, err := Verify(callbackFuncs(&Program{Instructions: build(t, prog), Type: progs.TypeSchedCLS, Maps: timerMaps(), GPL: true}))
		if (err == nil) != ok {
			t.Errorf("%d bytes of a map key: %v, want accepted=%v", n, err, ok)
		}
	}
}
