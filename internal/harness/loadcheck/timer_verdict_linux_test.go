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
	"github.com/tehmaze/bpf/kernel"
)

// The maps of the timer programs. The values of the first three are 40 bytes
// with a struct bpf_timer at timerOff.
const (
	timerArray = iota
	timerHash
	timerOther
	timerPlain
	timerRing
	timerProgs
	timerLocked
)

const timerOff = 8

// asm emits instructions.
type asm func(a *ebpf.Assembler)

// emit returns an asm of fixed instructions.
func emit(insns ...ebpf.Instruction) asm {
	return func(a *ebpf.Assembler) { a.Emit(insns...) }
}

// seq runs parts in order.
func seq(parts ...asm) asm {
	return func(a *ebpf.Assembler) {
		for _, p := range parts {
			p(a)
		}
	}
}

// timerSub is a subprogram of a timer program.
type timerSub struct {
	name   string
	global bool

	// body must end the function itself.
	body asm
}

// timerCase is a program that uses timers.
type timerCase struct {
	name  string
	typ   progs.Type
	attr  progs.AttachType
	flags uint32

	// main runs with the context in R6 and the value of timerArray in R7. A
	// jump to "out" ends it.
	main asm
	subs []timerSub

	// locked adds timerLocked, whose value also has a spin lock.
	locked bool

	// stricter allows the verifier to refuse the program where the kernel
	// takes it.
	stricter bool
}

func checkTimer(t *testing.T, k bpf.KernelVersion, rel string, c timerCase) {
	t.Helper()
	b := btfBase()
	u64 := b.add("u64", kernel.BTFInt, false, 0, 8, 64)
	tm := b.add("bpf_timer", kernel.BTFStruct, false, 2, 16, b.name("a"), u64, 0, b.name("b"), u64, 64)
	val := b.add("tmval", kernel.BTFStruct, false, 4, 40, b.name("w"), u64, 0, b.name("t"), tm, timerOff*8, b.name("x"), u64, 24*8, b.name("y"), u64, 32*8)
	lock := b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, b.name("val"), 1, 0)
	locked := b.add("tmlocked", kernel.BTFStruct, false, 5, 40, b.name("l"), lock, 0, b.name("p"), 1, 32, b.name("t"), tm, timerOff*8,
		b.name("x"), u64, 24*8, b.name("y"), u64, 32*8)
	void := b.add("", kernel.BTFPtr, false, 0, 0)
	mainID := b.add("main", kernel.BTFFunc, false, 1, b.add("", kernel.BTFFuncProto, false, 0, 1))
	info := []FuncInfo{{TypeID: mainID}}

	var a ebpf.Assembler
	a.Emit(ebpf.Mov64Reg(cR6, cR1), ebpf.LdMapValue(cR7, timerArray, 0))
	c.main(&a)
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	starts := []int{}
	for _, s := range c.subs {
		starts = append(starts, a.Len())
		a.Label(s.name)
		s.body(&a)
	}
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range c.subs {
		slot := 0
		for _, in := range insns[:starts[i]] {
			slot += in.Slots()
		}
		linkage := uint32(0)
		proto := b.add("", kernel.BTFFuncProto, false, 3, 1, b.name("map"), void, b.name("key"), void, b.name("value"), void)
		if s.global {
			linkage = 1
			proto = b.add("", kernel.BTFFuncProto, false, 1, 1, b.name("n"), 1)
		}
		info = append(info, FuncInfo{InsnOff: uint32(slot), TypeID: b.add(s.name, kernel.BTFFunc, false, linkage, proto)})
	}
	blob := b.bytes()
	ms := []MapSpec{
		{Name: "tm", Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "tmhash", Type: maps.TypeHash, KeySize: 4, ValueSize: 40, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "tmother", Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "plain", Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Name: "jmp", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 1},
	}
	if c.locked {
		// Tracing programs and socket filters may not load it, so it is
		// there for the cases that use it only.
		ms = append(ms, MapSpec{Name: "locked", Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, BTFKey: 1, BTFValue: locked})
	}
	p, res, err := LoadProgram(ProgramSpec{Type: c.typ, AttachType: uint32(c.attr), Flags: c.flags, License: "GPL", Instructions: insns, Maps: ms, BTF: blob, FuncInfo: info}, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = tailLog(res.Log, 2)
		if res.Log == "" {
			why = fmt.Sprintf("no log, %v", res.Errno)
		}
	}
	spec, err := btf.Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	vp := &verifier.Program{Instructions: insns, Type: c.typ, AttachType: c.attr, GPL: true, BTF: spec}
	if c.flags&bpfFSleepable != 0 {
		vp.Flags = verifier.FlagSleepable
	}
	for _, f := range info {
		vp.FuncInfo = append(vp.FuncInfo, btf.FuncInfo{InsnOff: f.InsnOff, TypeID: f.TypeID})
	}
	for _, m := range ms {
		vp.Maps = append(vp.Maps, verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, HasTimer: m.BTFValue != 0, TimerOff: timerOff,
			HasSpinLock: m.BTFValue == locked})
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k))
	verdict := "agreed"
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case accepts && err != nil && c.stricter:
		verdict = "stricter"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%v %s: the kernel accepts=%v, the verifier says %v", c.typ, c.name, accepts, errOrOK(err))
	}
	t.Logf("CILH timer %s [%v; %s] accepts=%v, %s: %v; %s", rel, c.typ, c.name, accepts, verdict, errOrOK(err), why)
}

func runTimers(t *testing.T, cases []timerCase) {
	t.Helper()
	tmNeedKernel(t)
	runTimersFrom(t, 15, cases)
}

// runTimersFrom runs the cases on Linux 5.minor and later.
func runTimersFrom(t *testing.T, minor uint16, cases []timerCase) {
	t.Helper()
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: minor}) {
		t.Skipf("needs Linux 5.%d, this is %v", minor, k)
	}
	for _, c := range cases {
		if c.typ == 0 {
			c.typ = progs.TypeSchedCLS
		}
		checkTimer(t, k, rel, c)
	}
}

// timerCall calls helper id with arg in R1.
func timerCall(arg asm, id int32) asm {
	return func(a *ebpf.Assembler) {
		arg(a)
		switch id {
		case ebpf.HelperTimerInit:
			a.Emit(ebpf.LdMapFD(cR2, timerArray), ebpf.Mov64Imm(cR3, 1))
		case ebpf.HelperTimerSetCallback:
			a.LdFunc(cR2, "cb")
		case ebpf.HelperTimerStart:
			a.Emit(ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 0))
		}
		a.Emit(ebpf.CallImm(id))
	}
}

// theTimer puts the address of the timer into R1.
var theTimer = emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, timerOff))

// setCallback sets "cb" as the callback of the timer.
var setCallback = timerCall(theTimer, ebpf.HelperTimerSetCallback)

// retZero is a callback that does nothing.
var retZero = []timerSub{{name: "cb", body: emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())}}

// timerLookup looks element 0 of a map up.
func timerLookup(m int32) asm {
	return emit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
}

// jumpOut leaves the program when R0 is null.
func jumpOut(a *ebpf.Assembler) { a.Jump(ebpf.JeqImm(cR0, 0, 0), "out") }

// TestOracleTimerField reads and writes around the timer in a map value.
func TestOracleTimerField(t *testing.T) {
	var cases []timerCase
	add := func(name string, main asm) { cases = append(cases, timerCase{name: name, main: main}) }
	for _, off := range []int16{0, 1, 4, 6, 7, 8, 9, 12, 16, 20, 22, 23, 24, 25, 32} {
		for size, in := range map[int][3]ebpf.Instruction{
			1: {ebpf.LdxB(cR2, cR7, off), ebpf.StB(cR7, off, 0), ebpf.StxB(cR7, cR10, off)},
			2: {ebpf.LdxH(cR2, cR7, off), ebpf.StH(cR7, off, 0), ebpf.StxH(cR7, cR10, off)},
			4: {ebpf.LdxW(cR2, cR7, off), ebpf.StW(cR7, off, 0), ebpf.StxW(cR7, cR10, off)},
			8: {ebpf.LdxDW(cR2, cR7, off), ebpf.StDW(cR7, off, 0), ebpf.StxDW(cR7, cR10, off)},
		} {
			add(fmt.Sprintf("load of %d at %d", size, off), emit(in[0]))
			add(fmt.Sprintf("store of %d at %d", size, off), emit(in[1]))
			add(fmt.Sprintf("store of a pointer, %d at %d", size, off), emit(in[2]))
		}
		add(fmt.Sprintf("atomic add at %d", off), emit(ebpf.Mov64Imm(cR2, 1), ebpf.AtomicAdd64(cR7, cR2, off)))
		for _, size := range []int32{1, 4, 8} {
			add(fmt.Sprintf("helper writes %d at %d", size, off), emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, int32(off)), ebpf.Mov64Imm(cR2, size),
				ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))
			add(fmt.Sprintf("helper reads %d at %d", size, off), emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Reg(cR2, cR7), ebpf.Add64Imm(cR2, int32(off)), ebpf.Mov64Imm(cR3, size),
				ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperRingbufOutput)))
		}
		for _, mask := range []int32{1, 7, 8, 15, 16} {
			add(fmt.Sprintf("load of 1 at %d and up to %#x", off, mask), emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, mask),
				ebpf.Add64Reg(cR7, cR0), ebpf.LdxB(cR2, cR7, off)))
		}
	}
	add("zero bytes at the timer", emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, 12), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))
	add("the map in the program, nothing else", emit())
	for m, name := range map[int32]string{timerArray: "array", timerHash: "hash", timerPlain: "plain array"} {
		key := emit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
		add(name+" updated from a value with a timer", seq(key, emit(ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))))
		add(name+" updated from the stack", seq(emit(ebpf.StDW(cR10, -48, 0), ebpf.StDW(cR10, -40, 0), ebpf.StDW(cR10, -32, 0), ebpf.StDW(cR10, -24, 0), ebpf.StDW(cR10, -16, 0)),
			key, emit(ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -48), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))))
		for _, off := range []int32{0, 4, 6, 8, 20, 24} {
			add(fmt.Sprintf("%s looked up with the key at %d of a value with a timer", name, off), emit(ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR7), ebpf.Add64Imm(cR2, off), ebpf.CallImm(ebpf.HelperMapLookupElem)))
		}
	}
	add("an element deleted", emit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, timerHash), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapDeleteElem)))
	// Linux 5.10 does not know the type and takes its bytes for data.
	runTimersFrom(t, 10, cases)
}

// TestOracleTimerArg passes good and bad arguments to the timer helpers.
func TestOracleTimerArg(t *testing.T) {
	type arg struct {
		name string
		set  asm
	}
	at := func(off int32) asm { return emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, off)) }
	args := []arg{
		{"a variable offset", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 8), ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Reg(cR1, cR0))},
		{"zero", emit(ebpf.Mov64Imm(cR1, 0))},
		{"a number", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR0))},
		{"the stack", emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))},
		{"the context", emit(ebpf.Mov64Reg(cR1, cR6))},
		{"the map", emit(ebpf.LdMapFD(cR1, timerArray))},
		{"nothing", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))},
		{"a lookup, not checked", seq(timerLookup(timerHash), emit(ebpf.Mov64Reg(cR1, cR0)))},
		{"a lookup in the array", seq(timerLookup(timerArray), jumpOut, emit(ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, timerOff)))},
		{"a lookup in the hash", seq(timerLookup(timerHash), jumpOut, emit(ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, timerOff)))},
		{"the timer of another array", emit(ebpf.LdMapValue(cR1, timerOther, timerOff))},
		{"a map without a timer", emit(ebpf.LdMapValue(cR1, timerPlain, timerOff))},
		{"ring buffer memory", seq(emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve)), jumpOut, emit(ebpf.Mov64Reg(cR1, cR0)))},
	}
	for _, off := range []int32{0, 4, 7, 8, 9, 16, 24, 40, -8} {
		args = append(args, arg{fmt.Sprintf("offset %d", off), at(off)})
	}
	var cases []timerCase
	add := func(name string, main asm) { cases = append(cases, timerCase{name: name, main: main, subs: retZero}) }
	for id, name := range map[int32]string{ebpf.HelperTimerInit: "init", ebpf.HelperTimerSetCallback: "set_callback", ebpf.HelperTimerStart: "start", ebpf.HelperTimerCancel: "cancel"} {
		for _, a := range args {
			add(name+" with "+a.name, seq(timerCall(a.set, id), func(a *ebpf.Assembler) {
				if id != ebpf.HelperTimerSetCallback {
					setCallback(a)
				}
			}))
		}
		add(name+" gives a number", seq(timerCall(theTimer, id), emit(ebpf.Mov64Reg(cR8, cR0)), setCallback, emit(ebpf.Add64Imm(cR8, 1), ebpf.StxDW(cR7, cR8, 0))))
		add(name+" does not give a bounded number", seq(timerCall(theTimer, id), emit(ebpf.Mov64Reg(cR8, cR0)), setCallback, emit(ebpf.JsleImm(cR8, 0, 1), ebpf.LdxDW(cR2, cR9, 0))))
		add(name+" clobbers R2", seq(timerCall(theTimer, id), emit(ebpf.Mov64Reg(cR8, cR2)), setCallback))
	}
	for _, m := range []struct {
		name string
		set  asm
	}{
		{"the hash", emit(ebpf.LdMapFD(cR2, timerHash))},
		{"another array", emit(ebpf.LdMapFD(cR2, timerOther))},
		{"a map without a timer", emit(ebpf.LdMapFD(cR2, timerPlain))},
		{"zero", emit(ebpf.Mov64Imm(cR2, 0))},
		{"a map value", emit(ebpf.Mov64Reg(cR2, cR7))},
	} {
		add("init with "+m.name+" as the map", seq(theTimer, m.set, emit(ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTimerInit)), setCallback))
	}
	for _, r3 := range []struct {
		name string
		set  asm
	}{
		{"any number", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR3, cR0))},
		{"a pointer", emit(ebpf.Mov64Reg(cR3, cR10))},
		{"nothing", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))},
	} {
		add("init with "+r3.name+" as the flags", seq(r3.set, theTimer, emit(ebpf.LdMapFD(cR2, timerArray), ebpf.CallImm(ebpf.HelperTimerInit)), setCallback))
		add("start with "+r3.name+" as the flags", seq(r3.set, theTimer, emit(ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperTimerStart)), setCallback))
		add("start with "+r3.name+" as the time", seq(r3.set, theTimer, func(a *ebpf.Assembler) {
			if r3.name != "nothing" {
				a.Emit(ebpf.Mov64Reg(cR2, cR3))
			}
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTimerStart))
		}, setCallback))
	}
	for _, f := range []struct {
		name string
		set  asm
	}{
		{"zero", emit(ebpf.Mov64Imm(cR2, 0))},
		{"a number", emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR2, cR0))},
		{"the context", emit(ebpf.Mov64Reg(cR2, cR6))},
		{"the stack", emit(ebpf.Mov64Reg(cR2, cR10))},
		{"the map", emit(ebpf.LdMapFD(cR2, timerArray))},
	} {
		add("set_callback with "+f.name+" as the callback", seq(f.set, theTimer, emit(ebpf.CallImm(ebpf.HelperTimerSetCallback)), setCallback))
	}
	cases = append(cases, timerCase{name: "set_callback with a global function", main: setCallback, subs: []timerSub{{name: "cb", global: true, body: retZero[0].body}}})
	// References held across the helpers.
	reserve := seq(emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve)), jumpOut, emit(ebpf.Mov64Reg(cR8, cR0)))
	discard := emit(ebpf.Mov64Reg(cR1, cR8), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
	add("set_callback with a reference held", seq(reserve, setCallback, discard))
	add("set_callback with a reference leaked", seq(reserve, setCallback))
	add("start with a reference held", seq(setCallback, reserve, timerCall(theTimer, ebpf.HelperTimerStart), discard))
	runTimers(t, cases)
}

// deep uses n bytes of stack.
func deep(n int16) asm { return emit(ebpf.StDW(cR10, -n, 0)) }

// TestOracleTimerCallback runs many callbacks.
func TestOracleTimerCallback(t *testing.T) {
	ret := emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	var cases []timerCase
	// add adds a program that sets a callback with body and then returns 0.
	add := func(name string, body asm, subs ...timerSub) {
		cases = append(cases, timerCase{name: name, main: setCallback, subs: append([]timerSub{{name: "cb", body: body}}, subs...)})
	}
	for name, r0 := range map[string]asm{
		"0": emit(ebpf.Mov64Imm(cR0, 0)), "1": emit(ebpf.Mov64Imm(cR0, 1)), "-1": emit(ebpf.Mov64Imm(cR0, -1)),
		"any number": emit(ebpf.CallImm(ebpf.HelperKtimeGetNS)), "0 or 1": emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 1)),
		"a pointer": emit(ebpf.Mov64Reg(cR0, cR10)), "the value": emit(ebpf.Mov64Reg(cR0, cR3)), "nothing": emit(),
		"a number that is 0": emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.JeqImm(cR0, 0, 1), ebpf.Mov64Imm(cR0, 0)),
		"1<<32":              emit(ebpf.Mov64Imm(cR0, 1), ebpf.Lsh64Imm(cR0, 32)),
	} {
		add("returns "+name, seq(r0, emit(ebpf.Exit())))
	}
	for name, use := range map[string]asm{
		"reads R1":                   emit(ebpf.Mov64Reg(cR8, cR1)),
		"reads R4":                   emit(ebpf.Mov64Reg(cR8, cR4)),
		"reads R5":                   emit(ebpf.Mov64Reg(cR8, cR5)),
		"reads R0":                   emit(ebpf.Mov64Reg(cR8, cR0)),
		"reads R6":                   emit(ebpf.Mov64Reg(cR8, cR6)),
		"reads its stack":            emit(ebpf.LdxDW(cR8, cR10, -8)),
		"reads the key":              emit(ebpf.LdxW(cR8, cR2, 0)),
		"reads past the key":         emit(ebpf.LdxDW(cR8, cR2, 0)),
		"reads after the key":        emit(ebpf.LdxW(cR8, cR2, 4)),
		"writes the key":             emit(ebpf.StW(cR2, 0, 1)),
		"checks the key":             emit(ebpf.JeqImm(cR2, 0, 1), ebpf.LdxW(cR8, cR2, 0)),
		"reads the value":            emit(ebpf.LdxDW(cR8, cR3, 0)),
		"writes the value":           emit(ebpf.StDW(cR3, 32, 1)),
		"reads past the value":       emit(ebpf.LdxDW(cR8, cR3, 40)),
		"reads the timer":            emit(ebpf.LdxDW(cR8, cR3, timerOff)),
		"checks the value":           emit(ebpf.JeqImm(cR3, 0, 1), ebpf.LdxW(cR8, cR3, 0)),
		"reads the map":              emit(ebpf.LdxW(cR8, cR1, 0)),
		"looks up in the map":        emit(ebpf.CallImm(ebpf.HelperMapLookupElem)),
		"looks up in another map":    emit(ebpf.LdMapFD(cR1, timerPlain), ebpf.CallImm(ebpf.HelperMapLookupElem)),
		"deletes the element":        emit(ebpf.CallImm(ebpf.HelperMapDeleteElem)),
		"passes the key as memory":   emit(ebpf.Mov64Reg(cR3, cR2), ebpf.Mov64Imm(cR2, 4), ebpf.Mov64Reg(cR1, cR3), ebpf.CallImm(ebpf.HelperTracePrintk)),
		"copies into the key":        emit(ebpf.Mov64Reg(cR1, cR2), ebpf.Mov64Imm(cR2, 4), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)),
		"updates another map":        emit(ebpf.LdMapFD(cR1, timerPlain), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem)),
		"starts its timer":           emit(ebpf.Mov64Reg(cR1, cR3), ebpf.Add64Imm(cR1, timerOff), ebpf.Mov64Imm(cR2, 1000), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTimerStart)),
		"cancels its timer":          emit(ebpf.Mov64Reg(cR1, cR3), ebpf.Add64Imm(cR1, timerOff), ebpf.CallImm(ebpf.HelperTimerCancel)),
		"inits its timer":            emit(ebpf.Mov64Reg(cR2, cR1), ebpf.Mov64Reg(cR1, cR3), ebpf.Add64Imm(cR1, timerOff), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTimerInit)),
		"inits its timer by the map": emit(ebpf.Mov64Reg(cR1, cR3), ebpf.Add64Imm(cR1, timerOff), ebpf.LdMapFD(cR2, timerArray), ebpf.Mov64Imm(cR3, 1), ebpf.CallImm(ebpf.HelperTimerInit)),
		"sets itself again": func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(cR1, cR3), ebpf.Add64Imm(cR1, timerOff))
			a.LdFunc(cR2, "cb")
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		},
		"sets itself on another map": func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR1, timerOther, timerOff))
			a.LdFunc(cR2, "cb")
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		},
		"tail calls":      emit(ebpf.LdMapFD(cR2, timerProgs), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall)),
		"loops for ever":  emit(ebpf.JA(-1)),
		"leaks a reserve": seq(emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))),
		"reserves": emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve),
			ebpf.JeqImm(cR0, 0, 3), ebpf.Mov64Reg(cR1, cR0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard)),
		"uses 512 bytes": deep(512),
		"uses 520 bytes": deep(520),
	} {
		add(name, seq(use, ret))
	}
	// Other subprograms: stack use, calls of callbacks, and callbacks that set callbacks.
	call := func(fn string) asm { return func(a *ebpf.Assembler) { a.Call(fn) } }
	set := func(fn string) asm {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR1, timerArray, timerOff))
			a.LdFunc(cR2, fn)
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		}
	}
	for _, n := range []int16{128, 256, 264, 512} {
		add(fmt.Sprintf("uses 256 and calls a function that uses %d", n), seq(deep(256), call("f"), ret), timerSub{name: "f", body: seq(deep(n), ret)})
		cases = append(cases, timerCase{name: fmt.Sprintf("the program uses 256 and the callback %d", n), main: seq(deep(256), setCallback), subs: []timerSub{{name: "cb", body: seq(deep(n), ret)}}},
			timerCase{name: fmt.Sprintf("the program uses 512 and the callback %d", n), main: seq(deep(512), setCallback), subs: []timerSub{{name: "cb", body: seq(deep(n), ret)}}},
			timerCase{name: fmt.Sprintf("a function sets the callback, the program uses 256 and the callback %d", n), main: seq(deep(256), call("f")),
				subs: []timerSub{{name: "f", body: seq(deep(128), set("cb"), ret)}, {name: "cb", body: seq(deep(n), ret)}}},
			timerCase{name: fmt.Sprintf("a callback of 512 sets one of %d", n), main: setCallback, subs: []timerSub{{name: "cb", body: seq(deep(512), set("g"), ret)}, {name: "g", body: seq(deep(n), ret)}}})
	}
	cases = append(cases,
		timerCase{name: "two callbacks", main: seq(setCallback, set("g")), subs: append(append([]timerSub{}, retZero...), timerSub{name: "g", body: ret})},
		timerCase{name: "two callbacks, the second returns 1", main: seq(setCallback, set("g")), subs: append(append([]timerSub{}, retZero...), timerSub{name: "g", body: emit(ebpf.Mov64Imm(cR0, 1), ebpf.Exit())})},
		timerCase{name: "two callbacks that set each other", main: setCallback, subs: []timerSub{{name: "cb", body: seq(set("g"), ret)}, {name: "g", body: seq(set("cb"), ret)}}},
		timerCase{name: "a callback that is also called", main: seq(setCallback, emit(ebpf.Mov64Imm(cR1, 0)), call("cb")), subs: retZero},
		// Linux 5.15 and 6.1 take the return of 1 for the return of 0 seen before.
		timerCase{name: "a callback that is also called, returning 1 then", stricter: true, main: seq(setCallback, emit(ebpf.Mov64Imm(cR1, 0)), call("cb")), subs: []timerSub{{name: "cb", body: seq(emit(ebpf.Mov64Imm(cR0, 1), ebpf.JeqImm(cR1, 0, 1), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()))}}},
		timerCase{name: "one callback for two maps, reading the value", main: seq(setCallback, timerLookup(timerHash), jumpOut, emit(ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, timerOff)), func(a *ebpf.Assembler) {
			a.LdFunc(cR2, "cb")
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		}), subs: []timerSub{{name: "cb", body: seq(emit(ebpf.LdxDW(cR8, cR3, 32)), ret)}}},
		timerCase{name: "a bad callback in code that no path reaches", main: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR8, 0), ebpf.JeqImm(cR8, 0, 5))
			setCallback(a)
		}, subs: []timerSub{{name: "cb", body: emit(ebpf.Mov64Imm(cR0, 1), ebpf.Exit())}}},
		timerCase{name: "a function whose address is taken and not used", main: func(a *ebpf.Assembler) { a.LdFunc(cR8, "cb") }, subs: []timerSub{{name: "cb", body: emit(ebpf.LdxDW(cR0, cR1, 0), ebpf.Exit())}}},
		timerCase{name: "bpf_loop in a callback", main: setCallback, subs: []timerSub{{name: "cb", body: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 4))
			a.LdFunc(cR2, "g")
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
			ret(a)
		}}, {name: "g", body: ret}}},
	)
	// Pointers to the key, and null checks that always go one way.
	bad := emit(ebpf.LdxDW(cR8, cR9, 0))
	key := func(v asm) asm {
		return seq(emit(ebpf.Mov64Reg(cR8, cR2), ebpf.Mov64Reg(cR7, cR3), ebpf.CallImm(ebpf.HelperKtimeGetNS)), v)
	}
	for _, c := range []struct {
		name string
		body asm
	}{
		{"spills the key", emit(ebpf.StxDW(cR10, cR2, -8), ebpf.LdxDW(cR4, cR10, -8), ebpf.LdxW(cR8, cR4, 0))},
		{"spills the value", emit(ebpf.StxDW(cR10, cR3, -8), ebpf.LdxDW(cR4, cR10, -8), ebpf.LdxDW(cR8, cR4, 0))},
		{"reads the key at 2", emit(ebpf.Add64Imm(cR2, 2), ebpf.LdxH(cR8, cR2, 0))},
		{"reads the key at 3", emit(ebpf.Add64Imm(cR2, 3), ebpf.LdxH(cR8, cR2, 0))},
		{"reads the key at -1", emit(ebpf.Add64Imm(cR2, -1), ebpf.LdxB(cR8, cR2, 0))},
		{"reads the key at up to 3", key(emit(ebpf.And64Imm(cR0, 3), ebpf.Add64Reg(cR8, cR0), ebpf.LdxB(cR9, cR8, 0)))},
		{"reads the key at up to 7", key(emit(ebpf.And64Imm(cR0, 7), ebpf.Add64Reg(cR8, cR0), ebpf.LdxB(cR9, cR8, 0)))},
		{"adds to the key", emit(ebpf.Mov64Imm(cR4, 1), ebpf.AtomicAdd32(cR2, cR4, 0))},
		{"stores the key pointer", emit(ebpf.StxDW(cR3, cR2, 0))},
		{"key is null", seq(emit(ebpf.JneImm(cR2, 0, 1)), bad)},
		{"key is not null", seq(emit(ebpf.JeqImm(cR2, 0, 1)), bad)},
		{"value is null", seq(emit(ebpf.JneImm(cR3, 0, 1)), bad)},
		{"map is null", seq(emit(ebpf.JneImm(cR1, 0, 1)), bad)},
		{"subtracts the key from itself", emit(ebpf.Mov64Reg(cR4, cR2), ebpf.Sub64Reg(cR4, cR2))},
		{"adds to the map", emit(ebpf.Add64Imm(cR1, 8))},
		{"key as the value of an update", emit(ebpf.LdMapFD(cR1, timerPlain), ebpf.Mov64Reg(cR3, cR2), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))},
		{"reads the key after a call", key(emit(ebpf.LdxW(cR9, cR8, 0)))},
		{"reads the value after a delete", emit(ebpf.Mov64Reg(cR7, cR3), ebpf.CallImm(ebpf.HelperMapDeleteElem), ebpf.LdxDW(cR8, cR7, 0))},
	} {
		add(c.name, seq(c.body, ret))
	}
	// Locks: a callback may take one, and none may be held at a timer helper.
	lockAt := func(set ebpf.Instruction, id int32) asm { return emit(set, ebpf.CallImm(id)) }
	lockedTimer := emit(ebpf.LdMapValue(cR1, timerLocked, timerOff))
	setLocked := timerCall(lockedTimer, ebpf.HelperTimerSetCallback)
	hold := lockAt(ebpf.LdMapValue(cR1, timerLocked, 0), 93)
	drop := lockAt(ebpf.LdMapValue(cR1, timerLocked, 0), 94)
	take := emit(ebpf.Mov64Reg(cR7, cR3), ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(93))
	give := emit(ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(94))
	for _, c := range []struct {
		name       string
		main, body asm
	}{
		{"a map with a lock and a timer", setLocked, ret},
		{"set_callback under the lock", seq(hold, setLocked, drop), ret},
		{"start under the lock", seq(setLocked, hold, timerCall(lockedTimer, ebpf.HelperTimerStart), drop), ret},
		{"a callback takes the lock", setLocked, seq(take, give, ret)},
		{"a callback keeps the lock", setLocked, seq(take, ret)},
		{"a callback writes under the lock", setLocked, seq(take, emit(ebpf.StDW(cR7, 24, 1)), give, ret)},
		{"a callback gives back a lock it did not take", setLocked, seq(emit(ebpf.Mov64Reg(cR7, cR3)), give, ret)},
		{"a callback gives back the lock by the map value", setLocked, seq(take, drop, ret)},
		{"a callback reads the lock", setLocked, seq(emit(ebpf.LdxW(cR8, cR3, 0)), ret)},
	} {
		// The walk tells the callback's value from the one that a load of its
		// address gives, which only Linux 7.3 does.
		cases = append(cases, timerCase{name: c.name, stricter: c.name == "a callback gives back the lock by the map value", main: c.main, subs: []timerSub{{name: "cb", body: c.body}}, locked: true})
	}
	// Global functions and bpf_loop around the timers.
	scalar := emit(ebpf.Mov64Imm(cR1, 0))
	cases = append(cases,
		timerCase{name: "a global function sets the callback", main: seq(scalar, call("f")), subs: []timerSub{{name: "f", global: true, body: seq(set("cb"), ret)}, {name: "cb", body: ret}}},
		timerCase{name: "a global function sets a bad callback", main: seq(scalar, call("f")), subs: []timerSub{{name: "f", global: true, body: seq(set("cb"), ret)}, {name: "cb", body: emit(ebpf.Mov64Imm(cR0, 1), ebpf.Exit())}}},
		timerCase{name: "a callback calls a global function", main: setCallback, subs: []timerSub{{name: "cb", body: seq(scalar, call("f"), ret)}, {name: "f", global: true, body: ret}}},
		timerCase{name: "a callback calls a bad global function", main: setCallback, subs: []timerSub{{name: "cb", body: seq(scalar, call("f"), ret)}, {name: "f", global: true, body: seq(bad, ret)}}},
		timerCase{name: "a callback returns what a global function returns", main: setCallback, subs: []timerSub{{name: "cb", body: seq(scalar, call("f"), emit(ebpf.Exit()))}, {name: "f", global: true, body: ret}}},
		timerCase{name: "a callback returns what a function returns", main: setCallback, subs: []timerSub{{name: "cb", body: seq(scalar, call("f"), emit(ebpf.Exit()))}, {name: "f", body: ret}}},
	)
	for name, body := range map[string]asm{"good": ret, "bad": emit(ebpf.Mov64Imm(cR0, 1), ebpf.Exit())} {
		cases = append(cases, timerCase{name: "a loop sets a " + name + " callback", main: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 4))
			a.LdFunc(cR2, "g")
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
		}, subs: []timerSub{{name: "g", body: seq(set("cb"), ret)}, {name: "cb", body: body}}})
	}
	runTimers(t, cases)
}

// TestOracleCallDepth has functions name others in ways that do not run them:
// Linux adds up the stack of a function and of all that its code calls or takes
// the address of, whether or not a path gets there.
func TestOracleCallDepth(t *testing.T) {
	ret := emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	nothing := emit()
	call := func(fn string) asm {
		return func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(cR1, 0)); a.Call(fn) }
	}
	load := func(fn string) asm { return func(a *ebpf.Assembler) { a.LdFunc(cR8, fn) } }
	set := func(fn string) asm {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR1, timerArray, timerOff))
			a.LdFunc(cR2, fn)
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		}
	}
	loop := func(n int32, fn string) asm {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, n))
			a.LdFunc(cR2, fn)
			a.Emit(ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperLoop))
		}
	}
	label := 0
	never := func(part asm) asm {
		return func(a *ebpf.Assembler) {
			label++
			skip := fmt.Sprintf("skip%d", label)
			a.Emit(ebpf.Mov64Imm(cR9, 0))
			a.Jump(ebpf.JeqImm(cR9, 0, 0), skip)
			part(a)
			a.Label(skip)
		}
	}
	var cases []timerCase
	for _, use := range []struct {
		name string
		part asm
	}{
		{"nothing", nothing}, {"a call", call("g")}, {"a call never reached", never(call("g"))}, {"its address", load("g")}, {"its address never reached", never(load("g"))},
		{"a loop", loop(1, "g")}, {"a loop of none", loop(0, "g")}, {"a timer", set("g")}, {"a timer never reached", never(set("g"))},
	} {
		for _, n := range []int16{200, 400} {
			g := timerSub{name: "g", body: seq(deep(n), ret)}
			f := timerSub{name: "f", body: seq(deep(256), use.part, ret)}
			for _, live := range []struct {
				name string
				part asm
			}{{"nothing", nothing}, {"a call", call("g")}, {"a timer", set("g")}, {"a loop", loop(1, "g")}} {
				cases = append(cases, timerCase{name: fmt.Sprintf("%s in a function of 256 of one of %d, and %s in the program", use.name, n, live.name),
					main: seq(live.part, call("f")), subs: []timerSub{f, g}})
			}
		}
		for _, global := range []bool{false, true} {
			cases = append(cases, timerCase{name: fmt.Sprintf("%s in a program of 512, global=%v", use.name, global), main: seq(deep(512), use.part), subs: []timerSub{{name: "g", global: global, body: ret}}})
		}
		cases = append(cases, timerCase{name: use.name + " of a function in itself", main: call("g"), subs: []timerSub{{name: "g", body: seq(never(use.part), ret)}}},
			timerCase{name: use.name + " of a callback in itself", main: set("g"), subs: []timerSub{{name: "g", body: seq(never(use.part), ret)}}})
	}
	runTimersFrom(t, 10, cases)
}

// TestOracleZeroSize passes no bytes at offsets in and out of a map value and
// around its timer and lock.
func TestOracleZeroSize(t *testing.T) {
	var cases []timerCase
	for _, m := range []struct {
		name string
		ptr  ebpf.Instruction
	}{
		{"with a timer", ebpf.LdMapValue(cR7, timerArray, 0)},
		{"without a timer", ebpf.LdMapValue(cR7, timerPlain, 0)},
		{"with a lock", ebpf.LdMapValue(cR7, timerLocked, 0)},
	} {
		for _, off := range []int32{-8, -1, 0, 1, 2, 4, 5, 8, 9, 23, 24, 39, 40, 41, 48} {
			ptr := emit(m.ptr, ebpf.Add64Imm(cR7, off))
			for name, size := range map[string]ebpf.Instruction{"0": ebpf.Mov64Imm(cR2, 0), "0 or 1": ebpf.And64Imm(cR2, 1)} {
				get := emit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR2, cR0), size)
				cases = append(cases, timerCase{name: fmt.Sprintf("write %s bytes at %d of a value %s", name, off, m.name), locked: true,
					main: seq(ptr, get, emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))},
					timerCase{name: fmt.Sprintf("read %s bytes at %d of a value %s", name, off, m.name), locked: true,
						main: seq(ptr, get, emit(ebpf.Mov64Reg(cR4, cR2), ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperCsumDiff)))})
			}
		}
	}
	for _, off := range []int32{-1, 0, 1, 3, 4, 5} {
		cases = append(cases, timerCase{name: fmt.Sprintf("read 0 bytes at %d of a key", off), main: setCallback, subs: []timerSub{{name: "cb",
			body: emit(ebpf.Mov64Reg(cR3, cR2), ebpf.Add64Imm(cR3, off), ebpf.Mov64Imm(cR4, 0), ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0),
				ebpf.CallImm(ebpf.HelperCsumDiff), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())}}})
	}
	cases = append(cases, timerCase{name: "read 0 or 4 bytes of a key", main: setCallback, subs: []timerSub{{name: "cb",
		body: emit(ebpf.Mov64Reg(cR8, cR2), ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 4), ebpf.Mov64Reg(cR4, cR0), ebpf.Mov64Reg(cR3, cR8), ebpf.Mov64Imm(cR1, 0),
			ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperCsumDiff), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())}}},
		timerCase{name: "read 4 bytes of a key", main: setCallback, subs: []timerSub{{name: "cb",
			body: emit(ebpf.Mov64Reg(cR3, cR2), ebpf.Mov64Imm(cR4, 4), ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0),
				ebpf.CallImm(ebpf.HelperCsumDiff), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())}}})
	for _, off := range []int32{-1, 0, 1, 15, 16, 17} {
		cases = append(cases, timerCase{name: fmt.Sprintf("write 0 bytes at %d of a reserve", off), main: seq(emit(ebpf.LdMapFD(cR1, timerRing), ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0),
			ebpf.CallImm(ebpf.HelperRingbufReserve)), jumpOut, emit(ebpf.Mov64Reg(cR8, cR0), ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, off), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 0),
			ebpf.CallImm(ebpf.HelperProbeReadKernel), ebpf.Mov64Reg(cR1, cR8), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard)))})
	}
	for _, off := range []int32{-1, 0, 1, 13, 14, 15} {
		cases = append(cases, timerCase{name: fmt.Sprintf("read 0 bytes at %d of a packet of 14", off), main: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(cR8, cR6, 76), ebpf.LdxW(cR9, cR6, 80), ebpf.Mov64Reg(cR2, cR8), ebpf.Add64Imm(cR2, 14))
			a.Jump(ebpf.JgtReg(cR2, cR9, 0), "out")
			a.Emit(ebpf.Mov64Reg(cR3, cR8), ebpf.Add64Imm(cR3, off), ebpf.Mov64Imm(cR4, 0), ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperCsumDiff))
		}})
	}
	for _, off := range []int32{-520, -512, -8, -1, 0, 1} {
		cases = append(cases, timerCase{name: fmt.Sprintf("read 0 bytes at %d of the stack", off), main: emit(ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, off), ebpf.Mov64Imm(cR4, 0),
			ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperCsumDiff))})
	}
	runTimersFrom(t, 10, cases)
}

// TestOracleTimerProgTypes uses a map with a timer, and the timer, in every
// program type.
func TestOracleTimerProgTypes(t *testing.T) {
	var cases []timerCase
	add := func(typ progs.Type, attr progs.AttachType, flags uint32, env string) {
		cases = append(cases, timerCase{name: env + " loads the map", typ: typ, attr: attr, flags: flags, main: emit()},
			timerCase{name: env + " calls no helper but has a callback", typ: typ, attr: attr, flags: flags, main: setCallback, subs: retZero})
		for id, name := range map[int32]string{ebpf.HelperTimerInit: "init", ebpf.HelperTimerStart: "start", ebpf.HelperTimerCancel: "cancel"} {
			cases = append(cases, timerCase{name: env + " calls " + name, typ: typ, attr: attr, flags: flags, main: timerCall(theTimer, id)})
		}
	}
	for _, e := range cilEnvs {
		add(e.typ, e.attach, 0, e.name)
	}
	add(progs.TypeRawTracepointWritable, 0, 0, "raw_tracepoint_writable")
	add(progs.TypeSyscall, 0, bpfFSleepable, "sleepable")
	// What a callback of a sleepable program may call.
	ret := emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	for name, body := range map[string]asm{
		"copy_from_user":     emit(ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperCopyFromUser)),
		"sys_close":          emit(ebpf.Mov64Imm(cR1, 0), ebpf.CallImm(168)),
		"kallsyms":           emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Reg(cR4, cR10), ebpf.Add64Imm(cR4, -16), ebpf.CallImm(179)),
		"btf_find":           emit(ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 1), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(167)),
		"sys_bpf":            emit(ebpf.StDW(cR10, -8, 0), ebpf.Mov64Imm(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.Mov64Imm(cR3, 8), ebpf.CallImm(166)),
		"ktime":              emit(ebpf.CallImm(ebpf.HelperKtimeGetNS)),
		"map_lookup_elem":    emit(ebpf.CallImm(ebpf.HelperMapLookupElem)),
		"copy_from_user_mem": emit(ebpf.Mov64Reg(cR1, cR3), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperCopyFromUser)),
	} {
		cases = append(cases, timerCase{name: "callback calls " + name, typ: progs.TypeSyscall, flags: bpfFSleepable, main: setCallback, subs: []timerSub{{name: "cb", body: seq(body, ret)}}},
			timerCase{name: "function calls " + name, typ: progs.TypeSyscall, flags: bpfFSleepable, main: seq(emit(ebpf.LdMapFD(cR1, timerPlain), ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.Mov64Reg(cR3, cR7)), func(a *ebpf.Assembler) { a.Call("cb") }), subs: []timerSub{{name: "cb", body: seq(body, ret)}}})
	}
	runTimers(t, cases)
}
