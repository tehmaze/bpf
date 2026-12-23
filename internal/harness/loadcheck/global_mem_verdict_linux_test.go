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
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// globalPointee is a type that the argument of a global function points to.
type globalPointee struct {
	name string

	// size is what the kernel should take its size to be.
	size int

	// add adds the type to b, in which type 1 is an int, and returns its id.
	add func(b *btfBlob) uint32
}

// globalChars returns the type char[n] as the member of a struct.
func globalChars(n int) globalPointee {
	return globalPointee{fmt.Sprintf("a struct of %d bytes", n), n, func(b *btfBlob) uint32 {
		c := b.add("char", kernel.BTFInt, false, 0, 1, 8)
		arr := b.add("", kernel.BTFArray, false, 0, 0, c, 1, uint32(n))
		return b.add("s", kernel.BTFStruct, false, 1, uint32(n), b.name("c"), arr, 0)
	}}
}

var globalPointees = []globalPointee{
	{"__s8", 1, func(b *btfBlob) uint32 {
		return b.add("__s8", kernel.BTFTypedef, false, 0, b.add("signed char", kernel.BTFInt, false, 0, 1, 1<<24|8))
	}},
	{"int", 4, func(*btfBlob) uint32 { return 1 }},
	{"u64", 8, func(b *btfBlob) uint32 { return b.add("u64", kernel.BTFInt, false, 0, 8, 64) }},
	{"an enum", 4, func(b *btfBlob) uint32 { return b.add("e", kernel.BTFEnum, false, 1, 4, b.name("A"), 0) }},
	{"const int", 4, func(b *btfBlob) uint32 { return b.add("", kernel.BTFConst, false, 0, 1) }},
	{"volatile int", 4, func(b *btfBlob) uint32 { return b.add("", kernel.BTFVolatile, false, 0, 1) }},
	globalChars(16),
	globalChars(3),
	{"a union", 4, func(b *btfBlob) uint32 { return b.add("u", kernel.BTFUnion, false, 1, 4, b.name("a"), 1, 0) }},
	{"an empty struct", 0, func(b *btfBlob) uint32 { return b.add("s", kernel.BTFStruct, false, 0, 0) }},
	{"a struct with a pointer", 8, func(b *btfBlob) uint32 {
		p := b.add("", kernel.BTFPtr, false, 0, 1)
		return b.add("s", kernel.BTFStruct, false, 1, 8, b.name("p"), p, 0)
	}},
	{"an array", 16, func(b *btfBlob) uint32 { return b.add("", kernel.BTFArray, false, 0, 0, 1, 1, 4) }},
	{"an empty array", 0, func(b *btfBlob) uint32 { return b.add("", kernel.BTFArray, false, 0, 0, 1, 1, 0) }},
	{"a pointer", 8, func(b *btfBlob) uint32 { return b.add("", kernel.BTFPtr, false, 0, 1) }},
	{"void", 0, func(*btfBlob) uint32 { return 0 }},
	{"a struct that is only declared", 0, func(b *btfBlob) uint32 { return b.add("fwd", kernel.BTFFwd, false, 0, 0) }},
	{"a function", 0, func(b *btfBlob) uint32 { return b.add("", kernel.BTFFuncProto, false, 0, 1) }},
}

// globalCase is a program that passes R1 to a global function.
type globalCase struct {
	name    string
	env     string
	pointee globalPointee

	// tag is a declaration tag of the argument, if any.
	tag string

	// stricter allows the verifier to refuse the program where the kernel
	// takes it.
	stricter bool

	// caller sets R1 up and calls "global"; body is the function.
	caller, body func(a *ebpf.Assembler)
}

// globalMaps are the maps of the programs: an array with a value of 16 bytes,
// one that programs only read, one that they only write, a hash table and a
// ring buffer.
var globalMaps = []MapSpec{
	{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1},
	{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, Flags: 1 << 7},
	{Name: "wo", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, Flags: 1 << 8},
	{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 16, MaxEntries: 1},
	{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
}

func checkGlobal(t *testing.T, k bpf.KernelVersion, rel string, c globalCase) {
	t.Helper()
	b := btfBase()
	pointee := c.pointee.add(b)
	ptr := b.add("", kernel.BTFPtr, false, 0, pointee)
	mainProto := b.add("", kernel.BTFFuncProto, false, 0, 1)
	proto := b.add("", kernel.BTFFuncProto, false, 1, 1, b.name("p"), ptr)
	mainID := b.add("main", kernel.BTFFunc, false, 1, mainProto)
	fn := b.add("global", kernel.BTFFunc, false, 1, proto)
	if c.tag != "" {
		b.add(c.tag, kernel.BTFDeclTag, false, 0, fn, 0)
	}

	var a, f ebpf.Assembler
	a.Emit(ebpf.Mov64Reg(cR6, cR1))
	c.caller(&a)
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	f.Label("global")
	c.body(&f)
	f.Label("fout")
	f.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	tail, err := f.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	a.Label("global")
	a.Emit(tail...)
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, in := range tail {
		n += in.Slots()
	}
	total := 0
	for _, in := range insns {
		total += in.Slots()
	}
	e := cilEnvNamed(c.env)
	blob := b.bytes()
	p, res, err := LoadProgram(ProgramSpec{Type: e.typ, AttachType: uint32(e.attach), License: "GPL", Instructions: insns, Maps: globalMaps, BTF: blob,
		FuncInfo: []FuncInfo{{InsnOff: 0, TypeID: mainID}, {InsnOff: uint32(total - n), TypeID: fn}}}, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else if why = tailLog(res.Log, 3); res.Log == "" {
		t.Skipf("Linux %s refuses the load without a verifier log (%v)", rel, res.Errno)
	}
	spec, err := btf.Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	vp := &verifier.Program{Instructions: insns, Type: e.typ, AttachType: e.attach, GPL: true, BTF: spec,
		FuncInfo: []btf.FuncInfo{{InsnOff: 0, TypeID: mainID}, {InsnOff: uint32(total - n), TypeID: fn}}}
	for _, m := range globalMaps {
		vp.Maps = append(vp.Maps, verifier.MapSpec{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags})
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k))
	name := fmt.Sprintf("%s; %s; %s%s", c.env, c.name, c.pointee.name, c.tag)
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		t.Logf("CILH global %s [%s] accepts=%v, not judged: %v; %s", rel, name, accepts, err, why)
	case accepts && err != nil && c.stricter:
		t.Logf("CILH global %s [%s] accepts=%v, stricter: %v; %s", rel, name, accepts, err, why)
	case (err == nil) != accepts:
		t.Errorf("CILH global %s [%s] accepts=%v, DISAGREE the verifier says %v; %s", rel, name, accepts, errOrOK(err), why)
	default:
		t.Logf("CILH global %s [%s] accepts=%v, agreed: %v; %s", rel, name, accepts, errOrOK(err), why)
	}
}

// globalArgs are ways to set R1 up for the call. R6 holds the context.
var globalArgs = []struct {
	name string
	pkt  bool
	emit func(a *ebpf.Assembler, size int)
}{
	{"null", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.Mov64Imm(cR1, 0)) }},
	{"one", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.Mov64Imm(cR1, 1)) }},
	{"an unknown scalar", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR1, cR0))
	}},
	{"nothing", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32)) }},
	{"the context", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.Mov64Reg(cR1, cR6)) }},
	{"a map", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.LdMapFD(cR1, 0)) }},
	{"the stack", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))
	}},
	{"the stack, never written", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))
	}},
	{"the stack, first byte written", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StB(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))
	}},
	{"the stack with a spilled pointer", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StxDW(cR10, cR6, -16), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))
	}},
	{"the stack, not aligned", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.StDW(cR10, -24, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -19))
	}},
	{"the last bytes of the stack", false, func(a *ebpf.Assembler, size int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, int32(-size)))
	}},
	{"past the end of the stack", false, func(a *ebpf.Assembler, size int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, int32(1-size)))
	}},
	{"the stack at a variable offset", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.StDW(cR10, -24, 0), ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, 7),
			ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -24), ebpf.Add64Reg(cR1, cR0))
	}},
	{"a map value", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.LdMapValue(cR1, 0, 0)) }},
	{"the last bytes of a map value", false, func(a *ebpf.Assembler, size int) { a.Emit(ebpf.LdMapValue(cR1, 0, uint32(16-min(size, 16)))) }},
	{"past the end of a map value", false, func(a *ebpf.Assembler, size int) {
		a.Emit(ebpf.LdMapValue(cR1, 0, 0))
		a.Emit(ebpf.Add64Imm(cR1, int32(17-size)))
	}},
	{"before a map value", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.LdMapValue(cR1, 0, 0))
		a.Emit(ebpf.Add64Imm(cR1, -1))
	}},
	{"a map value at a variable offset", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, 7))
		a.Emit(ebpf.LdMapValue(cR1, 0, 0))
		a.Emit(ebpf.Add64Reg(cR1, cR0))
	}},
	{"a map value that programs only read", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.LdMapValue(cR1, 1, 0)) }},
	{"a map value that programs only write", false, func(a *ebpf.Assembler, _ int) { a.Emit(ebpf.LdMapValue(cR1, 2, 0)) }},
	{"a lookup, not checked", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
		a.Emit(ebpf.LdMapFD(cR1, 3))
		a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR1, cR0))
	}},
	{"ring buffer memory", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.LdMapFD(cR1, 4))
		a.Emit(ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
		a.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR1, cR0))
	}},
	{"ring buffer memory, not checked", false, func(a *ebpf.Assembler, _ int) {
		a.Emit(ebpf.LdMapFD(cR1, 4))
		a.Emit(ebpf.Mov64Imm(cR2, 16), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve), ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR1, cR0))
	}},
	{"a packet", true, func(a *ebpf.Assembler, size int) { globalPacket(a, size) }},
	{"a packet, a byte short", true, func(a *ebpf.Assembler, size int) { globalPacket(a, size-1) }},
	{"a packet, not checked", true, func(a *ebpf.Assembler, _ int) { globalPacket(a, -1) }},
	{"the end of the packet", true, func(a *ebpf.Assembler, _ int) {
		globalPacket(a, 16)
		a.Emit(ebpf.Mov64Reg(cR1, cR8))
	}},
}

// globalPacket puts the packet into R1 and R7 and its end into R8, and checks
// that it has size bytes. A negative size leaves the check out.
func globalPacket(a *ebpf.Assembler, size int) {
	a.Emit(ebpf.LdxW(cR7, cR6, 76), ebpf.LdxW(cR8, cR6, 80))
	if size >= 0 {
		a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, int32(size)))
		a.Jump(ebpf.JgtReg(cR1, cR8, 0), "out")
	}
	a.Emit(ebpf.Mov64Reg(cR1, cR7))
}

// call ends a caller that does nothing after the call.
func globalCall(a *ebpf.Assembler) { a.Call("global") }

// checked returns a body that runs in when the argument is not null.
func globalChecked(in ...ebpf.Instruction) func(*ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
		a.Emit(in...)
	}
}

func globalPointeeNamed(name string) globalPointee {
	for _, p := range globalPointees {
		if p.name == name {
			return p
		}
	}
	panic("unknown type " + name)
}

func runGlobals(t *testing.T, cases []globalCase) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("Linux %s does not check global functions on their own", rel)
	}
	for _, c := range cases {
		if e := cilEnvNamed(c.env); e.major != 0 && !k.AtLeast(bpf.KernelVersion{Major: e.major, Minor: e.minor}) {
			continue
		}
		if c.tag != "" && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 16}) {
			continue // the BTF of this kernel has no declaration tags
		}
		t.Run(fmt.Sprintf("%s/%s/%s%s", c.env, c.name, c.pointee.name, c.tag), func(t *testing.T) { checkGlobal(t, k, rel, c) })
	}
}

// TestOracleGlobalMemType passes stack memory to a global function whose
// argument points to each type, and has the function read around its end.
func TestOracleGlobalMemType(t *testing.T) {
	stack := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16))
		globalCall(a)
	}
	null := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(cR1, 0))
		globalCall(a)
	}
	none := func(*ebpf.Assembler) {}
	var cases []globalCase
	for _, p := range globalPointees {
		for _, env := range []string{"sched_cls", "socket_filter", "kprobe"} {
			for _, tag := range []string{"", "arg:nonnull", "arg:nullable"} {
				cases = append(cases, globalCase{"not used", env, p, tag, false, stack, none},
					globalCase{"not used, null passed", env, p, tag, false, null, none},
					globalCase{"not called", env, p, tag, false, func(*ebpf.Assembler) {}, none},
					globalCase{"first byte read", env, p, tag, false, stack, globalChecked(ebpf.LdxB(cR0, cR1, 0))},
					globalCase{"last byte read", env, p, tag, false, stack, globalChecked(ebpf.LdxB(cR0, cR1, int16(max(p.size, 1)-1)))},
					globalCase{"byte after the end read", env, p, tag, false, stack, globalChecked(ebpf.LdxB(cR0, cR1, int16(p.size)))},
					globalCase{"read without a check", env, p, tag, false, stack, func(a *ebpf.Assembler) { a.Emit(ebpf.LdxB(cR0, cR1, 0)) }})
			}
		}
	}
	for _, e := range cilEnvs {
		for _, p := range []globalPointee{globalPointeeNamed("int"), globalPointeeNamed("u64"), globalChars(16)} {
			cases = append(cases, globalCase{"in every program type", e.name, p, "", false, stack, globalChecked(ebpf.LdxB(cR0, cR1, 0))})
		}
	}
	runGlobals(t, cases)
}

// TestOracleGlobalMemArg passes each kind of argument for a pointer to memory.
func TestOracleGlobalMemArg(t *testing.T) {
	var cases []globalCase
	for _, p := range []globalPointee{globalPointeeNamed("__s8"), globalChars(3), globalPointeeNamed("u64"), globalChars(16), globalChars(17)} {
		for _, g := range globalArgs {
			for _, env := range []string{"sched_cls", "cgroup_skb", "sk_skb", "lwt_in", "socket_filter", "kprobe"} {
				if g.pkt && cilEnvNamed(env).end == 0 {
					continue
				}
				if !g.pkt && env != "sched_cls" && env != "kprobe" {
					continue
				}
				for _, tag := range []string{"", "arg:nonnull", "arg:nullable"} {
					end := func(a *ebpf.Assembler) {
						if g.name == "ring buffer memory" {
							a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
						}
						if g.name == "ring buffer memory, not checked" {
							a.Jump(ebpf.JeqImm(cR7, 0, 0), "out")
							a.Emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
						}
					}
					cases = append(cases, globalCase{g.name, env, p, tag, g.name == "the stack, first byte written" && p.size > 1, func(a *ebpf.Assembler) {
						g.emit(a, p.size)
						globalCall(a)
						end(a)
					}, func(*ebpf.Assembler) {}})
				}
			}
		}
	}
	runGlobals(t, cases)
}

// TestOracleGlobalMemBody runs what a function may do with a pointer to 16
// bytes.
func TestOracleGlobalMemBody(t *testing.T) {
	null := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(cR1, 0))
		globalCall(a)
	}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	bodies := []struct {
		name string
		body func(*ebpf.Assembler)
	}{
		{"write", globalChecked(ebpf.StxDW(cR1, cR1, 8))},
		{"write of a constant", globalChecked(ebpf.StDW(cR1, 8, 1))},
		{"write past the end", globalChecked(ebpf.StDW(cR1, 9, 1))},
		{"write without a check", func(a *ebpf.Assembler) { a.Emit(ebpf.StDW(cR1, 8, 1)) }},
		{"read before the start", globalChecked(ebpf.LdxB(cR0, cR1, -1))},
		{"read, not aligned", globalChecked(ebpf.LdxDW(cR0, cR1, 3))},
		{"atomic add", globalChecked(ebpf.Mov64Imm(cR2, 1), ebpf.AtomicAdd64(cR1, cR2, 8))},
		{"atomic add, not aligned", globalChecked(ebpf.Mov64Imm(cR2, 1), ebpf.AtomicAdd64(cR1, cR2, 4))},
		{"offset added before the check", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Add64Imm(cR1, 4))
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.LdxB(cR0, cR1, 0))
		}},
		{"offset added after the check", globalChecked(ebpf.Add64Imm(cR1, 8), ebpf.LdxDW(cR0, cR1, 0))},
		{"too large an offset added", globalChecked(ebpf.Add64Imm(cR1, 9), ebpf.LdxDW(cR0, cR1, 0))},
		{"variable offset", globalChecked(ebpf.Mov64Reg(cR6, cR1), random, ebpf.And64Imm(cR0, 15), ebpf.Add64Reg(cR6, cR0), ebpf.LdxB(cR0, cR6, 0))},
		{"variable offset too large", globalChecked(ebpf.Mov64Reg(cR6, cR1), random, ebpf.And64Imm(cR0, 31), ebpf.Add64Reg(cR6, cR0), ebpf.LdxB(cR0, cR6, 0))},
		{"value read as an offset", globalChecked(ebpf.LdxDW(cR2, cR1, 0), ebpf.Add64Reg(cR1, cR2), ebpf.LdxB(cR0, cR1, 0))},
		{"byte read as an offset", globalChecked(ebpf.LdxB(cR2, cR1, 0), ebpf.And64Imm(cR2, 7), ebpf.Add64Reg(cR1, cR2), ebpf.LdxB(cR0, cR1, 0))},
		{"check through a copy", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(cR2, cR1))
			a.Jump(ebpf.JeqImm(cR2, 0, 0), "fout")
			a.Emit(ebpf.LdxB(cR0, cR1, 0))
		}},
		{"check through the stack", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StxDW(cR10, cR1, -8))
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.LdxDW(cR2, cR10, -8), ebpf.LdxB(cR0, cR2, 0))
		}},
		{"read on the null side", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JneImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.LdxB(cR0, cR1, 0))
		}},
		{"returned", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(cR6, cR1), random)
			a.Jump(ebpf.JeqImm(cR0, 0, 0), "fout")
			a.Emit(ebpf.Mov64Reg(cR0, cR6), ebpf.Exit())
		}},
		{"returned after the check", globalChecked(ebpf.Mov64Reg(cR0, cR1), ebpf.Exit())},
		{"compared with a number", func(a *ebpf.Assembler) { a.Jump(ebpf.JgtImm(cR1, 5, 0), "fout") }},
		{"used as a map key", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.Mov64Reg(cR2, cR1))
			a.Emit(ebpf.LdMapFD(cR1, 0))
			a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
		}},
		{"used as a map key without a check", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(cR2, cR1))
			a.Emit(ebpf.LdMapFD(cR1, 0))
			a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
		}},
		{"used as a map value", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR3, cR1), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
			a.Emit(ebpf.LdMapFD(cR1, 0))
			a.Emit(ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))
		}},
		{"used as a map value past the end", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JeqImm(cR1, 0, 0), "fout")
			a.Emit(ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR3, cR1), ebpf.Add64Imm(cR3, 1), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
			a.Emit(ebpf.LdMapFD(cR1, 0))
			a.Emit(ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))
		}},
		{"submitted to the ring buffer", globalChecked(ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperRingbufSubmit))},
		{"stored in a map", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR2, 0, 0))
			a.Emit(ebpf.StxDW(cR2, cR1, 0))
		}},
	}
	var cases []globalCase
	for _, b := range bodies {
		for _, env := range []string{"sched_cls", "kprobe"} {
			for _, tag := range []string{"", "arg:nonnull", "arg:nullable"} {
				caller := null
				if tag == "arg:nonnull" {
					caller = func(a *ebpf.Assembler) {
						a.Emit(ebpf.LdMapValue(cR1, 0, 0))
						globalCall(a)
					}
				}
				cases = append(cases, globalCase{b.name, env, globalChars(16), tag, false, caller, b.body})
			}
		}
	}
	runGlobals(t, cases)
}

// TestOracleGlobalMemAfter checks what the caller knows after the call about
// the memory it passed.
func TestOracleGlobalMemAfter(t *testing.T) {
	// use reads off a map value of 16 bytes at the offset in R7.
	use := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(cR1, 0, 0))
		a.Emit(ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
	}
	stack := func(arg, slot int, unwritten bool) func(*ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			for off := -8; off >= -32; off -= 8 {
				if !unwritten {
					a.Emit(ebpf.StDW(cR10, int16(off), 3))
				}
			}
			a.Emit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, int32(arg)))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR7, cR10, int16(slot)))
			if !unwritten {
				use(a)
			}
		}
	}
	callers := []struct {
		name string
		emit func(*ebpf.Assembler)
	}{
		{"constant in the slot passed", stack(-16, -16, false)},
		{"constant in the slot above", stack(-16, -8, false)},
		{"constant in the slot below", stack(-16, -24, false)},
		{"constant in a slot passed in part", stack(-12, -16, false)},
		{"slot passed that was not written", stack(-16, -16, true)},
		{"slot above that was not written", stack(-16, -8, true)},
		{"slot below that was not written", stack(-16, -24, true)},
		{"stack at a variable offset, slot in range", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(cR10, -8, 3), ebpf.StDW(cR10, -16, 3), ebpf.StDW(cR10, -24, 3), ebpf.StDW(cR10, -32, 3), ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, 7),
				ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -24), ebpf.Add64Reg(cR1, cR0))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR7, cR10, -24))
			use(a)
		}},
		{"stack at a variable offset, slot out of range", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(cR10, -8, 3), ebpf.StDW(cR10, -16, 3), ebpf.StDW(cR10, -24, 3), ebpf.StDW(cR10, -32, 3), ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(cR0, 7),
				ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -24), ebpf.Add64Reg(cR1, cR0))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR7, cR10, -32))
			use(a)
		}},
		{"register of the caller", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR7, 3), ebpf.Mov64Imm(cR1, 0))
			globalCall(a)
			use(a)
		}},
		{"result as an offset", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(cR1, 0))
			globalCall(a)
			a.Emit(ebpf.Mov64Reg(cR7, cR0))
			use(a)
		}},
		{"map value kept", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR7, 0, 0))
			a.Emit(ebpf.Mov64Reg(cR1, cR7))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR0, cR7, 8))
		}},
		{"lookup not checked by the call", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
			a.Emit(ebpf.LdMapFD(cR1, 3))
			a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR1, cR0))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR0, cR7, 8))
		}},
		{"lookup checked after the call", func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
			a.Emit(ebpf.LdMapFD(cR1, 3))
			a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR1, cR0))
			globalCall(a)
			a.Jump(ebpf.JeqImm(cR7, 0, 0), "out")
			a.Emit(ebpf.LdxDW(cR0, cR7, 8))
		}},
		{"argument register", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapValue(cR1, 0, 0))
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR0, cR1, 8))
		}},
	}
	pull := func(a *ebpf.Assembler) {
		// The context is not at hand: a tail call changes the packet too,
		// but takes it as well. The function has only the memory.
		a.Emit(ebpf.Mov64Imm(cR0, 0))
	}
	var cases []globalCase
	for _, c := range callers {
		for _, p := range []globalPointee{globalPointeeNamed("__s8"), globalPointeeNamed("int"), globalPointeeNamed("u64"), globalPointeeNamed("const int")} {
			for _, body := range []struct {
				name string
				emit func(*ebpf.Assembler)
			}{{"", pull}, {", written", globalChecked(ebpf.StB(cR1, 0, 9))}} {
				cases = append(cases, globalCase{c.name + body.name, "sched_cls", p, "", false, c.emit, body.emit})
			}
		}
	}
	for _, p := range []globalPointee{globalPointeeNamed("__s8"), globalPointeeNamed("u64")} {
		cases = append(cases, globalCase{"packet kept", "sched_cls", p, "", false, func(a *ebpf.Assembler) {
			globalPacket(a, 16)
			globalCall(a)
			a.Emit(ebpf.LdxDW(cR0, cR7, 8))
		}, pull})
	}
	runGlobals(t, cases)
}
