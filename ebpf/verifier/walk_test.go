package verifier

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const (
	r0  = ebpf.R0
	r1  = ebpf.R1
	r2  = ebpf.R2
	r3  = ebpf.R3
	r4  = ebpf.R4
	r5  = ebpf.R5
	r6  = ebpf.R6
	r7  = ebpf.R7
	r8  = ebpf.R8
	r9  = ebpf.R9
	r10 = ebpf.R10
)

// Helper IDs used by the tests.
const (
	hMapLookup   = 1
	hMapUpdate   = 2
	hProbeRead   = 4
	hTracePrintk = 6
	hKtime       = 5
	hTailCall    = 12
	hXdpAdjMeta  = 54
	hRingReserv  = 131
	hRingSubmit  = 132
)

// testMaps are the maps the test programs use: 0 is an array of 16 byte
// values, 1 a hash, 2 a read-only array, 3 a ring buffer, 4 a program array.
func testMaps() []MapSpec {
	return []MapSpec{
		{Name: "arr", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 4},
		{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 8},
		{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: mapFlagRdonlyProg},
		{Name: "ring", Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Name: "progs", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "data", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1},
	}
}

func build(t testing.TB, f func(a *ebpf.Assembler)) []ebpf.Instruction {
	t.Helper()
	var a ebpf.Assembler
	f(&a)
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

// keyNotSettled targets a kernel on which the result of a lookup with a
// constant key in range may still be null.
var keyNotSettled = []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 12})}

// lookup emits a lookup of key 0 in map m, leaving the result in R0.
func lookup(a *ebpf.Assembler, m int32) {
	a.Emit(
		ebpf.LdMapFD(r1, m),
		ebpf.StW(r10, -4, 0),
		ebpf.Mov64Reg(r2, r10),
		ebpf.Add64Imm(r2, -4),
		ebpf.CallImm(hMapLookup),
	)
}

type walkCase struct {
	name  string
	prog  func(a *ebpf.Assembler)
	typ   progs.Type
	opts  []Option
	gpl   bool
	flags uint32

	// want is empty for an accepted program, else the message the rejection
	// contains.
	want string
	insn int
	kind Kind

	// intFuncs gives every subprogram a BTF function that returns int.
	intFuncs bool

	// noRun keeps an accepted program out of the soundness corpus.
	noRun bool
}

func exit0(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }

var (
	k419 = WithKernel(bpf.KernelVersion{Major: 4, Minor: 19})
	k510 = WithKernel(bpf.KernelVersion{Major: 5, Minor: 10})
)

var walkCases = []walkCase{
	{name: "const exit", prog: exit0},
	{name: "uninit register read", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	}, want: "R2 !read_ok", insn: 0, kind: KindUninit},
	{name: "exit without R0", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Exit())
	}, want: "R0 !read_ok", insn: 0, kind: KindUninit},
	{name: "stack spill and fill", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 5), ebpf.StxDW(r10, r1, -8), ebpf.LdxDW(r0, r10, -8), ebpf.Exit())
	}},
	{name: "pointer spill and fill", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StxDW(r10, r1, -8), ebpf.LdxDW(r2, r10, -8), ebpf.LdxW(r0, r2, 0), ebpf.Exit())
	}},
	{name: "partial pointer fill", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StxDW(r10, r1, -8), ebpf.LdxW(r0, r10, -8), ebpf.Exit())
	}, want: "invalid size of register fill", insn: 1, kind: KindMemAccess},
	{name: "uninit stack read on a new kernel", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r0, r10, -8), ebpf.Exit())
	}},
	{name: "uninit stack read on 5.10", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r0, r10, -8), ebpf.Exit())
	}, opts: []Option{k510}, want: "invalid read from stack off -8+0 size 8", insn: 0, kind: KindUninit},
	{name: "uninit stack read unprivileged", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r0, r10, -8), ebpf.Exit())
	}, opts: []Option{WithUnprivileged()}, want: "invalid read from stack", insn: 0, kind: KindUninit},
	{name: "stack write above frame", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid write to stack R10 off=0 size=8", insn: 0, kind: KindMemAccess},
	{name: "stack write below frame", opts: onKernel(7, 3), prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -520, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid write to stack R10 off=-520 size=8", insn: 0, kind: KindMemAccess},
	{name: "variable stack read in range", prog: func(a *ebpf.Assembler) {
		a.Emit(
			ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0),
			ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 7),
			ebpf.Mov64Reg(r3, r10), ebpf.Add64Reg(r3, r2), ebpf.LdxB(r0, r3, -16),
			ebpf.Exit())
	}},
	{name: "variable stack read out of range", prog: func(a *ebpf.Assembler) {
		a.Emit(
			ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0),
			ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 31),
			ebpf.Mov64Reg(r3, r10), ebpf.Add64Reg(r3, r2), ebpf.LdxB(r0, r3, -16),
			ebpf.Exit())
	}, want: "invalid variable-offset read from stack R3", insn: 6, kind: KindMemAccess},

	// Maps.
	{name: "lookup with null check", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r1, r0, 12))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "lookup copy checked through the other register", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.Mov64Reg(r6, r0))
		a.Jump(ebpf.JeqImm(r6, 0, 0), "out")
		a.Emit(ebpf.LdxW(r1, r0, 0), ebpf.StxW(r6, r1, 4))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "lookup without null check", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.LdxW(r1, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R0 invalid mem access 'map_value_or_null'", insn: 6, kind: KindMemAccess, opts: keyNotSettled},
	{name: "lookup null path access", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JneImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r1, r0, 0))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R0 invalid mem access 'scalar'", insn: 7, kind: KindMemAccess, opts: keyNotSettled},
	{name: "map value out of bounds", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r1, r0, 14))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid access to map value, value_size=16 off=14 size=4", insn: 7, kind: KindMemAccess},
	{name: "map value negative offset", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r1, r0, -4))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid access to map value, value_size=16 off=-4 size=4", insn: 7, kind: KindMemAccess},
	{name: "map value variable offset in range", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r2, r6, 0), ebpf.And64Imm(r2, 7), ebpf.Add64Reg(r0, r2), ebpf.LdxB(r1, r0, 8))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "map value variable offset too wide", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r2, r6, 0), ebpf.And64Imm(r2, 15), ebpf.Add64Reg(r0, r2), ebpf.LdxB(r1, r0, 1))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R0 max value is outside of the allowed memory range", insn: 11, kind: KindMemAccess},
	{name: "map value variable offset unbounded above", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxW(r2, r6, 0), ebpf.Add64Reg(r0, r2), ebpf.LdxB(r1, r0, 0))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R0 unbounded memory access, make sure to bounds check any such access", insn: 10, kind: KindMemAccess},
	{name: "map value variable offset unknown", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r2, r10, -16), ebpf.Add64Reg(r0, r2))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "math between map_value pointer and register with unbounded min value is not allowed", insn: 9, kind: KindPointerArith, noRun: true},
	{name: "map value write to read-only map", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, 2, 0), ebpf.StW(r1, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "write into map forbidden, value_size=8 off=0 size=4", insn: 2, kind: KindMemAccess},
	{name: "map value read from read-only map", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, 2, 4), ebpf.LdxW(r0, r1, 0), ebpf.Exit())
	}, noRun: true},
	{name: "direct map value out of range", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, 2, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid access to map value pointer, value_size=8 off=8", insn: 0, kind: KindMemAccess},
	{name: "bad map index", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 9), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "fd 9 is not pointing to valid bpf_map", insn: 0, kind: KindOther},
	{name: "lookup key uninitialised on 5.10", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{k510}, want: "invalid indirect read from stack R2 off -4+0 size 4", insn: 4, kind: KindUninit},
	{name: "lookup key not a pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 type=scalar expected=", insn: 3, kind: KindHelper},
	{name: "lookup map is ctx", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 type=ctx expected=map_ptr", insn: 3, kind: KindHelper},
	{name: "lookup key beyond the stack frame", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -2), ebpf.CallImm(hMapLookup),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid indirect access to stack R2 off=-2 size=4", insn: 4, kind: KindMemAccess},
	{name: "update with value from stack", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 1), ebpf.StW(r10, -4, 0), ebpf.StDW(r10, -16, 7),
			ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16),
			ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hMapUpdate), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "helper clobbers arguments", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.Mov64Reg(r0, r1), ebpf.Exit())
	}, want: "R1 !read_ok", insn: 1, kind: KindUninit},
	{name: "tail call", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, noRun: true},
	{name: "tail call on a hash", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, 1), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "cannot pass map_type 1 into func tail_call#12", insn: 3, kind: KindHelper},
	{name: "unknown helper", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(9999), ebpf.Exit())
	}, want: "invalid func unknown#9999", insn: 0, kind: KindHelper},
	// bpf_trace_printk is GPL-only and open to socket filters.
	{name: "gpl helper without gpl", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8),
			ebpf.CallImm(hTracePrintk), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "cannot call GPL-restricted function from non-GPL compatible program", insn: 4, kind: KindHelper},
	{name: "gpl helper with gpl", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8),
			ebpf.CallImm(hTracePrintk), ebpf.LdxDW(r0, r10, -8), ebpf.Exit())
	}, noRun: true},
	{name: "helper size unbounded", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.LdxW(r2, r1, 0), ebpf.Or64Imm(r2, 1), ebpf.Mov64Reg(r1, r10),
			ebpf.Add64Imm(r1, -8), ebpf.CallImm(hTracePrintk), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 unbounded memory access, use 'var &= const' or 'if (var < const)'", insn: 5, kind: KindMemAccess},
	{name: "helper the program type may not call", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0),
			ebpf.CallImm(hProbeRead), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "program of this type cannot use helper probe_read#4", insn: 4, kind: KindHelper},
	{name: "ring buffer reserve and submit", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 3), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hRingReserv))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.StDW(r0, 0, 1), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, noRun: true},
	{name: "ring buffer write beyond the reservation", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 3), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hRingReserv))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.StDW(r0, 4, 1))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid access to memory, mem_size=8 off=4 size=8", insn: 6, kind: KindMemAccess},
	{name: "ring buffer use after submit", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 3), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hRingReserv))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r6, r0), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit),
			ebpf.StDW(r6, 0, 1))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R6 invalid mem access 'scalar'", insn: 10, kind: KindMemAccess},

	// Packets.
	{name: "xdp bounds check", typ: progs.TypeXDP, prog: xdpCheck(14, 13), noRun: true},
	{name: "xdp access past the check", typ: progs.TypeXDP, prog: xdpCheck(14, 14),
		want: "invalid access to packet, off=14 size=1, R2(id=0,off=0,r=14)", insn: 5, kind: KindMemAccess},
	{name: "xdp access without a check", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxB(r0, r2, 0), ebpf.Exit())
	}, want: "invalid access to packet, off=0 size=1, R2(id=0,off=0,r=0)", insn: 1, kind: KindMemAccess},
	{name: "xdp pkt_end arithmetic", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r3, r1, 4), ebpf.Add64Imm(r3, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R3 pointer arithmetic on pkt_end prohibited", insn: 1, kind: KindPointerArith},
	{name: "xdp length from end minus start", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Sub64Reg(r3, r2), ebpf.Mov64Reg(r0, r3), ebpf.Exit())
	}, noRun: true},
	{name: "xdp length from pointers loaded before adjust_meta", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdxW(r9, r6, 0), ebpf.LdxW(r8, r6, 4), ebpf.Mov64Imm(r2, -4),
			ebpf.CallImm(hXdpAdjMeta), ebpf.Sub64Reg(r8, r9), ebpf.Mov64Imm(r0, 2), ebpf.Exit())
	}, noRun: true},
	{name: "xdp pkt_end loaded before adjust_meta", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdxW(r8, r6, 4), ebpf.Mov64Imm(r2, -4),
			ebpf.CallImm(hXdpAdjMeta), ebpf.LdxW(r2, r6, 0), ebpf.Add64Imm(r2, 1))
		a.Jump(ebpf.JgtReg(r2, r8, 0), "out")
		a.Emit(ebpf.LdxB(r0, r2, -1))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
	}, want: "invalid access to packet, off=0 size=1, R2(id=0,off=1,r=0)", insn: 7, kind: KindMemAccess},
	{name: "xdp pkt_end dereference", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r3, r1, 4), ebpf.LdxB(r0, r3, 0), ebpf.Exit())
	}, want: "R3 invalid mem access 'pkt_end'", insn: 1, kind: KindMemAccess},
	{name: "xdp end on the left and taken the wrong way", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 8))
		a.Jump(ebpf.JltReg(r3, r4, 0), "ok")
		a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
		a.Label("ok")
		a.Emit(ebpf.LdxDW(r0, r2, 0), ebpf.Exit())
	}, want: "invalid access to packet, off=0 size=8, R2(id=0,off=0,r=0)", insn: 7, kind: KindMemAccess},
	{name: "xdp end on the left", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 8))
		a.Jump(ebpf.JgeReg(r3, r4, 0), "ok")
		a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
		a.Label("ok")
		a.Emit(ebpf.LdxDW(r0, r2, 0), ebpf.Exit())
	}, noRun: true},
	{name: "xdp variable packet offset", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 20))
		a.Jump(ebpf.JgtReg(r4, r3, 0), "drop")
		a.Emit(ebpf.LdxB(r5, r2, 0), ebpf.And64Imm(r5, 3), ebpf.Add64Reg(r2, r5), ebpf.LdxB(r0, r2, 16), ebpf.Exit())
		a.Label("drop")
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "invalid access to packet, off=16 size=1, R2(id=1,off=0,r=0)", insn: 8, kind: KindMemAccess},
	{name: "xdp write", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 4))
		a.Jump(ebpf.JgtReg(r4, r3, 0), "drop")
		a.Emit(ebpf.StW(r2, 0, 1))
		a.Label("drop")
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, noRun: true},
	{name: "xdp context write", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r1, 12, 1), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "invalid bpf_context access off=12 size=4", insn: 0, kind: KindContext},
	{name: "xdp adjust head makes packet pointers stale", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 4))
		a.Jump(ebpf.JgtReg(r4, r3, 0), "drop")
		a.Emit(ebpf.Mov64Reg(r7, r2), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(44), ebpf.LdxW(r0, r7, 0), ebpf.Exit())
		a.Label("drop")
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "R7 invalid mem access 'scalar'", insn: 10, kind: KindMemAccess},

	// Context.
	{name: "ctx read", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.LdxW(r0, r1, 0), ebpf.Exit()) }},
	{name: "ctx narrow read", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.LdxB(r0, r1, 4), ebpf.Exit()) }},
	{name: "ctx read out of range", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.LdxW(r0, r1, 200), ebpf.Exit()) },
		want: "invalid bpf_context access off=200 size=4", insn: 0, kind: KindContext},
	{name: "ctx wide read", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.LdxDW(r0, r1, 0), ebpf.Exit()) },
		want: "invalid bpf_context access off=0 size=8", insn: 0, kind: KindContext},
	{name: "ctx cb write", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r1, 48, 1), ebpf.LdxW(r0, r1, 48), ebpf.Exit())
	}},
	{name: "ctx len write", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.StW(r1, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) },
		want: "invalid bpf_context access off=0 size=4", insn: 0, kind: KindContext},
	{name: "ctx pointer modified", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Add64Imm(r1, 4), ebpf.LdxW(r0, r1, 0), ebpf.Exit())
	}, want: "dereference of modified ctx ptr R1 off=4 disallowed", insn: 1, kind: KindContext},
	{name: "ctx pointer variable", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 4), ebpf.Add64Reg(r1, r2), ebpf.LdxW(r0, r1, 0), ebpf.Exit())
	}, want: "variable ctx access var_off=(0x0; 0x4) disallowed", insn: 3, kind: KindContext},
	{name: "tc packet pointers from ctx", typ: progs.TypeSchedCLS, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 76), ebpf.LdxW(r3, r1, 80), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 14))
		a.Jump(ebpf.JgtReg(r4, r3, 0), "drop")
		a.Emit(ebpf.LdxH(r0, r2, 12), ebpf.Exit())
		a.Label("drop")
		a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
	}, noRun: true},
	{name: "socket filter packet pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 76), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "invalid bpf_context access off=76 size=4", insn: 0, kind: KindContext},
	// A context field of a kind the verifier does not know. The layout is
	// given explicitly, so the case does not depend on which program types
	// the default context tables cover.
	{name: "unmodelled context field", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{WithContext(&ctx.Layout{
		Type: progs.TypeSocketFilter, Struct: "test", Size: 8,
		Fields: []ctx.Field{{Name: "future", Off: 0, Size: 8, Kind: ctx.FieldKind(250), Read: true, Narrow: 1 << 3}},
	})}, want: "not implemented"},
	{name: "unsupported program type", typ: progs.TypeLWTSeg6Local, prog: exit0, want: "not implemented"},

	// ALU and pointer arithmetic.
	{name: "divide by zero constant", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Div64Imm(r0, 0), ebpf.Exit())
	}, want: "div by zero", insn: 1, kind: KindOther},
	{name: "invalid shift", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Lsh32Imm(r0, 32), ebpf.Exit())
	}, want: "invalid shift 32", insn: 1, kind: KindOther},
	{name: "pointer multiply", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mul64Imm(r1, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: onKernel(7, 3), want: "R1 pointer arithmetic with *= operator prohibited", insn: 0, kind: KindPointerArith},
	{name: "pointer and", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.And64Imm(r2, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: onKernel(7, 3), want: "R2 bitwise operator &= on pointer prohibited", insn: 1, kind: KindPointerArith},
	{name: "pointer 32-bit add", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add32Imm(r2, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 32-bit pointer arithmetic prohibited", insn: 1, kind: KindPointerArith},
	{name: "pointer negate", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Neg64(r1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{WithUnprivileged()}, want: "R1 pointer arithmetic prohibited", insn: 0, kind: KindPointerArith},
	{name: "pointer negate privileged", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Neg64(r1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "pointer plus pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Reg(r2, r1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 pointer += pointer prohibited", insn: 1, kind: KindPointerArith},
	{name: "pointer minus pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Sub64Reg(r2, r1), ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	}, noRun: true},
	{name: "scalar minus pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 10), ebpf.Sub64Reg(r2, r10), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R2 tried to subtract pointer from scalar", insn: 1, kind: KindPointerArith},
	{name: "scalar plus pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, -8), ebpf.Add64Reg(r2, r10), ebpf.StDW(r2, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "pointer arithmetic on null-able", prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.Add64Imm(r0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R0 pointer arithmetic on map_value_or_null prohibited, null-check it first", insn: 6, kind: KindPointerArith, opts: keyNotSettled},
	{name: "pointer arithmetic on map pointer", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Add64Imm(r1, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 pointer arithmetic on map_ptr prohibited", insn: 2, kind: KindPointerArith},
	{name: "pointer to scalar 32-bit move", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov32Reg(r2, r10), ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	}, noRun: true},
	{name: "pointer to scalar 32-bit move unprivileged", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov32Reg(r2, r10), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{WithUnprivileged()}, want: "R10 partial copy of pointer", insn: 0, kind: KindPointerArith},
	{name: "scalar arithmetic", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 3), ebpf.Mul64Imm(r0, 5), ebpf.Lsh64Imm(r0, 2), ebpf.Be(r0, 16), ebpf.MovSX64(r0, r0, 8),
			ebpf.SDiv64Imm(r0, 3), ebpf.Exit())
	}},
	{name: "atomic add on the stack", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 1), ebpf.Mov64Imm(r1, 2), ebpf.AtomicFetchAdd64(r10, r1, -8), ebpf.Mov64Reg(r0, r1), ebpf.Exit())
	}},
	{name: "atomic cmpxchg on map value", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r1, 5, 0), ebpf.Mov64Imm(r0, 0), ebpf.Mov64Imm(r2, 1), ebpf.AtomicCmpXchg32(r1, r2, 0), ebpf.Exit())
	}},
	{name: "atomic on ctx", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 1), ebpf.AtomicAdd32(r1, r2, 48), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "BPF_ATOMIC stores into R1 ctx is not allowed", insn: 1, kind: KindMemAccess},
	{name: "legacy load", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdAbsH(12), ebpf.Exit())
	}, noRun: true},
	{name: "legacy load clobbers", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdAbsH(12), ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	}, want: "R2 !read_ok", insn: 2, kind: KindUninit},
	{name: "legacy load without ctx in R6", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r6, 0), ebpf.LdAbsH(12), ebpf.Exit())
	}, want: "at the time of BPF_LD_ABS|IND R6 != pointer to skb", insn: 1, kind: KindContext},
	{name: "legacy load in xdp", typ: progs.TypeXDP, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdAbsH(12), ebpf.Exit())
	}, want: "BPF_LD_[ABS|IND] instructions not allowed for this program type", insn: 1, kind: KindOther},

	// Control flow.
	{name: "unreachable code", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "unreachable insn 2", insn: 2, kind: KindStructure},
	{name: "dead branch is verified lazily", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1))
		a.Jump(ebpf.JeqImm(r1, 1, 0), "out")
		a.Emit(ebpf.Mov64Reg(r0, r5))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "missing exit", prog: func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, 0)) },
		want: "does not end in exit", insn: 0, kind: KindStructure},
	{name: "bounded loop on 5.10", prog: countLoop(10), opts: []Option{k510}},
	{name: "bounded loop on latest", prog: countLoop(10)},
	{name: "loop back-edge on 4.19", prog: countLoop(10), opts: []Option{k419},
		want: "back-edge from insn 2 to 1", insn: 2, kind: KindLoop},
	{name: "infinite loop", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.LdxW(r1, r1, 0))
		a.Label("l")
		a.Jump(ebpf.JneImm(r1, 5, 0), "l")
		a.Emit(ebpf.Exit())
	}, want: "infinite loop detected at insn 2", insn: 2, kind: KindLoop},
	{name: "complexity limit", prog: countLoop(100), opts: []Option{WithComplexityLimit(50)},
		want: "BPF program is too large. Processed 51 insn", kind: KindComplexity, insn: 2},
	{name: "may_goto loop", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0))
		a.Label("l")
		a.Jump(ebpf.MayGoto(0), "done")
		a.Jump(ebpf.JA(0), "l")
		a.Label("done")
		a.Emit(ebpf.Exit())
	}, noRun: true},

	// Subprograms.
	{name: "bpf2bpf call", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1))
		a.Call("f")
		a.Emit(ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.Mov64Reg(r0, r1), ebpf.Add64Imm(r0, 1), ebpf.Exit())
	}},
	{name: "bpf2bpf callee-saved registers survive", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r1, 1))
		a.Call("f")
		a.Emit(ebpf.LdxW(r0, r6, 0), ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.Mov64Imm(r6, 7), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "bpf2bpf callee starts without callee-saved", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r6, 1), ebpf.Mov64Imm(r1, 1))
		a.Call("f")
		a.Emit(ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.Mov64Reg(r0, r6), ebpf.Exit())
	}, want: "R6 !read_ok", insn: 4, kind: KindUninit},
	{name: "bpf2bpf arguments are clobbered", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1))
		a.Call("f")
		a.Emit(ebpf.Mov64Reg(r0, r1), ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 !read_ok", insn: 2, kind: KindUninit},
	{name: "bpf2bpf stack pointer argument", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 7), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8))
		a.Call("f")
		a.Emit(ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.LdxDW(r0, r1, 0), ebpf.Exit())
	}},
	{name: "bpf2bpf return stack pointer", prog: func(a *ebpf.Assembler) {
		a.Call("f")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.Mov64Reg(r0, r10), ebpf.Exit())
	}, want: "cannot return stack pointer to the caller", insn: 4, kind: KindMemAccess},
	{name: "bpf2bpf combined stack too large", opts: onKernel(7, 3), prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -304, 1))
		a.Call("f")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.StDW(r10, -304, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "combined stack size of 2 calls is 640. Too large", insn: 1, kind: KindLimit},
	{name: "bpf2bpf call chain", prog: callChain(7), opts: []Option{k510}},
	{name: "bpf2bpf call chain too deep", prog: callChain(8), opts: []Option{k510},
		want: "the call stack of 9 frames is too deep", insn: 21, kind: KindLimit},
	{name: "bpf2bpf recursion on 4.19", prog: func(a *ebpf.Assembler) {
		a.Call("f")
		a.Emit(ebpf.Exit())
		a.Label("f")
		a.Call("f")
		a.Emit(ebpf.Exit())
	}, opts: []Option{k419}, want: "back-edge from insn 2 to 2", insn: 2, kind: KindLoop},
	{name: "unsupported on 4.19", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 1), ebpf.AtomicFetchAdd64(r10, r2, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, opts: []Option{k419}, want: "requires kernel", insn: 1, kind: KindUnsupported},
}

// xdpData builds an XDP program that checks n bytes of the packet and then
// reads the byte at off.
func xdpCheck(n int32, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r3, r1, 4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, n))
		a.Jump(ebpf.JgtReg(r4, r3, 0), "drop")
		a.Emit(ebpf.LdxB(r0, r2, off), ebpf.Exit())
		a.Label("drop")
		a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
	}
}

// countLoop counts r1 up to n.
func countLoop(n int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0))
		a.Label("l")
		a.Emit(ebpf.Add64Imm(r1, 1))
		a.Jump(ebpf.JltImm(r1, n, 0), "l")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// callChain builds a main program that calls f1, which calls f2, and so on
// for n subprograms.
func callChain(n int) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Call("f1")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		for i := 1; i <= n; i++ {
			a.Label(fmt.Sprintf("f%d", i))
			if i < n {
				a.Call(fmt.Sprintf("f%d", i+1))
			}
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
}

func (c walkCase) program(t testing.TB) *Program {
	typ := c.typ
	if typ == 0 {
		typ = progs.TypeSocketFilter
	}
	p := &Program{Instructions: build(t, c.prog), Type: typ, Maps: testMaps(), GPL: c.gpl, Flags: c.flags,
		Externs: testExterns}
	if c.intFuncs {
		return intFuncs(p)
	}
	return callbackFuncs(p)
}

func TestWalk(t *testing.T) { runWalkCases(t, walkCases) }

// runWalkCases verifies each case and checks the verdict it wants.
func runWalkCases(t *testing.T, cases []walkCase) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { checkWalk(t, c, c.program(t)) })
	}
}

// checkWalk verifies p and checks the verdict that c wants.
func checkWalk(t *testing.T, c walkCase, p *Program) {
	t.Helper()
	res, err := Verify(p, c.opts...)
	if c.want == "" {
		if err != nil {
			t.Fatalf("rejected: %v", err)
		}
		if res.Processed == 0 {
			t.Error("no instruction processed")
		}
		return
	}
	if err == nil {
		t.Fatalf("accepted, want %q", c.want)
	}
	if c.want == "not implemented" {
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("got %v, want ErrNotImplemented", err)
		}
		return
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not an *Error", err)
	}
	if !strings.Contains(e.Msg, c.want) {
		t.Errorf("message %q does not contain %q", e.Msg, c.want)
	}
	if e.Insn != c.insn {
		t.Errorf("insn %d, want %d (%v)", e.Insn, c.insn, e)
	}
	if e.Kind != c.kind {
		t.Errorf("kind %v, want %v (%v)", e.Kind, c.kind, e)
	}
}

func TestWalkPruning(t *testing.T) {
	const diamonds = 20
	insns := build(t, func(a *ebpf.Assembler) {
		for i := range diamonds {
			a.Emit(ebpf.LdxW(r3, r1, 0))
			a.Jump(ebpf.JgtImm(r3, 100, 0), fmt.Sprintf("b%d", i))
			a.Emit(ebpf.Mov64Imm(r2, 1))
			a.Jump(ebpf.JA(0), fmt.Sprintf("j%d", i))
			a.Label(fmt.Sprintf("b%d", i))
			a.Emit(ebpf.Mov64Imm(r2, 2))
			a.Label(fmt.Sprintf("j%d", i))
		}
		a.Emit(ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	})
	res, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter})
	if err != nil {
		t.Fatal(err)
	}
	if res.Processed >= 20*diamonds*8 {
		t.Errorf("processed %d instructions, pruning did not work", res.Processed)
	}
	if res.States == 0 || res.PeakStates == 0 {
		t.Errorf("no states stored: %+v", res)
	}
	t.Logf("%d diamonds: processed %d, %d states", diamonds, res.Processed, res.States)
}

func TestWalkResult(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -64, 1))
		a.Call("f")
		a.Emit(ebpf.Exit())
		a.Label("f")
		a.Emit(ebpf.StDW(r10, -8, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	res, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.StackDepth) != 2 || res.StackDepth[0] != 64 || res.StackDepth[1] != 8 {
		t.Errorf("stack depth %v, want [64 8]", res.StackDepth)
	}
}

func TestWalkLog(t *testing.T) {
	var buf bytes.Buffer
	insns := build(t, exit0)
	if _, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter}, WithLog(&buf)); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{"0: (b7)", "1: (95) exit ;"} {
		if !strings.Contains(got, want) {
			t.Errorf("log lacks %q:\n%s", want, got)
		}
	}
}

func TestWalkErrorLine(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Mov64Reg(r0, r5), ebpf.Exit())
	})
	lines := []LineInfo{{Insn: 0, File: "a.c", Line: 3}, {Insn: 1, File: "a.c", Line: 7}}
	_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter, Lines: lines})
	var e *Error
	if !errors.As(err, &e) || e.Line == nil || e.Line.Line != 7 {
		t.Fatalf("got %v, want an error at a.c:7", err)
	}
}

func TestWalkCustomHelpers(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) { a.Emit(ebpf.CallImm(hKtime), ebpf.Exit()) })
	table := builtinTable{hKtime: {ID: hKtime, Name: "ktime_get_ns", Ret: ebpf.RetVoid}}
	_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter}, WithHelpers(table))
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindUninit {
		t.Fatalf("got %v, want R0 !read_ok", err)
	}
}

func TestSupported(t *testing.T) {
	for _, typ := range []progs.Type{progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeXDP,
		progs.TypeCgroupSKB, progs.TypeCgroupSock, progs.TypeCgroupSockAddr, progs.TypeCgroupDevice,
		progs.TypeLWTIn, progs.TypeLWTOut, progs.TypeLWTXmit, progs.TypeKprobe, progs.TypeTracepoint, progs.TypeRawTracepoint, progs.TypePerfEvent,
		progs.TypeRawTracepointWritable, progs.TypeFlowDissector,
		progs.TypeSKSKB, progs.TypeSKMsg, progs.TypeSKReuseport, progs.TypeSKLookup, progs.TypeSockOps} {
		if !Supported(typ) {
			t.Errorf("Supported(%v) = false", typ)
		}
	}
	// A type without the rules of its own stays unsupported.
	if Supported(progs.TypeLWTSeg6Local) {
		t.Error("Supported(lwt_seg6local) = true")
	}
}

func TestCgroupTypes(t *testing.T) {
	ret := func(v int32) []ebpf.Instruction {
		return build(t, func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, v), ebpf.Exit()) })
	}
	readCtx := build(t, func(a *ebpf.Assembler) { a.Emit(ebpf.LdxW(r0, r1, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()) })
	connect := progs.AttachCgroupInet4Connect
	getsockopt, setsockopt := progs.AttachCgroupGetsockopt, progs.AttachCgroupSetsockopt
	// ctxStore stores a word at off of the context and allows.
	ctxStore := func(off int16) []ebpf.Instruction {
		return build(t, func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.StxW(r1, r2, off), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
		})
	}
	// optvalWrite bounds-checks one byte of the option's value and writes it.
	optvalWrite := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 8), ebpf.LdxDW(r3, r1, 16), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
			ebpf.JgtReg(r4, r3, 1), ebpf.StB(r2, 0, 7), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	})
	for _, tc := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		insns  []ebpf.Instruction
		want   string
		unimpl bool
	}{
		{name: "sock allows", typ: progs.TypeCgroupSock, insns: ret(1)},
		{name: "sock returns 2", typ: progs.TypeCgroupSock, insns: ret(2),
			want: "At program exit the register R0 has smin=2 smax=2 should have been in [0, 1]"},
		{name: "sock_addr connect denies", typ: progs.TypeCgroupSockAddr, attach: connect, insns: ret(0)},
		{name: "sock_addr connect returns 3", typ: progs.TypeCgroupSockAddr, attach: connect, insns: ret(3),
			want: "should have been in [0, 1]"},
		{name: "device allows", typ: progs.TypeCgroupDevice, insns: ret(1)},
		{name: "device context", typ: progs.TypeCgroupDevice, insns: readCtx},
		{name: "device context write", typ: progs.TypeCgroupDevice, insns: ctxStore(4),
			want: "invalid bpf_context access off=4 size=4"},
		{name: "sysctl file_pos write", typ: progs.TypeCgroupSysctl, insns: ctxStore(4)},
		{name: "sysctl write field write", typ: progs.TypeCgroupSysctl, insns: ctxStore(0),
			want: "invalid bpf_context access off=0 size=4"},
		{name: "getsockopt retval write", typ: progs.TypeCgroupSockopt, attach: getsockopt, insns: ctxStore(36)},
		{name: "setsockopt retval write", typ: progs.TypeCgroupSockopt, attach: setsockopt, insns: ctxStore(36),
			want: "invalid bpf_context access off=36 size=4"},
		{name: "setsockopt level write", typ: progs.TypeCgroupSockopt, attach: setsockopt, insns: ctxStore(24)},
		{name: "getsockopt optval write", typ: progs.TypeCgroupSockopt, attach: getsockopt, insns: optvalWrite},
		{name: "sockopt without a hook", typ: progs.TypeCgroupSockopt, insns: readCtx, unimpl: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(&Program{Instructions: tc.insns, Type: tc.typ, AttachType: tc.attach, GPL: true})
			switch {
			case tc.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestNullMemArgNeedsZeroSize checks that a NULL or scalar pointer passed
// for memory that may be NULL is accepted only with a size of zero.
func TestNullMemArgNeedsZeroSize(t *testing.T) {
	const id = hKtime // a known ID, with a prototype of the test's own
	table := builtinTable{id: {ID: id, Name: "test_mem_or_null", Ret: ebpf.RetInteger,
		Args: [5]ebpf.ArgKind{ebpf.ArgPtrToMemOrNull, ebpf.ArgConstSizeOrZero}}}
	for _, tc := range []struct {
		name      string
		ptr, size int32
		ok        bool
	}{
		{"null and zero size", 0, 0, true},
		{"null and size 8", 0, 8, false},
		{"scalar and size 8", 5, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Imm(r1, tc.ptr), ebpf.Mov64Imm(r2, tc.size), ebpf.CallImm(id), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSocketFilter}, WithHelpers(table))
			if tc.ok && err != nil {
				t.Fatalf("rejected: %v", err)
			}
			var e *Error
			if !tc.ok && (!errors.As(err, &e) || e.Kind != KindHelper) {
				t.Fatalf("got %v, want a helper argument error", err)
			}
		})
	}
}

// TestWalkTimeRules checks rules the kernel applies only on the paths it
// walks, and the bounds it gives helper results.
func TestWalkTimeRules(t *testing.T) {
	const (
		hPrandom         = 7
		hGetStack        = 67
		hSendSignal      = 109
		hProbeReadKernel = 113
	)
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)
		opts []Option
		want string
	}{
		// probe_read_kernel came in Linux 5.5.
		{name: "missing helper on a dead path", opts: []Option{v(5, 4)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 1), ebpf.CallImm(hProbeReadKernel), ebpf.Exit())
		}},
		{name: "missing helper on a live path", opts: []Option{v(5, 4)}, want: "invalid func probe_read_kernel#113",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.JneImm(r0, 0, 1), ebpf.CallImm(hProbeReadKernel), ebpf.Exit())
			}},
		// The walk gives up at send_signal, which has no prototype, so the
		// missing helper after it decides.
		{name: "missing helper after an open verdict", opts: []Option{v(6, 1)}, want: "invalid func",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.CallImm(hSendSignal), ebpf.CallImm(1000), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			}},
		// A counter that narrows on each turn is no infinite loop on any
		// release.
		{name: "loop up from an unknown value before Linux 6.12", opts: []Option{v(5, 15)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hPrandom), ebpf.Add64Imm(r0, 1), ebpf.JltImm(r0, 4, -2), ebpf.Exit())
		}},
		{name: "loop up from an unknown value", opts: []Option{v(6, 12)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hPrandom), ebpf.Add64Imm(r0, 1), ebpf.JltImm(r0, 4, -2), ebpf.Exit())
		}},
		{name: "loop that comes back unchanged before Linux 6.12", opts: []Option{v(5, 15)},
			want: "infinite loop detected", prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, -1), ebpf.Exit())
			}},
		// get_stack returns at most its size: the branch above 24 is
		// never taken.
		{name: "get_stack result bounded by its size", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -64), ebpf.Mov64Imm(r3, 24), ebpf.Mov64Imm(r4, 0),
				ebpf.CallImm(hGetStack), ebpf.JsgtImm(r0, 24, 1), ebpf.Exit(), ebpf.Mov64Reg(r0, r5), ebpf.Exit())
		}},
		// A negative result is an errno from Linux 5.10.
		{name: "get_stack result below the last errno", opts: []Option{v(5, 10)}, prog: stackBelow(-4095)},
		{name: "get_stack result of the last errno", opts: []Option{v(5, 10)}, want: "R5 !read_ok", prog: stackBelow(-4094)},
		{name: "get_stack result below the last errno on 5.4", opts: []Option{v(5, 4)}, want: "R5 !read_ok", prog: stackBelow(-4095)},
		{name: "get_stack result may be negative", want: "R5 !read_ok", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -64), ebpf.Mov64Imm(r3, 24), ebpf.Mov64Imm(r4, 0),
				ebpf.CallImm(hGetStack), ebpf.JsgeImm(r0, 0, 1), ebpf.Mov64Reg(r0, r5), ebpf.Exit())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeTracepoint, GPL: true}
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// stackBelow reads R5, which bpf_get_stack leaves unset, when the result of
// the call is below floor.
func stackBelow(floor int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -64), ebpf.Mov64Imm(r3, 24), ebpf.Mov64Imm(r4, 0),
			ebpf.CallImm(ebpf.HelperGetStack), ebpf.JsgeImm(r0, floor, 1), ebpf.Mov64Reg(r0, r5), ebpf.Exit())
	}
}

// TestStackAndCallRules checks rules on the stack, subprogram returns, tail
// calls and may_goto that differ between releases.
func TestStackAndCallRules(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	// useR2 adds R2 to a pointer into the 16-byte value of map 0, which
	// needs R2 bounded.
	useR2 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r9, r2))
		lookup(a, 0)
		a.Emit(ebpf.JeqImm(r0, 0, 2), ebpf.Add64Reg(r0, r9), ebpf.LdxB(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	// tailSub calls a subprogram that makes a tail call and returns 1,
	// then indexes map 0 with the result.
	tailSub := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallRel(12), ebpf.Mov64Reg(r9, r0))
		lookup(a, 0)
		a.Emit(ebpf.JeqImm(r0, 0, 2), ebpf.Add64Reg(r0, r9), ebpf.LdxB(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}
	for _, tc := range []struct {
		name   string
		prog   func(a *ebpf.Assembler)
		opts   []Option
		want   string
		unimpl bool
	}{
		// The high half of a spilled nonzero constant is unknown.
		{name: "read inside a constant spill", want: "unbounded memory access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdImm64(r1, 0x1_0000_0000), ebpf.StxDW(r10, r1, -16), ebpf.LdxW(r2, r10, -12))
			useR2(a)
		}},
		// A narrow zero spill next to zero bytes reads as zero except on
		// Linux 6.6 to 7.2.
		{name: "zero spill next to zero bytes", opts: []Option{v(6, 1)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(r10, -12, 0), ebpf.Mov64Imm(r1, 0), ebpf.StxW(r10, r1, -16), ebpf.LdxDW(r2, r10, -16))
			useR2(a)
		}},
		{name: "zero spill next to zero bytes on 6.12", opts: []Option{v(6, 12)}, want: "unbounded min value",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.StW(r10, -12, 0), ebpf.Mov64Imm(r1, 0), ebpf.StxW(r10, r1, -16), ebpf.LdxDW(r2, r10, -16))
				useR2(a)
			}},
		{name: "stored immediate", opts: []Option{v(5, 10)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -16, 1), ebpf.LdxDW(r2, r10, -16))
			useR2(a)
		}},
		{name: "stored immediate on 5.4", opts: []Option{v(5, 4)}, want: "unbounded min value", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -16, 1), ebpf.LdxDW(r2, r10, -16))
			useR2(a)
		}},
		{name: "atomic fetch of a spilled constant", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 8), ebpf.StxDW(r10, r1, -16), ebpf.Mov64Imm(r2, 0), ebpf.AtomicFetchAdd64(r10, r2, -16))
			useR2(a)
		}},
		{name: "variable stack access on 5.4", opts: []Option{v(5, 4)}, want: "variable stack access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 4), ebpf.Mov64Reg(r1, r10), ebpf.Add64Reg(r1, r0),
				ebpf.StW(r1, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "variable write over part of a spill", opts: []Option{v(6, 6)}, unimpl: true, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -16, 1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 4), ebpf.Mov64Reg(r1, r10),
				ebpf.Add64Reg(r1, r0), ebpf.StW(r1, -12, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		// A subprogram need not set R0 when its caller does not read it.
		{name: "subprogram without a result", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Exit())
		}},
		{name: "subprogram result read", want: "R0 !read_ok", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallRel(1), ebpf.Exit(), ebpf.Exit())
		}},
		{name: "tail call in a subprogram on 6.12", opts: []Option{v(6, 12)}, prog: tailSub},
		{name: "tail call in a subprogram on 6.18", opts: []Option{v(6, 18)}, want: "unbounded min value", prog: tailSub},
		{name: "tail call in a subprogram", opts: []Option{v(6, 13)}, want: "unbounded min value", prog: tailSub},
		{name: "tail call next to subprograms on 5.4", opts: []Option{v(5, 4)},
			want: "tail_calls are not allowed in programs with bpf-to-bpf calls", prog: tailSub},
		{name: "may_goto to the next instruction on 6.12", opts: []Option{v(6, 12)}, want: "invalid may_goto off 0",
			prog: func(a *ebpf.Assembler) { a.Emit(ebpf.MayGoto(0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }},
		{name: "may_goto to the next instruction", opts: []Option{v(6, 14)},
			prog: func(a *ebpf.Assembler) { a.Emit(ebpf.MayGoto(0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := intFuncs(&Program{Instructions: build(t, tc.prog), Type: progs.TypeKprobe, Maps: testMaps(), GPL: true})
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.unimpl:
				t.Log(err)
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestPerfEvent checks the context and helpers of perf_event programs on
// x86_64, where struct bpf_perf_event_data is pt_regs (168 bytes), then
// sample_period and addr.
func TestPerfEvent(t *testing.T) {
	const (
		samplePeriod      = 168
		readBranchRecords = 119
	)
	v73 := WithKernel(bpf.KernelVersion{Major: 7, Minor: 3})
	for _, tc := range []struct {
		name string
		typ  progs.Type
		prog func(a *ebpf.Assembler)
		want string
	}{
		{name: "register read", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r0, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "narrow register read", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r0, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "narrow sample_period read", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r0, r1, samplePeriod+4), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "store to the context", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r1, samplePeriod, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "read past the end", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r0, r1, samplePeriod+16), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		// The helper is open to perf_event programs, but has no prototype
		// to judge its arguments by.
		{name: "branch records", want: "not implemented", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
				ebpf.CallImm(readBranchRecords), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "branch records in a kprobe", typ: progs.TypeKprobe, want: "program of this type cannot use helper",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
					ebpf.CallImm(readBranchRecords), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			typ := tc.typ
			if typ == progs.TypeUnspec {
				typ = progs.TypePerfEvent
			}
			p := &Program{Instructions: build(t, tc.prog), Type: typ, GPL: true}
			_, err := Verify(p, v73)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestTracepointBuffer checks the buffer a raw_tracepoint_writable program
// finds in args[0]: any access at a constant offset that is not negative,
// nothing else, and a spill of the pointer kept only from Linux 7.3.
func TestTracepointBuffer(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	for _, tc := range []struct {
		name string
		opts []Option
		prog func(a *ebpf.Assembler)
		want string
	}{
		{name: "read and write", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.LdxW(r0, r6, 12), ebpf.StxDW(r6, r0, 64), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "narrow load of the pointer", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r6, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "negative offset", want: "invalid tracepoint buffer access: off=-8, size=8", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.Add64Imm(r6, -8), ebpf.LdxDW(r0, r6, 0), ebpf.Exit())
		}},
		{name: "variable offset", want: "invalid variable buffer offset: off=0", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.CallImm(7), ebpf.And64Imm(r0, 8), ebpf.Add64Reg(r6, r0),
				ebpf.StDW(r6, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "spilled pointer", opts: []Option{v(7, 3)}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.StxDW(r10, r6, -8), ebpf.LdxDW(r7, r10, -8),
				ebpf.StDW(r7, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "spilled pointer before Linux 7.3", opts: []Option{v(7, 2)}, want: "invalid mem access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.StxDW(r10, r6, -8), ebpf.LdxDW(r7, r10, -8),
				ebpf.StDW(r7, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "pointer to a helper", want: "type=tp_buffer", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r1, r1, 0), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0),
				ebpf.CallImm(hProbeRead), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeRawTracepointWritable, GPL: true}
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestConstString checks the string arguments of strncmp and snprintf: a
// constant offset into a frozen read-only array, holding a NUL.
func TestConstString(t *testing.T) {
	const (
		hSnprintf = 165
		hStrncmp  = 182
	)
	rodata := func(frozen bool, value string) MapSpec {
		return MapSpec{
			Name: ".rodata", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(len(value)), MaxEntries: 1,
			Flags: mapFlagRdonlyProg, Frozen: frozen, Value: []byte(value),
		}
	}
	// strncmp compares 4 stack bytes with the string at offset off of map 0.
	strncmp := func(off uint32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 4),
				ebpf.LdMapValue(r3, 0, off), ebpf.CallImm(hStrncmp), ebpf.Exit())
		}
	}
	for _, tc := range []struct {
		name   string
		m      MapSpec
		prog   func(a *ebpf.Assembler)
		want   string
		unimpl bool
	}{
		{name: "string in .rodata", m: rodata(true, "abc\x00"), prog: strncmp(0)},
		{name: "string at an offset", m: rodata(true, "xx\x00abc\x00"), prog: strncmp(3)},
		{name: "map not frozen", m: rodata(false, "abc\x00"), prog: strncmp(0), unimpl: true},
		{name: "no NUL after the offset", m: rodata(true, "ab\x00cd"), prog: strncmp(3), unimpl: true},
		{name: "string on the stack", m: rodata(true, "abc\x00"), unimpl: true, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 4),
				ebpf.Mov64Reg(r3, r1), ebpf.CallImm(hStrncmp), ebpf.Exit())
		}},
		// The format is checked after the arguments, which is not modelled.
		{name: "snprintf", m: rodata(true, "%d\x00"), unimpl: true, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.LdMapValue(r3, 0, 0),
				ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hSnprintf), ebpf.Exit())
		}},
		{name: "snprintf with the context for data", m: rodata(true, "%d\x00"), want: "R4 type=ctx", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r4, r1), ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.LdMapValue(r3, 0, 0),
				ebpf.Mov64Imm(r5, 8), ebpf.CallImm(hSnprintf), ebpf.Exit())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeKprobe, Maps: []MapSpec{tc.m}, GPL: true}
			_, err := Verify(p)
			switch {
			case tc.unimpl:
				t.Log(err)
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestFlowDissector checks the context of a flow dissector, data, data_end
// and flow_keys of __sk_buff, and the struct bpf_flow_keys it fills.
func TestFlowDissector(t *testing.T) {
	const (
		skbData     = 76
		skbFlowKeys = 144
		hMapDelete  = 3
	)
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	// keys loads the flow keys pointer into R2, then runs body.
	keys := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r2, r1, skbFlowKeys))
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	// sockmapDelete deletes key 0 from a sockmap.
	sockmapDelete := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.StW(r10, -4, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapDelete), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	// varKeys moves the flow keys pointer by 0 or 8 and stores through it.
	varKeys := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(7), ebpf.LdxDW(r2, r6, skbFlowKeys), ebpf.And64Imm(r0, 8),
			ebpf.Add64Reg(r2, r0), ebpf.StW(r2, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	sockmap := []MapSpec{{Name: "sockmap", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 1}}
	for _, tc := range []struct {
		name   string
		opts   []Option
		maps   []MapSpec
		prog   func(a *ebpf.Assembler)
		want   string
		unimpl bool
	}{
		{name: "packet read", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r2, r1, skbData), ebpf.LdxW(r3, r1, skbData+4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
				ebpf.JgtReg(r4, r3, 1), ebpf.LdxB(r0, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "packet write", want: "cannot write into packet", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r2, r1, skbData), ebpf.LdxW(r3, r1, skbData+4), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
				ebpf.JgtReg(r4, r3, 1), ebpf.StB(r2, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "narrow read of data", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxH(r2, r1, skbData), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "other field", want: "invalid bpf_context access", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "last flow key", prog: keys(ebpf.StW(r2, 52, 0), ebpf.LdxW(r3, r2, 52))},
		{name: "past the flow keys", want: "invalid access to flow keys off=56 size=1", prog: keys(ebpf.StB(r2, 56, 0))},
		{name: "constant offset", prog: keys(ebpf.Add64Imm(r2, 48), ebpf.StW(r2, 4, 0))},
		{name: "constant offset past the end", want: "invalid access to flow keys off=56 size=4",
			prog: keys(ebpf.Add64Imm(r2, 48), ebpf.StW(r2, 8, 0))},
		{name: "variable offset", opts: []Option{v(5, 15)}, want: "R2 pointer arithmetic on flow_keys prohibited", prog: varKeys},
		{name: "variable offset before Linux 5.15", opts: []Option{v(5, 10)}, unimpl: true, prog: varKeys},
		{name: "atomic", want: "BPF_ATOMIC stores into R2 flow_keys is not allowed",
			prog: keys(ebpf.Mov64Imm(r3, 1), ebpf.AtomicAdd64(r2, r3, 0))},
		{name: "sockmap delete on 7.2", opts: []Option{v(7, 2)}, maps: sockmap, prog: sockmapDelete},
		{name: "sockmap delete on 7.3", opts: []Option{v(7, 3)}, maps: sockmap, want: "cannot pass map_type", prog: sockmapDelete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeFlowDissector, Maps: tc.maps, GPL: true}
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestReleaseRules covers rules that tie a judgement to a kernel release.
func TestReleaseRules(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	// useR2 adds R2 to a pointer into the 16-byte value of map 0, which
	// needs R2 bounded and small.
	useR2 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r9, r2))
		lookup(a, 0)
		a.Emit(ebpf.JeqImm(r0, 0, 2), ebpf.Add64Reg(r0, r9), ebpf.LdxB(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	xor := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Xor64Imm(r2, 1))
		useR2(a)
	}
	// jmp32 makes R0 a value whose low half is 1, then reads R4, which
	// is never set, where that low half is not 1.
	jmp32 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.Lsh64Imm(r0, 32), ebpf.Or64Imm(r0, 1), ebpf.Jne32Imm(r0, 1, 2),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r0, r4), ebpf.Exit())
	}
	// narrow32 reads R4 only where a value below 4 is not below 4.
	narrow32 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.And32Imm(r0, 3), ebpf.Jlt32Imm(r0, 4, 2), ebpf.Mov64Reg(r0, r4), ebpf.Exit(),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	ptrKey := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.StxDW(r10, r1, -16), ebpf.LdMapFD(r1, 1), ebpf.Mov64Reg(r2, r10),
			ebpf.Add64Imm(r2, -16), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	sub32 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Mov64Imm(r2, 0), ebpf.Sub32Reg(r1, r2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	selfCmp := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.JgeReg(r0, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	// tailStore hands the subprogram a pointer to a caller slot that
	// holds 100. The subprogram makes a tail call, then stores 1 there,
	// and the caller indexes map 0 with the slot. Where the tail call
	// succeeds, the slot still holds 100.
	tailStore := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.StDW(r10, -16, 100), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Reg(r2, r10),
			ebpf.Add64Imm(r2, -16), ebpf.CallRel(13), ebpf.LdxDW(r2, r10, -16))
		useR2(a)
		a.Emit(ebpf.Mov64Reg(r6, r2), ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall),
			ebpf.StDW(r6, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	// frameLoop passes a caller slot holding 0 to a subprogram that
	// loops until the slot R1 points to is nonzero, pointing R1 at its own
	// slot, which holds 3, after the first round.
	frameLoop := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.CallRel(1), ebpf.Exit(),
			ebpf.StDW(r10, -16, 3), ebpf.LdxDW(r0, r1, 0), ebpf.JneImm(r0, 0, 3), ebpf.Mov64Reg(r1, r10),
			ebpf.Add64Imm(r1, -16), ebpf.JA(-5), ebpf.Exit())
	}
	for _, tc := range []struct {
		name   string
		prog   func(a *ebpf.Assembler)
		opts   []Option
		want   string
		unimpl bool
	}{
		{name: "xor of constants", opts: []Option{v(5, 10)}, prog: xor},
		{name: "xor of constants on 5.4", opts: []Option{v(5, 4)}, want: "unbounded", prog: xor},
		{name: "32-bit jump on a known low half", opts: []Option{v(5, 10)}, prog: jmp32},
		{name: "32-bit jump on a known low half on 5.4", opts: []Option{v(5, 4)}, want: "R4 !read_ok", prog: jmp32},
		{name: "32-bit jump on a 32-bit value on 5.4", opts: []Option{v(5, 4)}, prog: narrow32},
		{name: "spilled pointer as helper memory", opts: []Option{v(5, 10)}, prog: ptrKey},
		{name: "spilled pointer as helper memory on 5.4", opts: []Option{v(5, 4)},
			want: "invalid indirect read from stack", prog: ptrKey},
		{name: "32-bit subtraction from a pointer", opts: []Option{v(5, 10)}, prog: sub32},
		{name: "32-bit subtraction from a pointer on 5.4", opts: []Option{v(5, 4)},
			want: "32-bit pointer arithmetic prohibited", prog: sub32},
		{name: "register compared with itself", opts: []Option{v(6, 18)}, prog: selfCmp},
		{name: "register compared with itself on 6.12", opts: []Option{v(6, 12)}, unimpl: true, prog: selfCmp},
		{name: "store after a tail call", opts: []Option{v(6, 12)}, prog: tailStore},
		{name: "store after a tail call on 6.18", opts: []Option{v(6, 18)}, want: "invalid access to map value",
			prog: tailStore},
		{name: "loop over slots of two frames", opts: []Option{v(7, 3)}, prog: frameLoop},
		{name: "loop over slots of two frames on 7.1", opts: []Option{v(7, 1)}, want: "infinite loop detected",
			prog: frameLoop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := intFuncs(&Program{Instructions: build(t, tc.prog), Type: progs.TypeKprobe, Maps: testMaps(), GPL: true})
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
