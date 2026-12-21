package verifier

import (
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

// Indexes of testMaps.
const (
	mapArr  = 0
	mapRing = 3
)

// dynOff is where the tests keep their dynptr.
const dynOff = -32

// at sets register r to fp+off.
func at(r ebpf.Register, off int32) []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Reg(r, r10), ebpf.Add64Imm(r, off)}
}

// localDynptr looks up the 16-byte value of arr into R6, returns when there
// is none, and makes a dynptr over its first size bytes at fp+dynOff.
func localDynptr(size int32) []ebpf.Instruction { return localDynptrAt(size, dynOff) }

// localDynptrAt is localDynptr with the dynptr at fp+off.
func localDynptrAt(size, off int32) []ebpf.Instruction {
	out := []ebpf.Instruction{ebpf.LdMapFD(r1, mapArr), ebpf.StW(r10, -4, 0)}
	out = append(out, at(r2, -4)...)
	out = append(out, ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		ebpf.Mov64Reg(r6, r0), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, 0))
	return append(append(out, at(r4, off)...), ebpf.CallImm(helperDynptrFromMem))
}

// ringDynptr reserves 16 bytes of the ring buffer as a dynptr at fp+dynOff.
func ringDynptr() []ebpf.Instruction {
	out := []ebpf.Instruction{ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0)}
	return append(append(out, at(r4, dynOff)...), ebpf.CallImm(helperRingbufReserveDynptr))
}

// fromMemAt makes a dynptr at fp+off over the 16 bytes R6 points to.
func fromMemAt(off int32) []ebpf.Instruction {
	return slices.Concat(ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0)), at(r4, off),
		ins(ebpf.CallImm(helperDynptrFromMem)))
}

// twoPaths looks up the value of arr into R6, then on one path makes
// dynptrs at the offsets in a, on the other at those in b, and reads the
// dynptr at fp+dynOff where the paths meet.
func twoPaths(a, b []int32) func(*ebpf.Assembler) {
	return func(as *ebpf.Assembler) {
		as.Emit(ebpf.LdxW(r7, r1, 0))
		as.Emit(localDynptr(16)[:10]...)
		as.Jump(ebpf.JeqImm(r7, 0, 0), "b")
		for _, off := range a {
			as.Emit(fromMemAt(off)...)
		}
		as.Jump(ebpf.JA(0), "join")
		as.Label("b")
		for _, off := range b {
			as.Emit(fromMemAt(off)...)
		}
		as.Label("join")
		as.Emit(dynRead(8)...)
		exit0(as)
	}
}

// dynCall calls helper h with the dynptr at fp+dynOff in R1 and flags 0 in
// R2, as submit and discard take them.
func dynCall(h int32) []ebpf.Instruction {
	return append(at(r1, dynOff), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(h))
}

// dynData calls bpf_dynptr_data on the dynptr for size bytes at offset 0.
func dynData(size int32) []ebpf.Instruction {
	return append(at(r1, dynOff), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, size), ebpf.CallImm(helperDynptrData))
}

// dynRead reads size bytes of the dynptr into fp-8.
func dynRead(size int32) []ebpf.Instruction {
	out := append(at(r1, -8), ebpf.Mov64Imm(r2, size))
	return append(append(out, at(r3, dynOff)...), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0),
		ebpf.CallImm(helperDynptrRead))
}

// dynProg runs the parts in order and returns 0.
func dynProg(parts ...[]ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(slices.Concat(parts...)...)
		exit0(a)
	}
}

// ins makes a part of single instructions.
func ins(in ...ebpf.Instruction) []ebpf.Instruction { return in }

var dynptrCases = []walkCase{
	{name: "read a local dynptr", prog: dynProg(localDynptr(16), dynRead(8))},
	{name: "write a local dynptr", prog: dynProg(localDynptr(16), ins(ebpf.StDW(r10, -8, 1)), at(r1, dynOff),
		ins(ebpf.Mov64Imm(r2, 0)), at(r3, -8), ins(ebpf.Mov64Imm(r4, 8), ebpf.Mov64Imm(r5, 0),
			ebpf.CallImm(helperDynptrWrite)))},
	{name: "write from unwritten memory", prog: dynProg(localDynptr(16), at(r1, dynOff),
		ins(ebpf.Mov64Imm(r2, 0)), at(r3, -8), ins(ebpf.Mov64Imm(r4, 8), ebpf.Mov64Imm(r5, 0),
			ebpf.CallImm(helperDynptrWrite))),
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 6})}, want: "invalid indirect read from stack R3 off -8+0 size 8",
		insn: 23, kind: KindUninit},
	{name: "read past the destination", prog: dynProg(localDynptr(16), dynRead(16)),
		want: "invalid indirect access to stack R1 off=-8 size=16", insn: 23, kind: KindMemAccess},
	{name: "data of a local dynptr", prog: dynProg(localDynptr(16), dynData(8),
		ins(ebpf.JeqImm(r0, 0, 2), ebpf.LdxDW(r1, r0, 0), ebpf.StDW(r0, 0, 1)))},
	{name: "data past its length", prog: dynProg(localDynptr(16), dynData(8),
		ins(ebpf.JeqImm(r0, 0, 1), ebpf.LdxW(r1, r0, 6))),
		want: "invalid access to memory, mem_size=8 off=6 size=4", insn: 22, kind: KindMemAccess},
	{name: "data without a null check", prog: dynProg(localDynptr(16), dynData(8), ins(ebpf.LdxDW(r1, r0, 0))),
		want: "R0 invalid mem access 'mem_or_null'", insn: 21, kind: KindMemAccess},
	{name: "data of a variable length", prog: dynProg(localDynptr(16), at(r1, dynOff),
		ins(ebpf.Mov64Imm(r2, 0), ebpf.LdxB(r3, r6, 0), ebpf.CallImm(helperDynptrData))),
		want: "R3 is not a known constant", insn: 20, kind: KindHelper},
	{name: "dynptr over more than the value", prog: dynProg(localDynptr(32)),
		want: "invalid access to map value, value_size=16 off=0 size=32", insn: 15, kind: KindMemAccess},
	{name: "dynptr over the stack", prog: dynProg(at(r1, -8), ins(ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0)),
		at(r4, dynOff), ins(ebpf.CallImm(helperDynptrFromMem))), want: "not implemented"},
	{name: "dynptr made twice", prog: dynProg(localDynptr(16), ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 8),
		ebpf.Mov64Imm(r3, 0)), at(r4, dynOff), ins(ebpf.CallImm(helperDynptrFromMem))), want: "not implemented"},
	{name: "dynptr at an unaligned offset", prog: dynProg(ins(ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0)), at(r4, -28), ins(ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "cannot pass in dynptr at an offset=-28", insn: 6, kind: KindHelper},
	{name: "dynptr at a variable offset", prog: dynProg(ins(ebpf.LdxW(r4, r1, 0), ebpf.And64Imm(r4, 8),
		ebpf.Add64Reg(r4, r10), ebpf.Add64Imm(r4, -32), ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "dynptr has to be at a constant offset", insn: 8, kind: KindHelper},
	{name: "dynptr at a variable offset on Linux 6.1", opts: []Option{k61}, prog: dynProg(ins(ebpf.LdxW(r4, r1, 0),
		ebpf.And64Imm(r4, 8), ebpf.Add64Reg(r4, r10), ebpf.Add64Imm(r4, -32), ebpf.LdMapFD(r1, mapRing),
		ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "not implemented"},
	{name: "submit the data of a ring buffer dynptr", prog: dynProg(ringDynptr(), dynData(16),
		ins(ebpf.JeqImm(r0, 0, 3), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(ebpf.HelperRingbufSubmit)),
		dynCall(helperRingbufDiscardDynptr)),
		want: "R1 type=mem expected=ringbuf_mem", insn: 15, kind: KindHelper},
	{name: "submit the data of a ring buffer dynptr on Linux 6.1", opts: []Option{k61}, prog: dynProg(ringDynptr(),
		dynData(16), ins(ebpf.JeqImm(r0, 0, 3), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0),
			ebpf.CallImm(ebpf.HelperRingbufSubmit)), dynCall(helperRingbufDiscardDynptr)),
		want: "R1 type=mem expected=alloc_mem", insn: 15, kind: KindHelper},
	{name: "dynptr of a scalar", prog: dynProg(ins(ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "R4 type=scalar expected=fp, dynptr_ptr", insn: 5, kind: KindHelper},
	{name: "read of an unset dynptr", prog: dynProg(dynRead(8)),
		want: "Expected an initialized dynptr as arg #3", insn: 7, kind: KindHelper},
	{name: "read of a dynptr's upper half", prog: dynProg(localDynptr(16), at(r1, -8), ins(ebpf.Mov64Imm(r2, 8)),
		at(r3, dynOff+8), ins(ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(helperDynptrRead))),
		want: "Expected an initialized dynptr as arg #3", insn: 23, kind: KindHelper},
	{name: "store into a dynptr", prog: dynProg(localDynptr(16), ins(ebpf.StDW(r10, dynOff+8, 0))),
		want: "not implemented"},
	{name: "load from a dynptr", prog: dynProg(localDynptr(16), ins(ebpf.LdxDW(r0, r10, dynOff))),
		want: "invalid read from stack off -32+0 size 8", insn: 16, kind: KindUninit},
	{name: "helper over a dynptr", prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)), localDynptr(16),
		ins(ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0)), at(r3, dynOff), ins(ebpf.Mov64Imm(r4, 8),
			ebpf.CallImm(hSkbLoadBytes))), want: "not implemented"},
	{name: "unprivileged dynptr", opts: []Option{WithUnprivileged()}, prog: dynProg(localDynptr(16)),
		want: "not implemented"},
	{name: "submit a ring buffer dynptr", prog: dynProg(ringDynptr(), dynCall(helperRingbufSubmitDynptr))},
	{name: "discard a ring buffer dynptr", prog: dynProg(ringDynptr(), dynCall(helperRingbufDiscardDynptr))},
	{name: "ring buffer dynptr leaked", prog: dynProg(ringDynptr()),
		want: "Unreleased reference", insn: 8, kind: KindHelper},
	{name: "submit twice", prog: dynProg(ringDynptr(), dynCall(helperRingbufSubmitDynptr),
		dynCall(helperRingbufSubmitDynptr)), want: "Expected an initialized dynptr as arg #1", insn: 14,
		kind: KindHelper},
	{name: "submit a local dynptr", prog: dynProg(localDynptr(16), dynCall(helperRingbufSubmitDynptr)),
		want: "arg 1 is an unacquired reference", insn: 19, kind: KindHelper},
	{name: "reserve from an array", prog: dynProg(ins(ebpf.LdMapFD(r1, mapArr), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0)), at(r4, dynOff), ins(ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "cannot pass map_type 2 into func", insn: 6, kind: KindHelper},
	{name: "data of a ring buffer dynptr", prog: dynProg(ringDynptr(), dynData(16),
		ins(ebpf.JeqImm(r0, 0, 1), ebpf.StDW(r0, 8, 1)), dynCall(helperRingbufSubmitDynptr))},
	{name: "data after submit", prog: dynProg(ringDynptr(), dynData(16), ins(ebpf.Mov64Reg(r6, r0)),
		dynCall(helperRingbufSubmitDynptr), ins(ebpf.JeqImm(r6, 0, 1), ebpf.StDW(r6, 0, 1))),
		want: "R6 invalid mem access 'scalar'", insn: 18, kind: KindMemAccess},
	{name: "dynptr set on one path", prog: dynProg(ins(ebpf.LdxW(r7, r1, 0), ebpf.JeqImm(r7, 0, 16)),
		localDynptr(16), dynRead(8)), want: "Expected an initialized dynptr as arg #3", insn: 25, kind: KindHelper},
	{name: "local and ring buffer dynptr on two paths", prog: dynProg(ins(ebpf.LdxW(r7, r1, 0),
		ebpf.JeqImm(r7, 0, 17)), localDynptr(16), ins(ebpf.JA(7)), ringDynptr(),
		dynCall(helperRingbufSubmitDynptr)), want: "arg 1 is an unacquired reference", insn: 29, kind: KindHelper},
	{name: "dynptr in the caller's stack", prog: func(a *ebpf.Assembler) {
		a.Emit(at(r1, dynOff)...)
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.Mov64Reg(r4, r1), ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16),
			ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperRingbufReserveDynptr), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0),
			ebpf.CallImm(helperRingbufSubmitDynptr))
		exit0(a)
	}, want: "not implemented"},
	{name: "dynptr past the frame", prog: dynProg(ins(ebpf.LdMapFD(r1, mapRing), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0)), at(r4, -8), ins(ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "invalid write to stack", insn: 6, kind: KindMemAccess},
	{name: "dynptr at the bottom of the stack", prog: func(a *ebpf.Assembler) {
		a.Emit(localDynptrAt(16, -512)...)
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "combined stack size of 2 calls is 544", insn: 16, kind: KindLimit},
	{name: "load from a dynptr over a spill", prog: dynProg(ins(ebpf.StxDW(r10, r10, dynOff)), localDynptr(16),
		ins(ebpf.LdxDW(r0, r10, dynOff))), want: "invalid read from stack off -32+0 size 8", insn: 17,
		kind: KindUninit},
	{name: "load from a submitted dynptr on Linux 6.0", opts: []Option{WithKernel(bpf.KernelVersion{Major: 6})}, prog: dynProg(ringDynptr(), dynCall(helperRingbufSubmitDynptr),
		ins(ebpf.LdxDW(r0, r10, dynOff))), want: "invalid read from stack off -32+0 size 8", insn: 11,
		kind: KindUninit},
	{name: "dynptr with an unset flags argument", prog: dynProg(ins(ebpf.LdMapFD(r1, mapRing),
		ebpf.Mov64Imm(r2, 16)), at(r4, dynOff), ins(ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "R3 !read_ok", insn: 5, kind: KindUninit},
	{name: "reserve from a scalar", prog: dynProg(ins(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 16),
		ebpf.Mov64Imm(r3, 0)), at(r4, dynOff), ins(ebpf.CallImm(helperRingbufReserveDynptr))),
		want: "R1 type=scalar expected=map_ptr", insn: 5, kind: KindHelper},
	{name: "R0 after submit", prog: func(a *ebpf.Assembler) {
		a.Emit(slices.Concat(ringDynptr(), dynCall(helperRingbufSubmitDynptr))...)
		a.Emit(ebpf.Exit())
	}, want: "R0 !read_ok", insn: 11, kind: KindUninit},
	{name: "R1 after a dynptr helper", prog: dynProg(ringDynptr(), ins(ebpf.Mov64Reg(r6, r1)),
		dynCall(helperRingbufSubmitDynptr)), want: "R1 !read_ok", insn: 7, kind: KindUninit},
	{name: "dynptrs at two offsets on two paths", prog: dynProg(ins(ebpf.LdxW(r7, r1, 0),
		ebpf.JeqImm(r7, 0, 17)), localDynptr(16), ins(ebpf.JA(16)), localDynptrAt(16, dynOff-8), dynRead(8)),
		want: "Expected an initialized dynptr as arg #3", insn: 42, kind: KindHelper},
	{name: "dynptrs at two offsets on two paths, the other way", prog: dynProg(ins(ebpf.LdxW(r7, r1, 0),
		ebpf.JeqImm(r7, 0, 17)), localDynptrAt(16, dynOff-8), ins(ebpf.JA(16)), localDynptr(16), dynRead(8)),
		want: "Expected an initialized dynptr as arg #3", insn: 42, kind: KindHelper},
	// The paths cover the same slots with dynptrs that start at other
	// offsets.
	{name: "dynptrs shifted by a slot", prog: twoPaths([]int32{-48, -32}, []int32{-56, -40, -24}),
		want: "Expected an initialized dynptr as arg #3", insn: 51, kind: KindHelper},
	{name: "dynptrs shifted by a slot, the other way", prog: twoPaths([]int32{-56, -40, -24}, []int32{-48, -32}),
		want: "Expected an initialized dynptr as arg #3", insn: 51, kind: KindHelper},
	{name: "iterator over a dynptr", prog: func(a *ebpf.Assembler) {
		a.Emit(localDynptr(16)...)
		newIterAt(a, dynOff)
		exit0(a)
	}, want: "not implemented"},
	{name: "dynptr over an iterator", prog: func(a *ebpf.Assembler) {
		newIterAt(a, dynOff+8)
		a.Emit(ringDynptr()...)
		exit0(a)
	}, want: "not implemented"},
}

func TestDynptr(t *testing.T) {
	for _, c := range dynptrCases {
		t.Run(c.name, func(t *testing.T) {
			p := c.program(t)
			p.Maps, p.GPL = testMaps(), true
			checkWalk(t, c, p)
		})
	}
}
