package verifier

import (
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The helper that the packet dynptr tests change the packet with: bpf_skb_pull_data,
// and bpf_xdp_adjust_head.
const (
	hSkbPullData     = 39
	hXdpAdjustHead   = 44
	hDynptrWriteSlot = helperDynptrWrite
)

var (
	k64 = WithKernel(bpf.KernelVersion{Major: 6, Minor: 4})
	k65 = WithKernel(bpf.KernelVersion{Major: 6, Minor: 5})
	k72 = WithKernel(bpf.KernelVersion{Major: 7, Minor: 2})
	k73 = WithKernel(bpf.KernelVersion{Major: 7, Minor: 3})
	k71 = WithKernel(bpf.KernelVersion{Major: 7, Minor: 1})
)

// bufOff is where the tests keep the 16-byte buffer of a slice.
const bufOff = -16

// ctxProg saves the context in R6 and runs the parts in order.
func ctxProg(parts ...[]ebpf.Instruction) func(a *ebpf.Assembler) {
	return dynProg(slices.Concat([][]ebpf.Instruction{ins(ebpf.Mov64Reg(r6, r1))}, parts)...)
}

// bufInit writes the 16 bytes of the slice buffer.
func bufInit() []ebpf.Instruction {
	return ins(ebpf.StDW(r10, bufOff, 0), ebpf.StDW(r10, bufOff+8, 0))
}

// fromCtx calls kfunc k on the context in R6 to make a dynptr at fp+off.
func fromCtx(k, off int32) []ebpf.Instruction {
	return slices.Concat(ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0)), at(r3, off), ins(kcall(k)))
}

// sliceOf calls kfunc k for a slice of size bytes at offset 0 of the dynptr at
// fp+dyn, with the buffer at fp+bufOff, or with none.
func sliceOf(k, dyn, size int32, buffer bool) []ebpf.Instruction {
	out := slices.Concat(at(r1, dyn), ins(ebpf.Mov64Imm(r2, 0)))
	if buffer {
		out = slices.Concat(out, at(r3, bufOff))
	} else {
		out = append(out, ebpf.Mov64Imm(r3, 0))
	}
	return append(out, ebpf.Mov64Imm(r4, size), kcall(k))
}

// kdyn calls kfunc k with the dynptr at fp+off in R1.
func kdyn(k, off int32) []ebpf.Instruction { return append(at(r1, off), kcall(k)) }

// keepSlice moves the slice in R0 to R7.
func keepSlice() []ebpf.Instruction { return ins(ebpf.Mov64Reg(r7, r0)) }

// useSlice reads the byte at off of the slice in R7 behind its null check.
func useSlice(off int16) []ebpf.Instruction {
	return ins(ebpf.JeqImm(r7, 0, 1), ebpf.LdxB(r1, r7, off))
}

// writeSlice writes the byte at off of the slice in R7 behind its null check.
func writeSlice(off int16) []ebpf.Instruction {
	return ins(ebpf.JeqImm(r7, 0, 1), ebpf.StB(r7, off, 1))
}

// pullData calls bpf_skb_pull_data on the context in R6.
func pullData() []ebpf.Instruction {
	return ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hSkbPullData))
}

// adjustHead calls bpf_xdp_adjust_head on the context in R6.
func adjustHead() []ebpf.Instruction {
	return ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hXdpAdjustHead))
}

// dynWrite calls bpf_dynptr_write of 1 byte at offset 0 of the dynptr at fp+off,
// from the buffer.
func dynWrite(off int32) []ebpf.Instruction {
	return slices.Concat(at(r1, off), ins(ebpf.Mov64Imm(r2, 0)), at(r3, bufOff),
		ins(ebpf.Mov64Imm(r4, 1), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(helperDynptrWrite)))
}

// store8 overwrites the 8 bytes at fp+off.
func store8(off int16) []ebpf.Instruction { return ins(ebpf.StDW(r10, off, 0)) }

// scalars sets R2 to R3 (as many as n says) to zero, for the kfuncs that take
// only numbers after the dynptr.
func scalars(from, to int) []ebpf.Instruction {
	var out []ebpf.Instruction
	for r := from; r <= to; r++ {
		out = append(out, ebpf.Mov64Imm(ebpf.Register(r), 0))
	}
	return out
}

// dynKfuncCases are the cases of the dynptr kfuncs.
var dynKfuncCases = []walkCase{
	// bpf_dynptr_from_skb and the slice kfuncs.
	{name: "skb dynptr and slice", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			useSlice(13))},
	{name: "slice read past its size", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			useSlice(14)),
		want: "invalid access to memory, mem_size=14 off=14 size=1", insn: 17, kind: KindMemAccess},
	{name: "slice without a null check", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			ins(ebpf.LdxB(r1, r7, 0))),
		want: "R7 invalid mem access 'mem_or_null'", insn: 16, kind: KindMemAccess},
	{name: "write into a read-only slice", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			writeSlice(0)),
		want: "R7 cannot write into rdonly_mem", insn: 17, kind: KindMemAccess},
	{name: "write into a writable slice", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			writeSlice(13))},
	{name: "write past a writable slice", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			writeSlice(14)),
		want: "invalid access to memory, mem_size=14 off=14 size=1", insn: 17, kind: KindMemAccess},
	{name: "writable slice in a program that cannot write packets", typ: progs.TypeCgroupSKB, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true)),
		want: "the prog does not allow writes to packet data", insn: 14, kind: KindHelper},
	{name: "read-only slice in a program that cannot write packets", typ: progs.TypeCgroupSKB, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			useSlice(0))},
	{name: "writable slice in a tracepoint program", typ: progs.TypeTracepoint, gpl: true,
		prog: ctxProg(bufInit(), localDynptr(16), sliceOf(kDynSliceRdwr, dynOff, 4, true)), want: "not implemented"},
	{name: "slice without a buffer", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, false), keepSlice(), useSlice(13))},
	{name: "slice with a scalar buffer before Linux 7.3", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k72},
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 8),
			ebpf.Mov64Imm(r4, 4), kcall(kDynSlice))),
		want: "not implemented"},
	{name: "slice with a scalar buffer on Linux 7.3", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k73},
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 8),
			ebpf.Mov64Imm(r4, 4), kcall(kDynSlice))),
		want: "R3 type=scalar expected=", insn: 11, kind: KindHelper},
	{name: "slice of a variable size", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0)),
			at(r3, bufOff), ins(ebpf.LdxW(r4, r6, 0), ebpf.JgtImm(r4, 14, 1), kcall(kDynSlice))),
		want: "R4 must be a known constant", insn: 15, kind: KindHelper},
	{name: "slice of a variable size without a buffer", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0),
			ebpf.LdxW(r4, r6, 0), ebpf.JgtImm(r4, 14, 1), kcall(kDynSliceRdwr))),
		want: "R4 is not a known constant", insn: 12, kind: KindHelper},
	{name: "slice of an unbounded size", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0)),
			at(r3, bufOff), ins(ebpf.LdxW(r4, r6, 0), kcall(kDynSlice))),
		want: "R4 unbounded memory access", insn: 14, kind: KindMemAccess},
	{name: "buffer over the dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0)), at(r3, dynOff-8),
			ins(ebpf.Mov64Imm(r4, 9), kcall(kDynSlice))),
		want: "invalid indirect read from stack R3 off -40+8 size 9", insn: 12, kind: KindUninit},
	{name: "buffer past the stack", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0)),
			at(r3, bufOff), ins(ebpf.Mov64Imm(r4, 32), kcall(kDynSlice))),
		want: "invalid indirect access to stack R3 off=-16 size=32", insn: 14, kind: KindMemAccess},
	{name: "slice offset that is a pointer", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), ins(ebpf.Mov64Reg(r2, r10), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 4), kcall(kDynSlice))),
		want: "R2 is not a scalar", insn: 11, kind: KindHelper},
	{name: "slice of a dynptr that is not set", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(sliceOf(kDynSlice, dynOff, 4, false)),
		want: "Expected an initialized dynptr as arg #1", insn: 6, kind: KindHelper},
	{name: "slice after the packet moved", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			pullData(), writeSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 20, kind: KindMemAccess},
	{name: "slice kept across a call that leaves the packet", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			ins(ebpf.CallImm(7)), writeSlice(0))},
	{name: "slice after a write into the dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(),
			dynWrite(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 25, kind: KindMemAccess},
	{name: "slice of an XDP dynptr after the packet moved", typ: progs.TypeXDP, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromXdp, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			adjustHead(), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 20, kind: KindMemAccess},
	{name: "slice of an XDP dynptr", typ: progs.TypeXDP, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromXdp, dynOff), sliceOf(kDynSliceRdwr, dynOff, 14, true), keepSlice(),
			writeSlice(13))},
	{name: "slice of a local dynptr after the packet moved", typ: progs.TypeSchedCLS, gpl: true,
		prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)), localDynptr(16), dynData(8), keepSlice(),
			ins(ebpf.Mov64Reg(r6, r9)), pullData(), useSlice(7))},

	{name: "slice_rdwr before Linux 6.4", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k61},
		prog: ctxProg(localDynptr(16), sliceOf(kDynSliceRdwr, dynOff, 4, false)), want: "not implemented"},
	{name: "is null before Linux 6.5", gpl: true, opts: []Option{k64}, prog: dynProg(localDynptr(16),
		kdyn(kDynIsNull, dynOff)), want: "not implemented"},
	{name: "is read-only before Linux 6.5", gpl: true, opts: []Option{k64}, prog: dynProg(localDynptr(16),
		kdyn(kDynIsRdonly, dynOff)), want: "not implemented"},
	{name: "slice of a local dynptr after it was overwritten", gpl: true, prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)),
		localDynptr(16), sliceOf(kDynSlice, dynOff, 4, false), keepSlice(), store8(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 26, kind: KindMemAccess},
	{name: "slice of a ring buffer dynptr after the submit", typ: progs.TypeSchedCLS, gpl: true, prog: dynProg(ringDynptr(),
		sliceOf(kDynSliceRdwr, dynOff, 4, false), keepSlice(), dynCall(helperRingbufSubmitDynptr), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 19, kind: KindMemAccess},
	{name: "slice with a read-only buffer", gpl: true, prog: dynProg(localDynptr(16), ins(ebpf.Mov64Reg(r8, r6)),
		lookup2(), ins(ebpf.Mov64Reg(r3, r0)), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r4, 4),
			kcall(kDynSlice))),
		want: "write into map forbidden", insn: 31, kind: KindMemAccess},

	// Where the dynptr kfuncs are offered.
	{name: "skb dynptr in an XDP program", typ: progs.TypeXDP, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)),
		want: "calling kernel function bpf_dynptr_from_skb is not allowed", insn: 5, kind: KindHelper},
	{name: "skb dynptr in a raw tracepoint program", typ: progs.TypeRawTracepoint, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)),
		want: "calling kernel function bpf_dynptr_from_skb is not allowed", insn: 5, kind: KindHelper},
	{name: "XDP dynptr in a raw tracepoint program", typ: progs.TypeRawTracepoint, gpl: true,
		prog: ctxProg(fromCtx(kDynFromXdp, dynOff)),
		want: "calling kernel function bpf_dynptr_from_xdp is not allowed", insn: 5, kind: KindHelper},
	{name: "skb dynptr in a socket filter", typ: progs.TypeSocketFilter, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)), want: "not implemented"},
	{name: "XDP dynptr in a tc program", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromXdp, dynOff)), want: "not implemented"},
	{name: "skb dynptr in a cgroup program", typ: progs.TypeCgroupSKB, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff))},
	{name: "skb dynptr before Linux 6.4", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k61},
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)), want: "not implemented"},
	{name: "skb dynptr on Linux 6.4", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k64},
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff))},
	{name: "XDP dynptr before Linux 6.4", typ: progs.TypeXDP, gpl: true, opts: []Option{k61},
		prog: ctxProg(fromCtx(kDynFromXdp, dynOff)), want: "not implemented"},
	{name: "slice before Linux 6.4", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k61},
		prog: ctxProg(localDynptr(16), sliceOf(kDynSlice, dynOff, 4, false)), want: "not implemented"},
	{name: "skb metadata dynptr and slice", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkbMeta, dynOff), sliceOf(kDynSliceRdwr, dynOff, 1, false), keepSlice(),
			writeSlice(0))},
	{name: "skb metadata slice past its size", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkbMeta, dynOff), sliceOf(kDynSliceRdwr, dynOff, 1, false), keepSlice(),
			writeSlice(1)),
		want: "invalid access to memory, mem_size=1 off=1 size=1", insn: 14, kind: KindMemAccess},
	{name: "skb metadata slice after the packet moved", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkbMeta, dynOff), sliceOf(kDynSlice, dynOff, 1, false), keepSlice(),
			pullData(), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 17, kind: KindMemAccess},
	{name: "skb metadata dynptr in an XDP program", typ: progs.TypeXDP, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkbMeta, dynOff)),
		want: "calling kernel function bpf_dynptr_from_skb_meta is not allowed", insn: 5, kind: KindHelper},
	{name: "skb metadata dynptr before Linux 6.18", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{k612},
		prog: ctxProg(fromCtx(kDynFromSkbMeta, dynOff)), want: "not implemented"},
	{name: "skb dynptr in an unprivileged program", typ: progs.TypeSchedCLS, gpl: true, opts: []Option{WithUnprivileged()},
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)), want: "not implemented"},
	{name: "skb dynptr without GPL", typ: progs.TypeSchedCLS,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff)), want: "not implemented"},
	{name: "skb dynptr of a pointer that is not the context", typ: progs.TypeSchedCLS, gpl: true,
		prog: dynProg(at(r1, -8), ins(ebpf.Mov64Imm(r2, 0)), at(r3, dynOff), ins(kcall(kDynFromSkb))),
		want: "not implemented"},
	{name: "skb dynptr with pointer flags", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Reg(r2, r10)), at(r3, dynOff), ins(kcall(kDynFromSkb))),
		want: "R2 is not a scalar", insn: 5, kind: KindHelper},
	{name: "skb dynptr over a ring buffer dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(ringDynptr(), fromCtx(kDynFromSkb, dynOff)),
		want: "cannot overwrite referenced dynptr", insn: 12, kind: KindMemAccess},
	{name: "skb dynptr over a local dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(ins(ebpf.Mov64Reg(r9, r6)), localDynptr(16), ins(ebpf.Mov64Reg(r6, r9)),
			fromCtx(kDynFromSkb, dynOff))},
	{name: "skb dynptr over a local dynptr before Linux 6.3", typ: progs.TypeSocketFilter, gpl: true, opts: []Option{k61},
		prog: ctxProg(ins(ebpf.Mov64Reg(r9, r6)), localDynptr(16), ins(ebpf.Mov64Reg(r6, r9)),
			fromCtx(kDynFromSkb, dynOff)), want: "not implemented"},
	{name: "two skb dynptrs", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), fromCtx(kDynFromSkb, dynOff-16), dynRead(1))},
	{name: "skb dynptr set on one path", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(ins(ebpf.LdxW(r7, r6, 0), ebpf.JeqImm(r7, 0, int16(len(fromCtx(kDynFromSkb, dynOff))))),
			fromCtx(kDynFromSkb, dynOff), dynRead(1)),
		want: "Expected an initialized dynptr as arg #3", insn: 15, kind: KindHelper},
	{name: "data of a skb dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), dynData(4), keepSlice(), useSlice(3))},
	{name: "data of a skb dynptr after the packet moved", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), dynData(4), keepSlice(), pullData(), useSlice(3)),
		want: "R7 invalid mem access 'scalar'", insn: 16, kind: KindMemAccess},
	{name: "submit a skb dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), dynCall(helperRingbufSubmitDynptr)),
		want: "arg 1 is an unacquired reference", insn: 9, kind: KindHelper},

	// bpf_dynptr_size, bpf_dynptr_is_null, bpf_dynptr_is_rdonly and bpf_dynptr_adjust.
	{name: "size of a local dynptr", gpl: true, prog: dynProg(localDynptr(16), kdyn(kDynSize, dynOff),
		ins(ebpf.Mov64Reg(r1, r0)))},
	{name: "size is a scalar", gpl: true, prog: dynProg(localDynptr(16), kdyn(kDynSize, dynOff),
		ins(ebpf.Mov64Reg(r1, r10), ebpf.Add64Reg(r1, r0), ebpf.LdxB(r2, r1, 0))),
		want: "math between fp pointer and register with unbounded min value is not allowed", insn: 20, kind: KindPointerArith},
	{name: "size of a dynptr that is not set", gpl: true, prog: dynProg(kdyn(kDynSize, dynOff)),
		want: "Expected an initialized dynptr as arg #1", insn: 2, kind: KindHelper},
	{name: "is null of a dynptr that is not set", gpl: true, prog: dynProg(kdyn(kDynIsNull, dynOff)),
		want: "Expected an initialized dynptr as arg #1", insn: 2, kind: KindHelper},
	{name: "is read-only of a dynptr that is not set", gpl: true, prog: dynProg(kdyn(kDynIsRdonly, dynOff)),
		want: "Expected an initialized dynptr as arg #1", insn: 2, kind: KindHelper},
	{name: "is null and is read-only", gpl: true, prog: dynProg(ringDynptr(), kdyn(kDynIsNull, dynOff),
		kdyn(kDynIsRdonly, dynOff), dynCall(helperRingbufSubmitDynptr))},
	{name: "size of a dynptr that was submitted", gpl: true, prog: dynProg(ringDynptr(),
		dynCall(helperRingbufSubmitDynptr), kdyn(kDynSize, dynOff)),
		want: "Expected an initialized dynptr as arg #1", insn: 13, kind: KindHelper},
	{name: "size before Linux 6.5", gpl: true, opts: []Option{k64}, prog: dynProg(localDynptr(16),
		kdyn(kDynSize, dynOff)), want: "not implemented"},
	{name: "size on Linux 6.5", gpl: true, opts: []Option{k65}, prog: dynProg(localDynptr(16),
		kdyn(kDynSize, dynOff))},
	{name: "adjust a dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 4),
		ebpf.Mov64Imm(r3, 8), kcall(kDynAdjust)), dynCall(helperRingbufDiscardDynptr))},
	{name: "adjust with a pointer", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 4),
		ebpf.Mov64Reg(r3, r10), kcall(kDynAdjust)), dynCall(helperRingbufDiscardDynptr)),
		want: "R3 is not a scalar", insn: 11, kind: KindHelper},
	{name: "adjust a dynptr that is not set", gpl: true, prog: dynProg(at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 1),
		ebpf.Mov64Imm(r3, 2), kcall(kDynAdjust))),
		want: "Expected an initialized dynptr as arg #1", insn: 4, kind: KindHelper},
	{name: "adjust before Linux 6.5", gpl: true, opts: []Option{k64}, prog: dynProg(localDynptr(16),
		at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 1), ebpf.Mov64Imm(r3, 2), kcall(kDynAdjust))), want: "not implemented"},
	{name: "slice stays after an adjust", gpl: true, prog: dynProg(ringDynptr(), dynData(8), keepSlice(),
		at(r1, dynOff), ins(ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 8), kcall(kDynAdjust)), useSlice(7),
		dynCall(helperRingbufDiscardDynptr))},

	// bpf_dynptr_clone.
	{name: "clone a ring buffer dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone)), dynCall(helperRingbufDiscardDynptr))},
	{name: "clone and submit the clone", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone)), at(r1, dynOff-16), ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufSubmitDynptr)))},
	{name: "use the original after the clone was submitted", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)), at(r1, dynOff-16),
		ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufSubmitDynptr)), kdyn(kDynSize, dynOff)),
		want: "Expected an initialized dynptr as arg #1", insn: 18, kind: KindHelper},
	{name: "use the clone after the original was submitted", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)), dynCall(helperRingbufSubmitDynptr), kdyn(kDynSize, dynOff-16)),
		want: "Expected an initialized dynptr as arg #1", insn: 18, kind: KindHelper},
	{name: "slice of a clone after the original was submitted", gpl: true, prog: dynProg(ringDynptr(),
		at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)), dynData2(dynOff-16, 4), keepSlice(),
		dynCall(helperRingbufSubmitDynptr), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 23, kind: KindMemAccess},
	{name: "clone of a clone", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone)), at(r1, dynOff-16), at(r2, dynOff-32), ins(kcall(kDynClone)),
		at(r1, dynOff-32), ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufDiscardDynptr)))},
	{name: "clone over a ring buffer dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff), ins(kcall(kDynClone))), want: "cannot overwrite referenced dynptr", insn: 11, kind: KindMemAccess},
	{name: "clone over a live reference", gpl: true, prog: dynProg(localDynptrAt(16, dynOff-16), ringDynptr(),
		at(r1, dynOff-16), at(r2, dynOff), ins(kcall(kDynClone))),
		want: "cannot overwrite referenced dynptr", insn: 27, kind: KindMemAccess},
	{name: "clone of a dynptr that is not set", gpl: true, prog: dynProg(at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone))), want: "Expected an initialized dynptr as arg #1", insn: 4, kind: KindHelper},
	{name: "clone of a local dynptr", gpl: true, prog: dynProg(localDynptr(16), at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone)), kdyn(kDynSize, dynOff-16))},
	{name: "clone over a local dynptr", gpl: true, prog: dynProg(localDynptr(16), at(r1, dynOff), at(r2, dynOff),
		ins(kcall(kDynClone))), want: "not implemented"},
	{name: "clone of a skb dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)),
			sliceOf(kDynSliceRdwr, dynOff-16, 4, true), keepSlice(), pullData(), writeSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 25, kind: KindMemAccess},
	{name: "clone before Linux 6.5", gpl: true, opts: []Option{k64}, prog: dynProg(localDynptr(16), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone))), want: "not implemented"},
	{name: "clone on Linux 6.5", gpl: true, opts: []Option{k65}, prog: dynProg(localDynptr(16), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)))},

	// Overwriting a referenced dynptr.
	{name: "overwrite a clone of a referenced dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)), store8(dynOff-16), dynCall(helperRingbufDiscardDynptr))},
	{name: "overwrite a referenced dynptr that has a clone", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)), store8(dynOff), at(r1, dynOff-16),
		ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufDiscardDynptr)))},
	{name: "overwrite a referenced dynptr that has a clone before Linux 7.1", gpl: true, opts: []Option{k70},
		prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)), store8(dynOff)),
		want: "cannot overwrite referenced dynptr", insn: 12, kind: KindMemAccess},
	{name: "overwrite a referenced dynptr that has a clone on Linux 7.1", gpl: true, opts: []Option{k71},
		prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)), store8(dynOff),
			at(r1, dynOff-16), ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufDiscardDynptr)))},
	{name: "overwrite the last holder of a reference", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff),
		at(r2, dynOff-16), ins(kcall(kDynClone)), store8(dynOff), store8(dynOff-16)),
		want: "cannot overwrite referenced dynptr", insn: 13, kind: KindMemAccess},
	{name: "overwrite a referenced dynptr", gpl: true, prog: dynProg(ringDynptr(), store8(dynOff)),
		want: "cannot overwrite referenced dynptr", insn: 7, kind: KindMemAccess},
	{name: "overwrite the upper half of a referenced dynptr", gpl: true, prog: dynProg(ringDynptr(), store8(dynOff+8)),
		want: "cannot overwrite referenced dynptr", insn: 7, kind: KindMemAccess},
	{name: "overwrite a byte of a referenced dynptr", gpl: true, prog: dynProg(ringDynptr(),
		ins(ebpf.StB(r10, dynOff+3, 0))), want: "cannot overwrite referenced dynptr", insn: 7, kind: KindMemAccess},
	{name: "overwrite a referenced dynptr before Linux 6.3", gpl: true, opts: []Option{k61}, prog: dynProg(ringDynptr(),
		store8(dynOff)), want: "not implemented"},
	{name: "slice of the overwritten dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), at(r2, dynOff-16),
		ins(kcall(kDynClone)), dynData(4), keepSlice(), store8(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 20, kind: KindMemAccess},
	{name: "slice of the clone after the original was overwritten", gpl: true, prog: dynProg(ringDynptr(),
		at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)), dynData2(dynOff-16, 4), keepSlice(), store8(dynOff),
		useSlice(0), at(r1, dynOff-16), ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufDiscardDynptr)))},
	{name: "reserve over a referenced dynptr", gpl: true, prog: dynProg(ringDynptr(), ringDynptr()),
		want: "cannot overwrite referenced dynptr", insn: 13, kind: KindMemAccess},
	{name: "reserve over a referenced dynptr before Linux 6.3", gpl: true, opts: []Option{k61},
		prog: dynProg(ringDynptr(), ringDynptr()), want: "Dynptr has to be an uninitialized dynptr", insn: 13, kind: KindHelper},
	{name: "variable store over a referenced dynptr", gpl: true, prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)), ringDynptr(),
		ins(ebpf.LdxW(r2, r9, 0), ebpf.And64Imm(r2, 8), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, dynOff),
			ebpf.Add64Reg(r1, r2), ebpf.StB(r1, 0, 0))),
		want: "cannot overwrite referenced dynptr", insn: 13, kind: KindMemAccess},
	{name: "helper write over a referenced dynptr", gpl: true, prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)), ringDynptr(),
		ins(ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0)), at(r3, dynOff), ins(ebpf.Mov64Imm(r4, 8),
			ebpf.CallImm(hSkbLoadBytes))), typ: progs.TypeSchedCLS,
		want: "cannot overwrite referenced dynptr", insn: 13, kind: KindMemAccess},
	{name: "helper read of a dynptr", gpl: true, prog: dynProg(localDynptr(16), ins(ebpf.LdMapFD(r1, mapArr)),
		at(r2, dynOff), at(r3, dynOff), ins(ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hMapUpdate))),
		want: "invalid indirect read from stack R2 off -32+0 size 4", insn: 23, kind: KindUninit},

	// Overwriting a dynptr that holds no reference.
	{name: "overwrite a local dynptr", gpl: true, prog: dynProg(localDynptr(16), store8(dynOff))},
	{name: "read of the other half of an overwritten dynptr", gpl: true, prog: dynProg(localDynptr(16), store8(dynOff),
		ins(ebpf.LdxDW(r0, r10, dynOff+8)))},
	{name: "dynptr overwritten is gone", gpl: true, prog: dynProg(localDynptr(16), store8(dynOff), dynRead(1)),
		want: "Expected an initialized dynptr as arg #3", insn: 24, kind: KindHelper},
	{name: "slice of an overwritten local dynptr", gpl: true, prog: dynProg(localDynptr(16), ins(ebpf.Mov64Imm(r0, 0)),
		dynData(4), keepSlice(), store8(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 25, kind: KindMemAccess},
	{name: "slice of an overwritten local dynptr before Linux 6.3", gpl: true, opts: []Option{k61}, prog: dynProg(
		localDynptr(16), dynData(4), keepSlice(), store8(dynOff), useSlice(0))},
	{name: "slice of a local dynptr that was made again", gpl: true, prog: dynProg(localDynptr(16), dynData(4),
		keepSlice(), fromMemAt(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 29, kind: KindMemAccess},
	{name: "local dynptr made again before Linux 6.3", gpl: true, opts: []Option{k61}, prog: dynProg(localDynptr(16),
		fromMemAt(dynOff)), want: "Dynptr has to be an uninitialized dynptr", insn: 21, kind: KindHelper},
	{name: "dynptr made over half of another", gpl: true, prog: dynProg(localDynptr(16), dynData(4), keepSlice(),
		fromMemAt(dynOff+8), useSlice(0)), want: "R7 invalid mem access 'scalar'", insn: 29, kind: KindMemAccess},
	{name: "dynptr made over half of another leaves the other half", gpl: true, prog: dynProg(localDynptr(16),
		fromMemAt(dynOff+8), ins(ebpf.LdxDW(r0, r10, dynOff)))},
	{name: "variable store over a local dynptr", gpl: true, prog: dynProg(ins(ebpf.Mov64Reg(r9, r1)), localDynptr(16),
		ins(ebpf.LdxW(r2, r9, 0), ebpf.And64Imm(r2, 8), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, dynOff),
			ebpf.Add64Reg(r1, r2), ebpf.StB(r1, 0, 0))), want: "not implemented"},
	{name: "helper write over a local dynptr", gpl: true, typ: progs.TypeSchedCLS, prog: dynProg(
		ins(ebpf.Mov64Reg(r9, r1)), localDynptr(16), ins(ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0)), at(r3, dynOff),
		ins(ebpf.Mov64Imm(r4, 8), ebpf.CallImm(hSkbLoadBytes))), want: "not implemented"},

	// bpf_dynptr_memset, bpf_dynptr_copy and bpf_probe_read_kernel_dynptr.
	{name: "memset a dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), scalars(2, 4),
		ins(kcall(kDynMemset)), dynCall(helperRingbufDiscardDynptr))},
	{name: "memset before Linux 6.18", gpl: true, opts: []Option{k612}, prog: dynProg(ringDynptr(), at(r1, dynOff),
		scalars(2, 4), ins(kcall(kDynMemset))), want: "not implemented"},
	{name: "memset with a pointer", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), scalars(2, 3),
		ins(ebpf.Mov64Reg(r4, r10), kcall(kDynMemset))), want: "R4 is not a scalar", insn: 12, kind: KindHelper},
	{name: "memset a dynptr that is not set", gpl: true, prog: dynProg(at(r1, dynOff), scalars(2, 4),
		ins(kcall(kDynMemset))), want: "Expected an initialized dynptr as arg #1", insn: 5, kind: KindHelper},
	{name: "slice after a memset of a skb dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 4, false), keepSlice(),
			at(r1, dynOff), scalars(2, 4), ins(kcall(kDynMemset)), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 20, kind: KindMemAccess},
	{name: "slice after a memset of a local dynptr", gpl: true,
		prog: dynProg(localDynptr(16), dynData(4), keepSlice(), at(r1, dynOff), scalars(2, 4),
			ins(kcall(kDynMemset)), useSlice(0))},
	{name: "copy a dynptr", gpl: true, prog: dynProg(localDynptr(16), localDynptrAt(16, dynOff-16), at(r1, dynOff),
		scalars(2, 2), at(r3, dynOff-16), scalars(4, 5), ins(kcall(kDynCopy)))},
	{name: "copy from a dynptr that is not set", gpl: true, prog: dynProg(localDynptr(16), at(r1, dynOff),
		scalars(2, 2), at(r3, dynOff-16), scalars(4, 5), ins(kcall(kDynCopy))),
		want: "Expected an initialized dynptr as arg #3", insn: 23, kind: KindHelper},
	{name: "copy with a pointer offset", gpl: true, prog: dynProg(localDynptr(16), localDynptrAt(16, dynOff-16),
		at(r1, dynOff), scalars(2, 2), at(r3, dynOff-16), ins(ebpf.Mov64Reg(r4, r10), ebpf.Mov64Imm(r5, 0),
			kcall(kDynCopy))), want: "R4 is not a scalar", insn: 39, kind: KindHelper},
	{name: "copy before Linux 6.18", gpl: true, opts: []Option{k612}, prog: dynProg(localDynptr(16),
		localDynptrAt(16, dynOff-16), at(r1, dynOff), scalars(2, 2), at(r3, dynOff-16), scalars(4, 5),
		ins(kcall(kDynCopy))), want: "not implemented"},
	{name: "slice after a copy into a skb dynptr", typ: progs.TypeSchedCLS, gpl: true,
		prog: ctxProg(fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 4, false), keepSlice(),
			localDynptrAt(16, dynOff-16), at(r1, dynOff), scalars(2, 2), at(r3, dynOff-16), scalars(4, 5),
			ins(kcall(kDynCopy)), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 38, kind: KindMemAccess},
	{name: "probe read into a dynptr", gpl: true, prog: dynProg(ringDynptr(), at(r1, dynOff), scalars(2, 4),
		ins(kcall(kProbeReadKernelDynptr)), dynCall(helperRingbufDiscardDynptr))},
	{name: "probe read into a dynptr that is not set", gpl: true, prog: dynProg(at(r1, dynOff), scalars(2, 4),
		ins(kcall(kProbeReadKernelDynptr))), want: "Expected an initialized dynptr as arg #1", insn: 5, kind: KindHelper},
	{name: "probe read before Linux 6.18", gpl: true, opts: []Option{k612}, prog: dynProg(ringDynptr(), at(r1, dynOff),
		scalars(2, 4), ins(kcall(kProbeReadKernelDynptr))), want: "not implemented"},

	// Dynptrs through other frames.
	{name: "size of a dynptr in the caller's stack", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(localDynptr(16)...)
		a.Emit(at(r1, dynOff)...)
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(kcall(kDynSize), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "call with a referenced dynptr", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ringDynptr()...)
		a.Emit(at(r1, dynOff)...)
		a.Call("sub")
		a.Emit(dynCall(helperRingbufDiscardDynptr)...)
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "not implemented"},
	{name: "slice of the caller's dynptr after the callee overwrote it", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ins(ebpf.Mov64Reg(r9, r1))...)
		a.Emit(localDynptr(16)...)
		a.Emit(dynData(4)...)
		a.Emit(keepSlice()...)
		a.Emit(at(r1, dynOff)...)
		a.Call("sub")
		a.Emit(useSlice(0)...)
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.StDW(r1, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R7 invalid mem access 'scalar'", insn: 27, kind: KindMemAccess},

	// Pruning keeps dynptrs apart.
	{name: "slice kept on one path and not on the other", gpl: true, prog: dynProg(
		ins(ebpf.LdxW(r8, r1, 0)), localDynptr(16), dynData(4), keepSlice(),
		ins(ebpf.JeqImm(r8, 0, int16(len(store8(dynOff))))), store8(dynOff), useSlice(0)),
		want: "R7 invalid mem access 'scalar'", insn: 26, kind: KindMemAccess},
	{name: "slice of a clone kept on one path", gpl: true, prog: dynProg(
		ins(ebpf.LdxW(r8, r1, 0)), ringDynptr(), at(r1, dynOff), at(r2, dynOff-16), ins(kcall(kDynClone)),
		dynData2(dynOff-16, 4), keepSlice(),
		ins(ebpf.JeqImm(r8, 0, int16(len(store8(dynOff))))), store8(dynOff),
		useSlice(0), at(r1, dynOff-16), ins(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperRingbufDiscardDynptr)))},

	// bpf_dynptr_from_mem.
	{name: "dynptr over the stack", gpl: true, prog: dynProg(at(r1, -8), ins(ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0)),
		at(r4, dynOff), ins(ebpf.CallImm(helperDynptrFromMem))),
		want: "Unsupported reg type fp for bpf_dynptr_from_mem data", insn: 6, kind: KindHelper},
	{name: "dynptr over a slice", gpl: true, prog: dynProg(ringDynptr(), dynData(8), ins(ebpf.JeqImm(r0, 0, 5),
		ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 0)), at(r4, dynOff-16),
		ins(ebpf.CallImm(helperDynptrFromMem))),
		want: "Unsupported reg type mem for bpf_dynptr_from_mem data", insn: 18, kind: KindHelper},
}

// dynData2 calls bpf_dynptr_data for size bytes at offset 0 of the dynptr at
// fp+off.
func dynData2(off, size int32) []ebpf.Instruction {
	return append(at(r1, off), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, size), ebpf.CallImm(helperDynptrData))
}

func TestDynptrKfuncs(t *testing.T) { runWalkCases(t, dynKfuncCases) }

// lookup2 looks up key 0 of the read-only map in R0 and returns when there is
// no value.
func lookup2() []ebpf.Instruction {
	return ins(ebpf.LdMapFD(r1, 2), ebpf.StW(r10, -4, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
		ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}
