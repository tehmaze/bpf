package verifier

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// testExterns are the externs of every test program. The kfuncs the walk
// does not judge and the ksym are weak, so that the interpreter takes the
// programs that reference them.
var testExterns = []ebpf.Extern{
	{Name: "bpf_iter_num_new", Kind: ebpf.ExternKfunc},
	{Name: "bpf_iter_num_next", Kind: ebpf.ExternKfunc},
	{Name: "bpf_iter_num_destroy", Kind: ebpf.ExternKfunc},
	{Name: "bpf_strnstr", Kind: ebpf.ExternKfunc},
	{Name: "bpf_strncasestr", Kind: ebpf.ExternKfunc},
	{Name: "bpf_copy_from_user_str", Kind: ebpf.ExternKfunc},
	{Name: "bpf_rdonly_cast", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_prog_active", Kind: ebpf.ExternKsym, Weak: true},
	{Name: "bpf_dynptr_from_skb", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_from_xdp", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_from_skb_meta", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_slice", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_slice_rdwr", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_adjust", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_is_null", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_is_rdonly", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_size", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_clone", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_memset", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_dynptr_copy", Kind: ebpf.ExternKfunc, Weak: true},
	{Name: "bpf_probe_read_kernel_dynptr", Kind: ebpf.ExternKfunc, Weak: true},
}

// Indexes into testExterns.
const (
	kIterNew = iota
	kIterNext
	kIterDestroy
	kStrnstr
	kStrncasestr
	kCopyFromUserStr
	kRdonlyCast
	kKsym
	kDynFromSkb
	kDynFromXdp
	kDynFromSkbMeta
	kDynSlice
	kDynSliceRdwr
	kDynAdjust
	kDynIsNull
	kDynIsRdonly
	kDynSize
	kDynClone
	kDynMemset
	kDynCopy
	kProbeReadKernelDynptr
)

// hSkbLoadBytes is bpf_skb_load_bytes, which writes the memory its third
// argument points to.
const hSkbLoadBytes = 26

// kcall calls the kfunc of testExterns[n].
func kcall(n int32) ebpf.Instruction {
	return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: n}
}

// iterAt emits a call of kfunc n on the iterator at fp+off.
func iterAt(a *ebpf.Assembler, n int32, off int32) {
	a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, off), kcall(n))
}

// newIter emits bpf_iter_num_new on an iterator at fp-8 over [0, 10).
func newIter(a *ebpf.Assembler) {
	a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 10),
		kcall(kIterNew))
}

// newIterAt emits bpf_iter_num_new on an iterator at fp+off over [0, 1).
func newIterAt(a *ebpf.Assembler, off int32) {
	a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1))
	iterAt(a, kIterNew, off)
}

// iterLoop emits a loop over an iterator at fp-8 that runs body on each
// element, which R0 points to, then destroys the iterator and exits.
func iterLoop(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		newIter(a)
		a.Emit(ebpf.Mov64Imm(r6, 0))
		a.Label("loop")
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "done")
		a.Emit(body...)
		a.Jump(ebpf.JA(0), "loop")
		a.Label("done")
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}
}

var k61 = WithKernel(bpf.KernelVersion{Major: 6, Minor: 1})

var kfuncCases = []walkCase{
	{name: "iterator loop", gpl: true, prog: iterLoop(ebpf.LdxW(r1, r0, 0), ebpf.Add64Reg(r6, r1))},
	{name: "iterator loop with a counter", gpl: true, prog: iterLoop(ebpf.Add64Imm(r6, 1))},
	{name: "counter that indexes a map value", gpl: true, prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r7, r0))
		iterLoop(ebpf.Add64Imm(r6, 1), ebpf.JgtImm(r6, 15, 3), ebpf.Mov64Reg(r1, r7), ebpf.Add64Reg(r1, r6),
			ebpf.StB(r1, 0, 1))(a)
	}},
	{name: "counter that overruns a map value", gpl: true, prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r7, r0))
		iterLoop(ebpf.Add64Imm(r6, 1), ebpf.JgtImm(r6, 16, 3), ebpf.Mov64Reg(r1, r7), ebpf.Add64Reg(r1, r6),
			ebpf.StB(r1, 0, 1))(a)
	}, want: "invalid access to map value", insn: 24, kind: KindMemAccess},
	{name: "element read past its end", gpl: true, prog: iterLoop(ebpf.LdxDW(r1, r0, 0)),
		want: "invalid access to memory, mem_size=4 off=0 size=8", insn: 10, kind: KindMemAccess},
	{name: "write into the element", gpl: true, prog: iterLoop(ebpf.StW(r0, 0, 1)),
		want: "R0 cannot write into rdonly_mem", insn: 10, kind: KindMemAccess},
	{name: "helper write into the element", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r9, r1))
		iterLoop(ebpf.Mov64Reg(r3, r0), ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r4, 4),
			ebpf.CallImm(hSkbLoadBytes))(a)
	}, want: "R3 cannot write into rdonly_mem", insn: 15, kind: KindMemAccess},
	{name: "element without a null check", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		iterAt(a, kIterNext, -8)
		a.Emit(ebpf.LdxW(r1, r0, 0))
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}, want: "R0 invalid mem access 'scalar'", insn: 8, kind: KindMemAccess},
	{name: "drained iterator", gpl: true, prog: iterLoop()},
	{name: "iterator loop on Linux 6.6", gpl: true, opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 6})},
		prog: iterLoop()},
	{name: "counter on the stack", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0))
		iterLoop(ebpf.LdxDW(r1, r10, -16), ebpf.Add64Imm(r1, 1), ebpf.StxDW(r10, r1, -16))(a)
	}},
	{name: "pointer that moves on every iteration", gpl: true, opts: []Option{WithComplexityLimit(5000)},
		prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r7, r10))
			iterLoop(ebpf.Add64Imm(r7, -1))(a)
		}, want: "not implemented"},
	// The element path must not be pruned at the join by the drained
	// path: on it the second next returns an element too.
	{name: "paths that differ in whether the iterator drained", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "join")
		a.Label("join")
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "done")
		a.Emit(ebpf.LdxDW(r0, r0, 0))
		a.Label("done")
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}, want: "invalid access to memory, mem_size=4 off=0 size=8", insn: 13, kind: KindMemAccess},
	{name: "store after destroy", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		iterAt(a, kIterDestroy, -8)
		a.Emit(ebpf.StDW(r10, -8, 0))
		exit0(a)
	}},
	{name: "new with a pointer bound", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10),
			kcall(kIterNew))
		exit0(a)
	}, want: "R3 is not a scalar", insn: 4, kind: KindHelper},
	{name: "iterator in the caller's stack", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8))
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1), kcall(kIterNew),
			ebpf.Mov64Reg(r1, r6), kcall(kIterDestroy), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "not implemented"},
	// Without an iterator the kfunc call does not end the loop.
	{name: "loop around a kfunc call", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0))
		a.Label("loop")
		a.Emit(kcall(kStrnstr), ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0))
		a.Jump(ebpf.JA(0), "loop")
	}, want: "infinite loop detected", insn: 3, kind: KindLoop},
	// The iterator's bytes replace the spilled pointer, and destroy
	// leaves them unwritten.
	{name: "read of a pointer an iterator replaced", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StxDW(r10, r10, -8))
		newIter(a)
		iterAt(a, kIterDestroy, -8)
		a.Emit(ebpf.LdxDW(r1, r10, -8), ebpf.LdxDW(r0, r1, 0))
		exit0(a)
	}, want: "R1 invalid mem access 'scalar'", insn: 10, kind: KindMemAccess},
	{name: "iterator at the bottom of the stack", gpl: true, opts: onKernel(7, 3), prog: func(a *ebpf.Assembler) {
		newIterAt(a, -512)
		iterAt(a, kIterDestroy, -512)
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "combined stack size of 2 calls is 544", insn: 8, kind: KindLimit},
	{name: "iterator below the stack", gpl: true, opts: onKernel(7, 3), prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1))
		iterAt(a, kIterNew, -520)
		exit0(a)
	}, want: "invalid write to stack", insn: 4, kind: KindMemAccess},
	// Once next has returned NULL it only returns NULL: the path that
	// would get an element again reads past it.
	{name: "next after the iterator drained", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		a.Label("loop")
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JneImm(r0, 0, 0), "loop")
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "done")
		a.Emit(ebpf.LdxDW(r0, r0, 0))
		a.Label("done")
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}},
	{name: "iterator not destroyed", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		exit0(a)
	}, want: "Unreleased reference id=1 alloc_insn=4", insn: 6, kind: KindHelper},
	{name: "iterator destroyed on one path", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		iterAt(a, kIterNext, -8)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		iterAt(a, kIterDestroy, -8)
		a.Label("out")
		exit0(a)
	}, want: "Unreleased reference", insn: 13, kind: KindHelper},
	{name: "next without new", gpl: true, prog: func(a *ebpf.Assembler) {
		iterAt(a, kIterNext, -8)
		exit0(a)
	}, want: "expected an initialized iter_num as arg #0", insn: 2, kind: KindHelper},
	{name: "destroy twice", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		iterAt(a, kIterDestroy, -8)
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}, want: "expected an initialized iter_num as arg #0", insn: 10, kind: KindHelper},
	{name: "new on a live iterator", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		newIter(a)
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}, want: "expected uninitialized iter_num as arg #0", insn: 9, kind: KindHelper},
	{name: "two iterators", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 3),
			kcall(kIterNew))
		iterAt(a, kIterDestroy, -16)
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}},
	{name: "iterator not on the stack", gpl: true, prog: func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Emit(ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r1, r0), kcall(kIterNext))
		exit0(a)
	}, want: "arg#0 expected pointer to an iterator on stack", insn: 10, kind: KindHelper},
	{name: "iterator at a misaligned offset", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1))
		iterAt(a, kIterNew, -12)
		exit0(a)
	}, want: "arg#0 expected pointer to an iterator on stack", insn: 4, kind: KindHelper},
	{name: "iterator at a variable offset", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 8), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16),
			ebpf.Add64Reg(r1, r2), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 1), kcall(kIterNew))
		exit0(a)
	}, want: "arg#0 expected pointer to an iterator on stack", insn: 7, kind: KindHelper},
	{name: "store over an iterator", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		a.Emit(ebpf.StDW(r10, -8, 0))
		exit0(a)
	}, want: "not implemented"},
	{name: "read of an iterator", gpl: true, prog: func(a *ebpf.Assembler) {
		newIter(a)
		a.Emit(ebpf.LdxDW(r0, r10, -8))
		iterAt(a, kIterDestroy, -8)
		exit0(a)
	}, want: "invalid read from stack off -8+0 size 8", insn: 5, kind: KindUninit},
	{name: "helper write over an iterator", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r9, r1))
		newIter(a)
		a.Emit(ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Reg(r1, r9), ebpf.Mov64Imm(r2, 0),
			ebpf.Mov64Imm(r4, 8), ebpf.CallImm(hSkbLoadBytes))
		exit0(a)
	}, want: "not implemented"},
	{name: "variable store that may hit an iterator", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		newIter(a)
		a.Emit(ebpf.LdxW(r2, r6, 0), ebpf.And64Imm(r2, 8), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16),
			ebpf.Add64Reg(r1, r2), ebpf.StB(r1, 0, 0))
		exit0(a)
	}, want: "not implemented"},
	{name: "iterator before Linux 6.4", gpl: true, opts: []Option{k61}, prog: iterLoop(), want: "not implemented"},
	{name: "kfunc without GPL", prog: iterLoop(), want: "not implemented"},
	{name: "kfunc without rules", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(kcall(kRdonlyCast))
		exit0(a)
	}, want: "not implemented"},
	{name: "extern out of range", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(kcall(99))
		exit0(a)
	}, want: fmt.Sprintf("kfunc call names extern 99 of %d", len(testExterns)), insn: 0, kind: KindStructure},
	{name: "call of a ksym", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(kcall(kKsym))
		exit0(a)
	}, want: "kfunc call names ksym bpf_prog_active", insn: 0, kind: KindStructure},
	{name: "string search after a call", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Mov64Imm(r3, 16), kcall(kStrnstr), kcall(kStrnstr))
		exit0(a)
	}, want: "not implemented"},
	{name: "string search with constant pointers", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 64), ebpf.Mov64Imm(r3, 16), kcall(kStrncasestr))
		exit0(a)
	}},
	{name: "string search length that is a pointer", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Mov64Reg(r3, r10), kcall(kStrnstr))
		exit0(a)
	}, want: "R3 is not a scalar", insn: 2, kind: KindHelper},
	{name: "string search before Linux 6.19", gpl: true, opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 18})},
		prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0), kcall(kStrncasestr))
			exit0(a)
		}, want: "not implemented"},
	{name: "copy a user string", typ: progs.TypeKprobe, gpl: true, flags: FlagSleepable, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 0), kcall(kCopyFromUserStr), ebpf.LdxDW(r0, r10, -16), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}},
	{name: "copy a user string past the stack", typ: progs.TypeKprobe, gpl: true, flags: FlagSleepable, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 24), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 0), kcall(kCopyFromUserStr))
		exit0(a)
	}, want: "invalid indirect access to stack R1 off=-16 size=24", insn: 5, kind: KindMemAccess},
	{name: "copy a user string with pointer flags", typ: progs.TypeKprobe, gpl: true, flags: FlagSleepable, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Reg(r4, r10), kcall(kCopyFromUserStr))
		exit0(a)
	}, want: "R4 is not a scalar", insn: 5, kind: KindHelper},
	{name: "copy a user string while not sleepable", gpl: true, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 0), kcall(kCopyFromUserStr))
		exit0(a)
	}, want: "program must be sleepable to call sleepable kfunc bpf_copy_from_user_str", insn: 5, kind: KindHelper},
}

func TestKfuncs(t *testing.T) { runWalkCases(t, kfuncCases) }
