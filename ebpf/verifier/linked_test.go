package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

var (
	k54  = WithKernel(bpf.KernelVersion{Major: 5, Minor: 4})
	k66  = WithKernel(bpf.KernelVersion{Major: 6, Minor: 6})
	k612 = WithKernel(bpf.KernelVersion{Major: 6, Minor: 12})
)

// byteR1 leaves an unknown value of 0 to 255 in R1.
func byteR1(a *ebpf.Assembler) {
	a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xff), ebpf.Mov64Reg(r1, r0))
}

func TestLinkedScalars(t *testing.T) {
	const deref = "invalid mem access 'scalar'"
	copyThenBound := func(a *ebpf.Assembler) {
		byteR1(a)
		a.Emit(ebpf.Mov64Reg(r2, r1))
		a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
		a.Jump(ebpf.JgtImm(r2, 10, 0), "bad")
		deadBranch(a)
	}
	runPrecision(t, []precisionCase{
		{name: "a copy follows the bound of its source", prog: copyThenBound},
		{name: "old kernels do not link copies", prog: copyThenBound, opts: []Option{k54}, reject: deref},
		{name: "the source follows the bound of its copy", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1))
			a.Jump(ebpf.JgtImm(r2, 10, 0), "ok")
			a.Jump(ebpf.JgtImm(r1, 10, 0), "bad")
			deadBranch(a)
		}},
		{name: "a copy that changed is no longer linked", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Mul64Imm(r2, 3))
			a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
			a.Jump(ebpf.JgtImm(r2, 30, 0), "bad")
			deadBranch(a)
		}, reject: deref},
		{name: "an equality makes the copy constant", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1))
			a.Jump(ebpf.JneImm(r1, 7, 0), "ok")
			a.Jump(ebpf.JneImm(r2, 7, 0), "bad")
			deadBranch(a)
		}},
		{name: "a spilled copy is linked", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.StxDW(r10, r2, -8), ebpf.Mov64Imm(r2, 0))
			a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
			a.Emit(ebpf.LdxDW(r3, r10, -8))
			a.Jump(ebpf.JgtImm(r3, 10, 0), "bad")
			deadBranch(a)
		}},
		{name: "a bound on a copy moved by a constant", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Add64Imm(r2, 4))
			a.Jump(ebpf.JltImm(r2, 6, 0), "ok")
			a.Jump(ebpf.JneImm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}},
		{name: "the offset needs Linux 6.12", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Add64Imm(r2, 4))
			a.Jump(ebpf.JltImm(r2, 6, 0), "ok")
			a.Jump(ebpf.JneImm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}, opts: []Option{k510}, reject: deref},
		{name: "a second addition ends the link", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Add64Imm(r2, 2), ebpf.Add64Imm(r2, 2))
			a.Jump(ebpf.JltImm(r2, 6, 0), "ok")
			a.Jump(ebpf.JneImm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}, reject: deref},
		{name: "a negative offset needs Linux 6.18", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Add64Imm(r2, -4))
			a.Jump(ebpf.JsltImm(r2, 0, 0), "ok")
			a.Jump(ebpf.JneImm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}, opts: []Option{k612}, reject: deref},
		{name: "a negative offset on a new kernel", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.Add64Imm(r2, -4))
			a.Jump(ebpf.JsltImm(r2, 0, 0), "ok")
			a.Jump(ebpf.JneImm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}},
		{name: "a 32-bit offset wraps", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xff), ebpf.Mov64Reg(r1, r0),
				ebpf.Mov64Reg(r2, r0), ebpf.Add32Imm(r2, 0x7fffffff))
			a.Jump(ebpf.Jsge32Imm(r2, 0, 0), "ok")
			a.Jump(ebpf.Jne32Imm(r1, 0, 0), "ok")
			a.Jump(ebpf.JA(0), "bad")
			deadBranch(a)
		}},
		{name: "a 32-bit copy of a small value stays linked", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov32Reg(r2, r1))
			a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
			a.Jump(ebpf.JgtImm(r2, 10, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k66}},
		{name: "a 32-bit copy is not linked before Linux 6.6", prog: func(a *ebpf.Assembler) {
			byteR1(a)
			a.Emit(ebpf.Mov32Reg(r2, r1))
			a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
			a.Jump(ebpf.JgtImm(r2, 10, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k510}, reject: deref},
		{name: "a 32-bit copy of a wide value is not linked", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hKtime), ebpf.Mov64Reg(r1, r0), ebpf.Mov32Reg(r2, r1))
			a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
			a.Jump(ebpf.JgtImm(r2, 10, 0), "bad")
			deadBranch(a)
		}, reject: deref},
	})
}

func TestLinkedScalarsPrune(t *testing.T) {
	// Two paths reach the join with R1 and R2 equal on one and unrelated
	// on the other. The join must not be pruned against the linked state.
	prog := func(a *ebpf.Assembler) {
		byteR1(a)
		a.Emit(ebpf.Mov64Reg(r3, r1), ebpf.And64Imm(r3, 1))
		a.Jump(ebpf.JeqImm(r3, 0, 0), "fresh")
		a.Emit(ebpf.Mov64Reg(r2, r1))
		a.Jump(ebpf.JA(0), "join")
		a.Label("fresh")
		a.Emit(ebpf.Mov64Imm(r2, 200))
		a.Label("join")
		a.Jump(ebpf.JgtImm(r1, 10, 0), "ok")
		a.Jump(ebpf.JgtImm(r2, 10, 0), "bad")
		deadBranch(a)
	}
	runPrecision(t, []precisionCase{{name: "a join of linked and unlinked paths", prog: prog,
		reject: "invalid mem access 'scalar'"}})
}

func TestNullInferredFromPointerEquality(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		lookup(a, 1)
		a.Emit(ebpf.Mov64Reg(r6, r0))
		lookup(a, 1)
		a.Emit(ebpf.Mov64Reg(r7, r0))
		a.Jump(ebpf.JeqImm(r6, 0, 0), "out")
		a.Jump(ebpf.JneReg(r6, r7, 0), "out")
		a.Emit(ebpf.LdxDW(r0, r7, 0))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runPrecision(t, []precisionCase{
		{name: "equal to a non-null pointer", prog: prog, opts: []Option{k66}},
		{name: "not inferred before Linux 6.6", prog: prog, opts: []Option{k510}, reject: "map_value_or_null"},
	})
}

func TestSpilledScalarsAreLinked(t *testing.T) {
	const deref = "invalid mem access 'scalar'"
	spill64 := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.StxDW(r10, r0, -8), ebpf.Mov64Imm(r1, 0))
		a.Jump(ebpf.JgtImm(r0, 16, 0), "ok")
		a.Emit(ebpf.LdxDW(r3, r10, -8))
		a.Jump(ebpf.JgtImm(r3, 16, 0), "bad")
		deadBranch(a)
	}
	// A 32-bit store of a register that already has an ID.
	spill32 := func(a *ebpf.Assembler) {
		byteR1(a)
		a.Emit(ebpf.Mov64Reg(r2, r1), ebpf.StxW(r10, r1, -8))
		a.Jump(ebpf.JltImm(r1, 1, 0), "ok")
		a.Emit(ebpf.LdxW(r3, r10, -8))
		a.Jump(ebpf.JgeImm(r3, 1, 0), "ok")
		a.Jump(ebpf.JA(0), "bad")
		deadBranch(a)
	}
	runPrecision(t, []precisionCase{
		{name: "a 64-bit spill gets an ID on 6.12", prog: spill64, opts: []Option{k612}},
		{name: "a 64-bit spill is not linked on 6.6", prog: spill64, opts: []Option{k66}, reject: deref},
		{name: "a 32-bit spill keeps its range on 6.6", prog: spill32, opts: []Option{k66}},
		{name: "a 32-bit spill is lost on 6.1", prog: spill32, opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 1})}, reject: deref},
	})
}
