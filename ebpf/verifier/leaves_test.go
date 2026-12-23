package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// intFuncs gives every subprogram of p a BTF function that returns int, as a
// compiler does.
func intFuncs(p *Program) *Program { return subFuncs(p, fStaticI) }

// callbackFuncs is intFuncs for a program that takes the address of a function,
// which the kernel only loads with func_info. It leaves other programs alone.
func callbackFuncs(p *Program) *Program {
	for _, in := range p.Instructions {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc {
			return intFuncs(p)
		}
	}
	return p
}

// subFuncs describes every subprogram of p by the BTF function fn.
func subFuncs(p *Program, fn uint32) *Program {
	starts := map[uint32]bool{}
	var pc uint32
	for _, in := range p.Instructions {
		if in.Op == ebpf.OpCall && in.Src == ebpf.CallPseudo || in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc {
			starts[uint32(int32(pc)+1+in.Imm)] = true
		}
		pc++
		if in.Op == ebpf.OpLdImm64 {
			pc++
		}
	}
	if len(starts) == 0 {
		return p
	}
	p.BTF, p.FuncInfo = globalsBTF(), []btf.FuncInfo{{InsnOff: 0, TypeID: fMain}}
	for at := range pc {
		if starts[at] {
			p.FuncInfo = append(p.FuncInfo, btf.FuncInfo{InsnOff: at, TypeID: fn})
		}
	}
	return p
}

// TestLeaveSubprogram checks the rules on tail calls and LD_ABS in a
// subprogram, which TestOracleTailCallFunction measures on real kernels.
func TestLeaveSubprogram(t *testing.T) {
	v := func(major, minor uint16) []Option {
		return []Option{WithKernel(bpf.KernelVersion{Major: major, Minor: minor})}
	}
	tail := []ebpf.Instruction{ebpf.Mov64Reg(r6, r1), ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall)}
	load := []ebpf.Instruction{ebpf.Mov64Reg(r6, r1), ebpf.LdAbsB(0)}
	// calls uses stack bytes of stack and calls a subprogram that runs leave.
	calls := func(stack int16, leave []ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -stack, 0))
			a.Call("sub")
			exit0(a)
			a.Label("sub")
			a.Emit(leave...)
			exit0(a)
		}
	}
	unreached := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Call("sub")
		a.Label("out")
		exit0(a)
		a.Label("sub")
		a.Emit(tail...)
		exit0(a)
	}
	noResult := func(a *ebpf.Assembler) {
		a.Call("sub")
		a.Emit(ebpf.Exit())
		a.Label("sub")
		a.Emit(tail...)
		a.Emit(ebpf.Exit())
	}
	const wide = 1000 // a function that returns a 128-bit integer
	for _, tc := range []struct {
		walkCase

		// fn describes the subprogram, 0 leaves the BTF out.
		fn uint32
	}{
		{walkCase{name: "tail call", prog: calls(8, tail)}, fStaticI},
		{walkCase{name: "LD_ABS", prog: calls(8, load)}, fStaticI},
		{walkCase{name: "tail call without BTF", prog: calls(8, tail), insn: 4, kind: KindOther,
			want: "tail_call is not allowed in subprogs without BTF"}, 0},
		{walkCase{name: "LD_ABS without BTF", prog: calls(8, load), insn: 4, kind: KindOther,
			want: "LD_ABS is not allowed in subprogs without BTF"}, 0},
		{walkCase{name: "tail call without BTF, not reached", prog: unreached, insn: 5, kind: KindOther,
			want: "tail_call is not allowed in subprogs without BTF"}, 0},
		{walkCase{name: "tail call without BTF, not reached, on 5.4", prog: unreached, opts: v(5, 4)}, 0},
		{walkCase{name: "tail call in a void function", prog: calls(8, tail), insn: 4, kind: KindOther,
			want: "tail_call is only allowed in functions that return 'int'"}, fStaticV},
		{walkCase{name: "tail call in a function that returns 128 bits", prog: calls(8, tail), insn: 4, kind: KindOther,
			want: "tail_call is only allowed in functions that return 'int'"}, wide},
		{walkCase{name: "tail call without a result", prog: noResult, insn: 1, kind: KindUninit, want: "R0 !read_ok",
			opts: v(6, 12)}, fStaticI},
		{walkCase{name: "tail call below 224 bytes of stack", prog: calls(224, tail)}, fStaticI},
		{walkCase{name: "tail call below 232 bytes of stack", prog: calls(232, tail), want: "not implemented"}, fStaticI},
		{walkCase{name: "tail call below 232 bytes of stack on 6.6", prog: calls(232, tail), insn: 1, kind: KindLimit,
			want: "tail_calls are not allowed when call stack of previous frames is 256 bytes", opts: v(6, 6)}, fStaticI},
		{walkCase{name: "tail call below 248 bytes of stack", prog: calls(248, tail), insn: 1, kind: KindLimit,
			want: "tail_calls are not allowed when call stack of previous frames is 256 bytes"}, fStaticI},
		{walkCase{name: "LD_ABS below 248 bytes of stack", prog: calls(248, load)}, fStaticI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.program(t)
			switch tc.fn {
			case 0:
			case wide:
				subFuncs(p, fStaticI)
				p.BTF.Types[p.BTF.Type(p.BTF.Type(fStaticI).Ref).Ref].Size = 16
			default:
				subFuncs(p, tc.fn)
			}
			checkWalk(t, tc.walkCase, p)
		})
	}
	t.Run("result of a tail call in the main program", func(t *testing.T) {
		c := walkCase{typ: progs.TypeSchedCLS, insn: 5, kind: KindUninit, want: "R0 !read_ok",
			prog: func(a *ebpf.Assembler) { a.Emit(append(tail, ebpf.Exit())...) }}
		checkWalk(t, c, c.program(t))
	})
}
