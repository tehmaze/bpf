package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// ldAbsSub calls the subprogram at label sub with the context in R1, runs
// after with its result in R0, and then returns 0. The subprogram loads a
// packet word with LD_ABS and returns ret.
func ldAbsSub(ret int32, after ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Call("sub")
		a.Emit(after...)
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdAbsW(0), ebpf.Mov64Imm(r0, ret), ebpf.Exit())
	}
}

// ldAbsCases are the walk cases of LD_ABS and LD_IND in subprograms and
// callbacks.
var ldAbsCases = []walkCase{
	{intFuncs: true, name: "subprogram", prog: ldAbsSub(1)},
	// A load outside the packet returns 0 to the caller, which then reads
	// a register nothing set.
	{intFuncs: true, name: "subprogram that fails the load", prog: ldAbsSub(1, ebpf.JneImm(r0, 0, 1), ebpf.Mov64Reg(r0, r9)),
		want: "R9 !read_ok", insn: 2, kind: KindUninit},
	// The failed load returns exactly 0.
	{intFuncs: true, name: "subprogram that fails the load, returning 0", prog: ldAbsSub(0, ebpf.JeqImm(r0, 0, 1), ebpf.Mov64Reg(r0, r9))},
	{intFuncs: true, name: "subprogram on Linux 6.19, which misses the failed load",
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 19})},
		prog: ldAbsSub(1, ebpf.JneImm(r0, 0, 1), ebpf.Mov64Reg(r0, r9)), want: "R9 !read_ok", insn: 2, kind: KindUninit},
	{intFuncs: true, name: "callback", prog: withCallback(1, ebpf.Mov64Reg(r6, r1), ebpf.LdAbsW(0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
		want: "cannot use BPF_LD_[ABS|IND] within callback", insn: 12, kind: KindOther, noRun: true},
	{intFuncs: true, name: "subprogram of a callback", prog: func(a *ebpf.Assembler) {
		loopCall(1)(a)
		a.Call("sub")
		exit0(a)
		a.Label("sub")
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r7, 0), ebpf.LdIndW(r7, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "cannot use BPF_LD_[ABS|IND] within callback", insn: 16, kind: KindOther, noRun: true},
}

func TestLegacyLoadInSubprograms(t *testing.T) { runWalkCases(t, ldAbsCases) }

func TestLegacyLoadInGlobalFunctions(t *testing.T) {
	// main calls g(ctx), which loads a packet byte with LD_IND. The
	// failed load returns 0 from g, which is checked as g's exit.
	insns := []ebpf.Instruction{
		ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r7, 0), ebpf.LdIndB(r7, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit(),
	}
	if _, err := Verify(withFunc(insns, 3, fCtx)); err != nil {
		t.Fatalf("rejected: %v", err)
	}

	// The same function called from a bpf_loop callback, which gets the
	// context from the loop's stack slot.
	insns = []ebpf.Instruction{
		ebpf.StxDW(r10, r1, -16), ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 1), ebpf.LdFunc(r2, 7),
		ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(helperLoop),
		ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		ebpf.LdxDW(r1, r2, 0), ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), // callback, at 11
		ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r7, 0), ebpf.LdIndB(r7, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit(), // g, at 15
	}
	p := withFunc(insns, 15, fCtx)
	p.FuncInfo = []btf.FuncInfo{{InsnOff: 0, TypeID: fMain}, {InsnOff: 11, TypeID: fStaticV}, {InsnOff: 15, TypeID: fCtx}}
	_, err := Verify(p)
	if err == nil || !strings.Contains(err.Error(), "cannot use BPF_LD_[ABS|IND] within callback") {
		t.Fatalf("got %v, want a callback rejection", err)
	}

	// g reaching LD_IND through a static function it calls.
	insns = append(insns[:14], ebpf.CallRel(2), ebpf.Mov64Imm(r0, 1), ebpf.Exit(), // g, at 15
		ebpf.Mov64Reg(r6, r1), ebpf.Mov64Imm(r7, 0), ebpf.LdIndB(r7, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()) // at 18
	p = withFunc(insns, 15, fCtx)
	p.FuncInfo = []btf.FuncInfo{
		{InsnOff: 0, TypeID: fMain}, {InsnOff: 11, TypeID: fStaticV}, {InsnOff: 15, TypeID: fCtx}, {InsnOff: 18, TypeID: fStaticI},
	}
	_, err = Verify(p)
	if err == nil || !strings.Contains(err.Error(), "cannot use BPF_LD_[ABS|IND] within callback") {
		t.Fatalf("through a static function: got %v, want a callback rejection", err)
	}
}
