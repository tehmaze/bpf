package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// lwtPacket bounds-checks one byte of the packet, runs body with R2 at the
// byte, and returns 0.
func lwtPacket(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, skbData), ebpf.LdxW(r3, r1, skbDataEnd), ebpf.Mov64Reg(r4, r2),
			ebpf.Add64Imm(r4, 1), ebpf.JgtReg(r4, r3, int16(len(body))))
		a.Emit(body...)
		exit0(a)
	}
}

// ctxOp runs one instruction on the context and returns 0.
func ctxOp(in ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(in)
		exit0(a)
	}
}

func TestLWT(t *testing.T) {
	read, write := ebpf.LdxB(r0, r2, 0), ebpf.StB(r2, 0, 0)
	for _, typ := range []progs.Type{progs.TypeLWTIn, progs.TypeLWTOut, progs.TypeLWTXmit} {
		xmit := typ == progs.TypeLWTXmit
		cases := []walkCase{
			{name: "packet read", prog: lwtPacket(read)},
			{name: "packet write", prog: lwtPacket(write)},
			{name: "mark write", prog: ctxOp(ebpf.StW(r1, skbMark, 1))},
			{name: "cb write", prog: ctxOp(ebpf.StW(r1, skbCb, 1))},
			{name: "sk read", prog: ctxOp(ebpf.LdxDW(r0, r1, skbSk))},
			{name: "tc_classid read", prog: ctxOp(ebpf.LdxH(r0, r1, skbTCClassid)),
				want: "invalid bpf_context access off=72 size=2", kind: KindContext},
			{name: "tc_index write", prog: ctxOp(ebpf.StW(r1, skbTCIndex, 1)),
				want: "invalid bpf_context access off=44 size=4", kind: KindContext},
			{name: "data_meta read", prog: ctxOp(ebpf.LdxW(r0, r1, skbDataMeta)),
				want: "invalid bpf_context access off=140 size=4", kind: KindContext},
			{name: "family read", prog: ctxOp(ebpf.LdxW(r0, r1, skbFamily)),
				want: "invalid bpf_context access off=88 size=4", kind: KindContext},
			{name: "legacy packet load", prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdAbsB(0))
				exit0(a)
			}, want: "BPF_LD_[ABS|IND] instructions not allowed for this program type", insn: 1, kind: KindOther},
		}
		if !xmit {
			cases[1].want, cases[1].insn, cases[1].kind = "cannot write into packet", 5, KindMemAccess
		}
		for _, c := range cases {
			t.Run(typ.String()+"/"+c.name, func(t *testing.T) {
				c.typ = typ
				checkWalk(t, c, c.program(t))
			})
		}
	}
}
