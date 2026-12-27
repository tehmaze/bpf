package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// verdict74 checks err against want: "" for an accepted program, "?" for one
// left unjudged, else a part of the rejection.
func verdict74(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "":
		if err != nil {
			t.Errorf("rejected: %v", err)
		}
	case want == "?":
		if !errors.Is(err, ErrNotImplemented) {
			t.Errorf("got %v, want not implemented", err)
		}
	case err == nil || errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), want):
		t.Errorf("got %v, want %q", err, want)
	}
}

// TestPacketForGlobalFunction passes packet memory to a global function,
// which may write it, in program types that may and may not write packets.
func TestPacketForGlobalFunction(t *testing.T) {
	word := btf.Type{Kind: btf.KindInt, Name: "u64", Size: 8}
	caller := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r7, r1, skbData), ebpf.LdxW(r8, r1, skbDataEnd), ebpf.Mov64Reg(r1, r7), ebpf.Add64Imm(r1, 8))
		a.Jump(ebpf.JgtReg(r1, r8, 0), "out")
		a.Emit(ebpf.Mov64Reg(r1, r7))
		a.Call("g")
	}
	for _, c := range []struct {
		typ      progs.Type
		old, new string
	}{
		{typ: progs.TypeSchedCLS},
		{typ: progs.TypeSKSKB},
		{typ: progs.TypeCgroupSKB, new: errPacketAccess},
		{typ: progs.TypeLWTIn, new: errPacketAccess},
		{typ: progs.TypeLWTOut, new: errPacketAccess},
	} {
		t.Run(c.typ.String(), func(t *testing.T) {
			p := memArg(t, word, "", caller, func(*ebpf.Assembler) {})
			p.Type = c.typ
			_, err := Verify(p, onKernel(7, 3)...)
			verdict74(t, err, c.old)
			_, err = Verify(p, onKernel(7, 4)...)
			verdict74(t, err, c.new)
		})
	}
}

// TestPacketSlices covers a packet as the buffer of a slice, and slices of
// the packet given to what may move the packet.
func TestPacketSlices(t *testing.T) {
	packet := ins(ebpf.LdxW(r8, r6, skbData), ebpf.LdxW(r9, r6, skbDataEnd), ebpf.Mov64Reg(r1, r8),
		ebpf.Add64Imm(r1, 14), ebpf.JgtReg(r1, r9, 7))
	intoPacket := append(append(ins(ebpf.Mov64Reg(r3, r8)), at(r1, dynOff)...),
		ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r4, 14), kcall(kDynSlice))
	store := ins(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r7), ebpf.Mov64Imm(r4, 14),
		ebpf.Mov64Imm(r5, 0), ebpf.JeqImm(r7, 0, 1), ebpf.CallImm(9))
	for _, c := range []struct {
		name     string
		typ      progs.Type
		prog     func(a *ebpf.Assembler)
		old, new string
	}{
		{name: "packet as the buffer", typ: progs.TypeSchedCLS,
			prog: ctxProg(fromCtx(kDynFromSkb, dynOff), packet, intoPacket, ins(ebpf.Mov64Imm(r0, 0)))},
		{name: "packet as the buffer, read-only", typ: progs.TypeCgroupSKB,
			prog: ctxProg(fromCtx(kDynFromSkb, dynOff), packet, intoPacket, ins(ebpf.Mov64Imm(r0, 0))),
			old:  "cannot write into packet", new: errPacketAccess},
		{name: "slice stored into the packet", typ: progs.TypeSchedCLS,
			prog: ctxProg(bufInit(), fromCtx(kDynFromSkb, dynOff), sliceOf(kDynSlice, dynOff, 14, true), keepSlice(), store),
			new:  errPacketAccess},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, k := range []struct {
				minor uint16
				want  string
			}{{3, c.old}, {4, c.new}} {
				wc := walkCase{typ: c.typ, gpl: true, prog: c.prog}
				_, err := Verify(wc.program(t), onKernel(7, k.minor)...)
				verdict74(t, err, k.want)
			}
		})
	}
}
