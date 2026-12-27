package verifier

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestPacketRangeByUpperBound covers pointers into the packet at an unknown
// offset, four bytes apart, on the releases that derive the range of one from
// the upper bound of the other. The offset is a multiple of four up to
// limit: a limit of 26 makes the kernel bound the two pointers two bytes
// apart.
func TestPacketRangeByUpperBound(t *testing.T) {
	const (
		meta = 8 // xdp_md.data_meta
		data = 0 // xdp_md.data
	)
	// R2 is the start plus the unknown offset and R3 is R2 plus 4. R3 is
	// compared with the end in R7 and load then reads the packet.
	type shape struct {
		typ        progs.Type
		start, end int16
		limit      int32
		cmp        ebpf.Register
		load       ebpf.Instruction
	}
	skb := func(limit int32, cmp ebpf.Register, load ebpf.Instruction) shape {
		return shape{progs.TypeSchedCLS, skbData, skbDataEnd, limit, cmp, load}
	}
	for _, c := range []struct {
		name  string
		shape shape

		// want is the refusal on every release and old the one that
		// Linux 7.1 and 7.2 add.
		want, old string
	}{
		{name: "load through the lower pointer", shape: skb(26, r3, ebpf.LdxW(r0, r2, 0)),
			old: "invalid access to packet, off=26 size=4"},
		{name: "bounds four apart", shape: skb(16, r3, ebpf.LdxW(r0, r2, 0))},
		{name: "load through the compared pointer", shape: skb(26, r3, ebpf.LdxW(r0, r3, -4))},
		{name: "metadata", shape: shape{progs.TypeXDP, meta, data, 26, r3, ebpf.LdxW(r0, r2, 0)},
			old: "invalid access to packet, off=26 size=4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := c.shape
			var a ebpf.Assembler
			a.Emit(ebpf.Mov64Reg(r8, r1), ebpf.CallImm(hKtime), ebpf.Mov64Reg(r6, r0),
				ebpf.LdxW(r2, r8, s.start), ebpf.LdxW(r7, r8, s.end))
			a.Emit(ebpf.And64Imm(r6, 0x1c))
			a.Jump(ebpf.JgtImm(r6, s.limit, 0), "out")
			a.Emit(ebpf.Add64Reg(r2, r6), ebpf.Mov64Reg(r3, r2), ebpf.Add64Imm(r3, 4))
			a.Jump(ebpf.JgtReg(s.cmp, r7, 0), "out")
			a.Emit(s.load)
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 2), ebpf.Exit())
			insns, err := a.Assemble()
			if err != nil {
				t.Fatal(err)
			}
			p := &Program{Instructions: insns, Type: s.typ, GPL: true}
			for _, minor := range []uint16{0, 1, 2, 3, 4} {
				want := c.want
				if c.old != "" && (minor == 1 || minor == 2) {
					want = c.old
				}
				_, err := Verify(p, onKernel(7, minor)...)
				t.Run(fmt.Sprintf("7.%d", minor), func(t *testing.T) { verdict74(t, err, want) })
			}
		})
	}
}
