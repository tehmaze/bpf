//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

// TestOraclePacketRange loads programs that read the packet through pointers
// at an unknown offset, four bytes apart, after comparing the higher one with
// the end. Every read is within the bytes compared; Linux 7.1 and 7.2 refuse
// some of them.
func TestOraclePacketRange(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, c := range []struct {
		name       string
		env        string
		start, end int16

		// limit bounds the offset, a multiple of four: 26 makes the
		// kernel bound the two pointers two bytes apart.
		limit int32
		load  ebpf.Instruction
	}{
		{"load through the lower pointer", "sched_cls", 76, 80, 26, ebpf.LdxW(cR0, cR2, 0)},
		{"bounds four apart", "sched_cls", 76, 80, 16, ebpf.LdxW(cR0, cR2, 0)},
		{"load through the compared pointer", "sched_cls", 76, 80, 26, ebpf.LdxW(cR0, cR3, -4)},
		{"metadata, load through the lower pointer", "xdp", 8, 0, 26, ebpf.LdxW(cR0, cR2, 0)},
		{"metadata, bounds four apart", "xdp", 8, 0, 16, ebpf.LdxW(cR0, cR2, 0)},
	} {
		var a ebpf.Assembler
		a.Emit(ebpf.Mov64Reg(cR8, cR1), ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR6, cR0),
			ebpf.LdxW(cR2, cR8, c.start), ebpf.LdxW(cR7, cR8, c.end), ebpf.And64Imm(cR6, 0x1c))
		a.Jump(ebpf.JgtImm(cR6, c.limit, 0), "out")
		a.Emit(ebpf.Add64Reg(cR2, cR6), ebpf.Mov64Reg(cR3, cR2), ebpf.Add64Imm(cR3, 4))
		a.Jump(ebpf.JgtReg(cR3, cR7, 0), "out")
		a.Emit(c.load)
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(cR0, 2), ebpf.Exit())
		insns, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(c.name, func(t *testing.T) {
			cilCheck(t, k, rel, cilCase{helper: "packet_range", name: c.name, env: cilEnvNamed(c.env), license: "GPL", insns: insns})
		})
	}
}
