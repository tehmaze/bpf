package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// TestProbeReadUserStrPerRelease checks how bpf_probe_read_str reads a user
// string on each side of the releases that changed it: the result, and the
// eight bytes of a destination that held 0xff.
func TestProbeReadUserStrPerRelease(t *testing.T) {
	const addr = 0x7f0000001000
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	for _, tc := range []struct {
		str  string
		kern bpf.KernelVersion
		ret  uint64
		dst  uint64
	}{
		{"\x00", v(5, 4), 1, 0xffffffffffffff00},
		{"\x00", v(5, 10), 0, 0},
		{"\x00", v(6, 12), 0, 0},
		{"\x00", v(6, 18), 1, 0},
		{"\x00", bpf.KernelVersion{}, 1, 0},
		{"ab\x00", v(5, 4), 3, 0xffffffffff006261},
		{"ab\x00", v(5, 10), 3, 0x6261},
		{"ab\x00", v(6, 18), 3, 0x6261},
	} {
		for _, dst := range []bool{false, true} {
			insns := []Instruction{
				Mov64Imm(R1, -1), StxDW(R10, R1, -8),
				Mov64Reg(R1, R10), Add64Imm(R1, -8),
				Mov64Imm(R2, 8), LdImm64(R3, addr),
				CallImm(HelperProbeReadStr),
			}
			want := tc.ret
			if dst {
				insns, want = append(insns, LdxDW(R0, R10, -8)), tc.dst
			}
			vm, err := New(append(insns, Exit()), WithKernel(tc.kern))
			if err != nil {
				t.Fatal(err)
			}
			user := &ctx.Memory{}
			if err := user.Map(addr, []byte(tc.str)); err != nil {
				t.Fatal(err)
			}
			got, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{User: user})
			if err != nil || got != want {
				t.Errorf("%q on %v (destination %v): %#x, %v, want %#x", tc.str, tc.kern, dst, got, err, want)
			}
		}
	}
}
