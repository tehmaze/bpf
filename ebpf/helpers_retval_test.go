package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestRetvalHelpers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		insns []Instruction
		start int32
		want  uint64
		final int32
	}{
		{"get starts at zero", prog(callH(HelperGetRetval), exit()), 0, 0, 0},
		{"get sees the value the host set", prog(callH(HelperGetRetval), exit()), -13, ^uint64(12), -13},
		{"set returns zero", prog(movK(R1, -1), callH(HelperSetRetval), exit()), 5, 0, -1},
		{"get after set", prog(movK(R1, -13), callH(HelperSetRetval), callH(HelperGetRetval), exit()), 0, ^uint64(12), -13},
		{"set replaces an earlier value", prog(
			movK(R1, 7), callH(HelperSetRetval), movK(R1, 9), callH(HelperSetRetval), callH(HelperGetRetval), exit()), 0, 9, 9},
		{"only the low 32 bits count", prog(
			movK(R1, -1), alu64K(ALULsh, R1, 32), alu64K(ALUAdd, R1, 4), callH(HelperSetRetval), callH(HelperGetRetval), exit()), 0, 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := &ctx.Env{Retval: tc.start}
			got := runWith(t, tc.insns, ctx.NewSKB(progs.TypeCgroupSKB, make([]byte, 64)), env)
			if got != tc.want {
				t.Errorf("returned %#x, want %#x", got, tc.want)
			}
			if env.Retval != tc.final {
				t.Errorf("Env.Retval = %d, want %d", env.Retval, tc.final)
			}
		})
	}
}

func TestRetvalPrototypes(t *testing.T) {
	for id, name := range map[int32]string{HelperGetRetval: "get_retval", HelperSetRetval: "set_retval"} {
		p, ok := HelperPrototype(id)
		if !ok || p.Name != name || p.Ret != RetInteger {
			t.Errorf("prototype of %d = %+v, %v", id, p, ok)
		}
	}
}
