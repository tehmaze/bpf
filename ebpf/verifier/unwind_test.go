package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCallxAndUnwinding checks the instruction forms of Linux 7.4: the older
// releases refuse them, and the walk does not judge them on 7.4.
func TestCallxAndUnwinding(t *testing.T) {
	with := func(in ebpf.Instruction, set func(*ebpf.Instruction)) ebpf.Instruction {
		set(&in)
		return in
	}
	src := func(n ebpf.Register) func(*ebpf.Instruction) { return func(in *ebpf.Instruction) { in.Src = n } }
	imm := func(in *ebpf.Instruction) { in.Imm = 1 }
	callx := ebpf.Instruction{Op: opCallX, Dst: r8}
	mayGoto := ebpf.Instruction{Op: ebpf.OpMayGoto}
	exit := with(ebpf.Exit(), src(1))

	for _, tc := range []struct {
		name string
		in   ebpf.Instruction
		old  string // the rejection of Linux 7.3
		want string // the rejection of Linux 7.4, empty for not implemented
	}{
		{"callx", callx, "indirect calls are not supported", ""},
		{"unwind exit", exit, "BPF_EXIT uses reserved fields", ""},
		{"unwind goto", with(mayGoto, src(1)), "BPF_JCOND uses reserved fields", ""},
		{"exit, src 2", with(ebpf.Exit(), src(2)), "BPF_EXIT uses reserved fields", "BPF_EXIT uses reserved fields"},
		{"unwind exit with an immediate", with(exit, imm), "BPF_EXIT uses reserved fields", "BPF_EXIT uses reserved fields"},
		{"may_goto, src 2", with(mayGoto, src(2)), "BPF_JCOND uses reserved fields", "BPF_JCOND uses reserved fields"},
		{"callx with an immediate", with(callx, imm), "BPF_CALL uses reserved fields", "BPF_CALL|BPF_X uses reserved fields"},
		{"callx with a source", with(callx, src(1)), "BPF_CALL uses reserved fields", "BPF_CALL|BPF_X uses reserved fields"},
	} {
		for _, minor := range []uint16{3, 4} {
			want := tc.old
			if minor == 4 {
				want = tc.want
			}
			p := &Program{
				Instructions: []ebpf.Instruction{ebpf.Mov64Imm(r8, 0), ebpf.Mov64Imm(r0, 0), tc.in, ebpf.Exit()},
				Type:         progs.TypeSchedCLS, GPL: true,
			}
			_, err := Verify(p, WithKernel(bpf.KernelVersion{Major: 7, Minor: minor}))
			switch {
			case err == nil:
				t.Errorf("%s on 7.%d: accepted", tc.name, minor)
			case want == "" && !errors.Is(err, ErrNotImplemented):
				t.Errorf("%s on 7.%d: %v, want ErrNotImplemented", tc.name, minor, err)
			case want != "" && !strings.Contains(err.Error(), want):
				t.Errorf("%s on 7.%d: %v, want %q", tc.name, minor, err, want)
			}
		}
	}
}
