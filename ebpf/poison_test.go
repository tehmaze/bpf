package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// TestUnknownHelperInDeadCode checks that a call of a helper that does not
// exist is accepted where a constant branch makes it unreachable, as the
// kernel's verifier does, and refused where it can run. libbpf rewrites a call
// it cannot resolve into such a call.
func TestUnknownHelperInDeadCode(t *testing.T) {
	const poison = 0xbad2310
	guarded := []Instruction{
		Mov64Imm(R1, 0),
		JeqImm(R1, 0, 1),
		CallImm(poison),
		Mov64Imm(R0, 7),
		Exit(),
	}
	open := []Instruction{
		Mov64Imm(R0, 7),
		CallImm(poison),
		Exit(),
	}
	k := bpf.KernelVersion{Major: 5, Minor: 4}
	for _, tc := range []struct {
		name string
		prog []Instruction
		opts []Option
		ok   bool
	}{
		{"guarded under a kernel", guarded, []Option{WithKernel(k)}, true},
		{"guarded under the newest kernel", guarded, []Option{WithKernel(bpf.KernelVersion{Major: 7, Minor: 0})}, true},
		{"reachable under a kernel", open, []Option{WithKernel(k)}, false},
		{"reachable without a kernel", open, nil, false},
		{"guarded without a kernel", guarded, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := New(tc.prog, tc.opts...)
			if !tc.ok {
				if !errors.Is(err, bpf.ErrUnknownHelper) {
					t.Fatalf("got %v, want an unknown helper", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.Run(nil)
			if err != nil || got != 7 {
				t.Errorf("ran to %d, %v", got, err)
			}
		})
	}
}
