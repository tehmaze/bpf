package seccomp

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// limitProgram returns a valid seccomp program of n instructions: n-1 loads
// of the syscall number and a final RET ALLOW.
func limitProgram(n int) []cbpf.RawInstruction {
	prog := make([]cbpf.RawInstruction, n)
	for i := range prog[:n-1] {
		prog[i] = stmt(tLdAbsW, 0)
	}
	prog[n-1] = stmt(tRetK, uint32(ActAllow))
	return prog
}

func TestProgramLengthLimit(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want bool
	}{
		{cbpf.MaxInstructions - 1, true},
		{cbpf.MaxInstructions, true},
		{cbpf.MaxInstructions + 1, false},
	} {
		prog := limitProgram(tc.n)
		check := func(name string, err error) {
			t.Helper()
			switch {
			case tc.want && err != nil:
				t.Errorf("%s with %d instructions: %v", name, tc.n, err)
			case !tc.want && !errors.Is(err, bpf.ErrInvalidProgram):
				t.Errorf("%s with %d instructions: error %v, want one wrapping ErrInvalidProgram", name, tc.n, err)
			}
		}
		check("ValidateFilter", ValidateFilter(prog))
		_, err := NewFilter(prog, binary.LittleEndian)
		check("NewFilter", err)
	}
}
