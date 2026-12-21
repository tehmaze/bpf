package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestTailCallContextSize checks a syscall program that needs 4 bytes of
// context and tail-calls one that needs 64: the first refuses a buffer below
// 4 bytes, and a load of the second past the buffer fails the run and reads
// nothing outside it.
func TestTailCallContextSize(t *testing.T) {
	target, err := ebpf.New([]ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 60), ebpf.Exit()},
		ebpf.WithProgramType(progs.TypeSyscall), ebpf.WithVerifier(New()))
	if err != nil {
		t.Fatal(err)
	}
	pa := maps.NewProgArray(1)
	if err := pa.Set(0, target); err != nil {
		t.Fatal(err)
	}
	entry, err := ebpf.New([]ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 0),
		ebpf.LdMapFD(ebpf.R2, 0),
		ebpf.Mov64Imm(ebpf.R3, 0),
		ebpf.CallImm(ebpf.HelperTailCall),
		ebpf.Mov64Imm(ebpf.R0, 99),
		ebpf.Exit(),
	}, ebpf.WithProgramType(progs.TypeSyscall), ebpf.WithVerifier(New()), ebpf.WithMaps(pa))
	if err != nil {
		t.Fatal(err)
	}
	if entry.Unverified() != nil {
		t.Fatal(entry.Unverified())
	}
	for _, tc := range []struct {
		size int
		want error
	}{{3, bpf.ErrShortBuffer}, {4, bpf.ErrOutOfBounds}, {63, bpf.ErrOutOfBounds}, {64, nil}} {
		if _, err := entry.RunRaw(make([]byte, tc.size), nil); !errors.Is(err, tc.want) {
			t.Errorf("context of %d bytes: %v, want %v", tc.size, err, tc.want)
		}
	}
}
