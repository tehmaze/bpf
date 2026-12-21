package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCheckerContextSize checks that a VM whose syscall program this package
// accepted refuses a context that ends before the furthest access, also one
// on a path that the run does not take.
func TestCheckerContextSize(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R0, ebpf.R1, 0),
		ebpf.JneImm(ebpf.R0, 0, 1),
		ebpf.LdxW(ebpf.R0, ebpf.R1, 4),
		ebpf.Exit(),
	}
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSyscall), ebpf.WithVerifier(New()))
	if err != nil {
		t.Fatal(err)
	}
	if vm.Unverified() != nil {
		t.Fatal(vm.Unverified())
	}
	buf := []byte{1, 0, 0, 0, 2, 0, 0, 0}
	for n := range buf {
		if _, err := vm.RunRaw(buf[:n], nil); !errors.Is(err, bpf.ErrShortBuffer) {
			t.Errorf("context of %d bytes: %v, want ErrShortBuffer", n, err)
		}
	}
	if r, err := vm.RunRaw(buf, nil); err != nil || r != 1 {
		t.Errorf("context of %d bytes: %d, %v, want 1", len(buf), r, err)
	}
}
