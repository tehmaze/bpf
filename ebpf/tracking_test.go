package ebpf

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// fakeVerifier records what New passed it and returns err.
type fakeVerifier struct {
	err   error
	out   VerifyOutput
	calls int
	in    VerifyInput
}

func (f *fakeVerifier) Verify(_ []Instruction, in VerifyInput) (VerifyOutput, error) {
	f.calls++
	f.in = in
	return f.out, f.err
}

func TestWithVerifier(t *testing.T) {
	ok := []Instruction{Mov64Imm(R0, 7), Exit()}
	rejected := errors.New("rejected")
	unjudged := fmt.Errorf("%w: no rules", ErrNotVerified)

	t.Run("accept", func(t *testing.T) {
		v := &fakeVerifier{}
		m := maps.NewArray(4, 1)
		fs := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})
		vm, err := New(ok, WithVerifier(v), WithProgramType(progs.TypeXDP), WithFeatures(fs), WithMaps(m))
		if err != nil {
			t.Fatal(err)
		}
		if v.calls != 1 || v.in.ProgramType != progs.TypeXDP || v.in.Features != fs || len(v.in.Maps) != 1 || v.in.Maps[0] != m {
			t.Errorf("verifier called %d times with %+v", v.calls, v.in)
		}
		if vm.Unverified() != nil {
			t.Errorf("Unverified() = %v", vm.Unverified())
		}
	})
	t.Run("context size", func(t *testing.T) {
		vm, err := New(ok, WithVerifier(&fakeVerifier{out: VerifyOutput{CtxSize: 8}}))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{0, 7, 8, 9} {
			for name, run := range map[string]func() (uint64, error){
				"Run":    func() (uint64, error) { return vm.Run(make([]byte, n)) },
				"RunRaw": func() (uint64, error) { return vm.RunRaw(make([]byte, n), nil) },
			} {
				r, err := run()
				if n < 8 && !errors.Is(err, bpf.ErrShortBuffer) {
					t.Errorf("%s with %d bytes = %v, want ErrShortBuffer", name, n, err)
				}
				if n >= 8 && (err != nil || r != 7) {
					t.Errorf("%s with %d bytes = %d, %v", name, n, r, err)
				}
			}
		}
	})
	t.Run("reject", func(t *testing.T) {
		if _, err := New(ok, WithVerifier(&fakeVerifier{err: rejected})); !errors.Is(err, rejected) {
			t.Fatalf("New = %v, want the verifier's error", err)
		}
	})
	t.Run("not verified", func(t *testing.T) {
		v := &fakeVerifier{err: unjudged}
		vm, err := New(ok, WithVerifier(v))
		if err != nil {
			t.Fatal(err)
		}
		if v.in.ProgramType != progs.TypeUnspec {
			t.Errorf("program type %v, want unspec", v.in.ProgramType)
		}
		if !errors.Is(vm.Unverified(), unjudged) {
			t.Errorf("Unverified() = %v, want %v", vm.Unverified(), unjudged)
		}
		if r, err := vm.Run(nil); err != nil || r != 7 {
			t.Errorf("Run = %d, %v", r, err)
		}
	})
	t.Run("structural check first", func(t *testing.T) {
		v := &fakeVerifier{}
		if _, err := New([]Instruction{Mov64Imm(R0, 0)}, WithVerifier(v)); err == nil {
			t.Fatal("New accepted a program with no exit")
		}
		if v.calls != 0 {
			t.Errorf("verifier ran on a program the structural check rejects")
		}
	})
	t.Run("Verify does not run it", func(t *testing.T) {
		if err := Validate(ok, WithVerifier(&fakeVerifier{err: rejected})); err != nil {
			t.Fatalf("Verify = %v", err)
		}
	})
}
