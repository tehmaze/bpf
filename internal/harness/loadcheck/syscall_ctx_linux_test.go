package loadcheck

import (
	"errors"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleSyscallCtxSize checks what BPF_PROG_TEST_RUN does with a context
// buffer that is shorter than the furthest context access of a syscall
// program: it refuses the run with EINVAL, also when the access is on a path
// that the run would not take. A buffer of exactly that size runs. The
// interpreter with the verifier attached must do the same.
func TestOracleSyscallCtxSize(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	if !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 14}) {
		t.Skipf("Linux %d.%d has no syscall programs", kern.Major, kern.Minor)
	}
	const (
		r0 = ebpf.R0
		r1 = ebpf.R1
		r2 = ebpf.R2
	)
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction
		size  int    // the end of the furthest access
		want  uint32 // the return value of a run
	}{
		{"none", []ebpf.Instruction{ebpf.Mov64Imm(r0, 7), ebpf.Exit()}, 0, 7},
		{"load at 0", []ebpf.Instruction{ebpf.LdxW(r0, r1, 0), ebpf.Exit()}, 4, 0x04030201},
		{"load at 4", []ebpf.Instruction{ebpf.LdxW(r0, r1, 4), ebpf.Exit()}, 8, 0x08070605},
		{"load at 60", []ebpf.Instruction{ebpf.LdxW(r0, r1, 60), ebpf.Exit()}, 64, 0x403f3e3d},
		{"furthest load first", []ebpf.Instruction{ebpf.LdxW(r2, r1, 4), ebpf.LdxW(r0, r1, 0), ebpf.Exit()}, 8, 0x04030201},
		{"store at 4", []ebpf.Instruction{ebpf.Mov64Imm(r2, 1), ebpf.StxW(r1, r2, 4), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}, 8, 7},
		{"load on the path not taken", []ebpf.Instruction{
			ebpf.LdxW(r0, r1, 0),
			ebpf.JneImm(r0, 0, 1),
			ebpf.LdxW(r0, r1, 4),
			ebpf.Exit(),
		}, 8, 0x04030201},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, res, err := LoadProgram(ProgramSpec{Type: progs.TypeSyscall, Flags: bpfFSleepable, Instructions: tc.insns})
			if err != nil {
				t.Fatal(err)
			}
			if p == nil {
				t.Fatalf("the kernel refused the program: %+v", res)
			}
			defer func() { _ = p.Close() }()

			v, err := verifier.Verify(&verifier.Program{Instructions: tc.insns, Type: progs.TypeSyscall, Flags: verifier.FlagSleepable, GPL: true}, verifier.WithKernel(kern))
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("not judged by the verifier: %v", err)
			case err != nil:
				t.Errorf("the verifier refused the program: %v", err)
			case v.CtxSize != tc.size:
				t.Errorf("CtxSize = %d, want %d", v.CtxSize, tc.size)
			}

			vm, err := ebpf.New(tc.insns, ebpf.WithProgramType(progs.TypeSyscall), ebpf.WithKernel(kern), ebpf.WithVerifier(verifier.New()))
			if err != nil {
				t.Fatal(err)
			}

			for size := max(0, tc.size-4); size <= tc.size+4; size++ {
				buf := make([]byte, size)
				for i := range buf {
					buf[i] = byte(i + 1)
				}
				ret, err := p.TestRunWith(TestRunOptions{Ctx: buf})
				t.Logf("kernel %d.%d: furthest access ends at %d, buffer of %d: returned %#x, error %v", kern.Major, kern.Minor, tc.size, size, ret, err)
				if size < tc.size {
					if !errors.Is(err, syscall.EINVAL) {
						t.Errorf("buffer of %d: got %v, want EINVAL", size, err)
					}
				} else if err != nil || ret != tc.want {
					t.Errorf("buffer of %d: returned %#x, error %v, want %#x", size, ret, err, tc.want)
				}
				if vm.Unverified() != nil {
					continue
				}
				ours, err := vm.RunRaw(buf, nil)
				if size < tc.size {
					if !errors.Is(err, bpf.ErrShortBuffer) {
						t.Errorf("buffer of %d: the interpreter gives %v, want ErrShortBuffer", size, err)
					}
				} else if err != nil || uint32(ours) != tc.want {
					t.Errorf("buffer of %d: the interpreter returned %#x, error %v, want %#x", size, ours, err, tc.want)
				}
			}
		})
	}
}
