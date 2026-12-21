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

// TestOracleSyscallCtxSizeRange measures the shortest context buffer that
// BPF_PROG_TEST_RUN takes for programs whose furthest access is not a plain
// load: a moved or variable pointer, and a context passed to a helper as
// memory, which kernels take from Linux 7.1. It must be the CtxSize of the
// verifier, whatever offset the run reaches.
func TestOracleSyscallCtxSizeRange(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	if !kern.AtLeast(bpf.KernelVersion{Major: 7, Minor: 1}) {
		t.Skipf("Linux %d.%d takes only the unmodified context pointer", kern.Major, kern.Minor)
	}
	const (
		r0 = ebpf.R0
		r1 = ebpf.R1
		r2 = ebpf.R2
		r3 = ebpf.R3
	)
	// masked is a word at off plus an offset that is read from the context
	// and masked.
	masked := func(mask int32, off int16) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, mask), ebpf.Add64Reg(r1, r2),
			ebpf.LdxW(r0, r1, off), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}
	}
	// comm passes the context plus off to bpf_get_current_comm as a buffer
	// of size bytes.
	comm := func(off, size int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, size), ebpf.CallImm(ebpf.HelperGetCurrentComm),
			ebpf.Mov64Imm(r0, 7), ebpf.Exit()}
	}
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"moved pointer", []ebpf.Instruction{ebpf.Add64Imm(r1, 12), ebpf.LdxW(r0, r1, 4), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"masked offset", masked(0x3c, 0)},
		{"masked offset plus a constant", masked(0x3c, 8)},
		{"sparse mask", masked(0x24, 0)},
		{"unaligned masked offset", masked(0x3f, 1)},
		{"offset bounded by a jump", []ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.JgtImm(r2, 100, 2), ebpf.Add64Reg(r1, r2),
			ebpf.LdxW(r0, r1, 0), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"mask and a tighter jump", []ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 0x3c), ebpf.JgtImm(r2, 42, 2),
			ebpf.Add64Reg(r1, r2), ebpf.LdxW(r0, r1, 0), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"variable store", []ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 0x3c), ebpf.Add64Reg(r1, r2),
			ebpf.Mov64Imm(r3, 1), ebpf.StxW(r1, r3, 0), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"helper memory", comm(0, 16)},
		{"helper memory, moved pointer", comm(8, 16)},
		{"helper memory, odd size", comm(0, 13)},
		{"helper memory, variable offset", []ebpf.Instruction{ebpf.LdxW(r3, r1, 0), ebpf.And64Imm(r3, 0x1c), ebpf.Add64Reg(r1, r3),
			ebpf.Mov64Imm(r2, 16), ebpf.CallImm(ebpf.HelperGetCurrentComm), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"helper memory, variable size", []ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 0x1f), ebpf.JeqImm(r2, 0, 1),
			ebpf.CallImm(ebpf.HelperGetCurrentComm), ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
		{"helper reads memory", []ebpf.Instruction{ebpf.Mov64Imm(r2, 24), ebpf.CallImm(ebpf.HelperTracePrintk),
			ebpf.Mov64Imm(r0, 7), ebpf.Exit()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, res, err := LoadProgram(ProgramSpec{Type: progs.TypeSyscall, Flags: bpfFSleepable, Instructions: tc.insns})
			if err != nil {
				t.Fatal(err)
			}
			v, verr := verifier.Verify(&verifier.Program{Instructions: tc.insns, Type: progs.TypeSyscall, Flags: verifier.FlagSleepable, GPL: true}, verifier.WithKernel(kern))
			if p == nil {
				t.Logf("kernel %d.%d refuses the program: %v %s", kern.Major, kern.Minor, res.Errno, lastLogLine(res.Log))
				if verr == nil {
					t.Error("the verifier accepts it")
				}
				return
			}
			defer func() { _ = p.Close() }()

			shortest := -1
			for size := range 256 {
				ret, err := p.TestRunWith(TestRunOptions{Ctx: make([]byte, size)})
				switch {
				case err == nil && ret != 7:
					t.Fatalf("buffer of %d: returned %d, want 7", size, ret)
				case err == nil && shortest < 0:
					shortest = size
				case err != nil && !errors.Is(err, syscall.EINVAL):
					t.Fatalf("buffer of %d: %v", size, err)
				case err != nil && shortest >= 0:
					t.Fatalf("buffer of %d is refused, but one of %d ran", size, shortest)
				}
			}
			if verr != nil {
				t.Logf("kernel %d.%d: shortest buffer %d, verifier: %v", kern.Major, kern.Minor, shortest, verr)
				if !errors.Is(verr, verifier.ErrNotImplemented) {
					t.Error("the verifier refuses a program that the kernel loads")
				}
				return
			}
			t.Logf("kernel %d.%d: shortest buffer %d, CtxSize %d", kern.Major, kern.Minor, shortest, v.CtxSize)
			if shortest != v.CtxSize {
				t.Errorf("the kernel's shortest buffer is %d, CtxSize is %d", shortest, v.CtxSize)
			}
		})
	}
}
