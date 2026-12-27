package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// TestStackBudget checks the stack that a program may use: 2048 bytes from
// Linux 7.4 where a JIT lays out large frames, 512 otherwise.
func TestStackBudget(t *testing.T) {
	on := func(minor uint16, arch string) Option {
		b := kernel.NewBuilder("test")
		b.SetKernel(bpf.KernelVersion{Major: 7, Minor: minor})
		b.SetArch(arch)
		return WithFeatures(b.Set())
	}
	store := func(off int16) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.StDW(r10, off, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	}
	calls := func(n int16) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.StDW(r10, -n, 0), ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.StDW(r10, -n, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	}
	// The redirect is behind a branch that no path takes.
	redirects := []ebpf.Instruction{ebpf.StDW(r10, -520, 0), ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 1),
		ebpf.CallImm(since.HelperCloneRedirect), ebpf.Exit()}

	const below = "invalid write to stack R10 off=-520 size=8"
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction
		opt   Option
		want  string
	}{
		{"520 bytes on 7.3", store(-520), on(3, "x86_64"), below},
		{"520 bytes on 7.4", store(-520), on(4, "x86_64"), ""},
		{"520 bytes on 7.4 without an architecture", store(-520), on(4, ""), ""},
		{"520 bytes on 7.4, arm64", store(-520), on(4, "aarch64"), ""},
		{"520 bytes on 7.4, riscv64", store(-520), on(4, "riscv64"), below},
		{"520 bytes on 7.4 with clone_redirect", redirects, on(4, "x86_64"), below},
		{"2048 bytes on 7.4", store(-2048), on(4, "x86_64"), ""},
		{"2056 bytes on 7.4", store(-2056), on(4, "x86_64"), "invalid write to stack R10 off=-2056 size=8"},
		{"640 bytes over two frames on 7.3", calls(320), on(3, "x86_64"), "combined stack size of 2 calls is 640. Too large"},
		{"640 bytes over two frames on 7.4", calls(320), on(4, "x86_64"), ""},
		{"2112 bytes over two frames on 7.4", calls(1056), on(4, "x86_64"), "combined stack size of 2 calls is 2112. Too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(&Program{Instructions: tc.insns, Type: progs.TypeSchedCLS, GPL: true}, tc.opt)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}
