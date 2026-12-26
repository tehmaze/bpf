package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestMissingInputs checks that the error of an unjudged program names the
// input it lacks, next to [ErrNotImplemented], and keeps its text.
func TestMissingInputs(t *testing.T) {
	exit := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	fentry := Program{Instructions: exit, Type: progs.TypeTracing, AttachType: progs.AttachTraceFentry, GPL: true}
	hooked := fentry
	hooked.AttachTo = "security_file_open"
	kptrRead := Program{Type: progs.TypeSchedCLS, GPL: true, Maps: []MapSpec{kptrMap()},
		Instructions: build(t, func(a *ebpf.Assembler) {
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.LdxDW(r1, r0, 8))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		})}

	for _, tt := range []struct {
		name string
		prog Program
		opts []Option
		want error
		msg  string
	}{
		{"kernel BTF", hooked, nil, ErrNeedKernelBTF,
			"verifier: not implemented: tracing programs without the kernel's BTF"},
		{"kernel BTF in the walk", kptrRead, nil, ErrNeedKernelBTF,
			"verifier: not implemented: struct task_struct without the kernel's BTF (insn 7)"},
		{"attach target", fentry, []Option{WithKernelBTF(taskBTF())}, ErrNeedAttachTarget,
			"verifier: not implemented: tracing program without an attach target"},
		{"no input", Program{Instructions: exit, Type: progs.TypeStructOps}, nil, nil,
			"verifier: not implemented: rules of struct_ops programs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Verify(&tt.prog, tt.opts...)
			if !errors.Is(err, ErrNotImplemented) || err.Error() != tt.msg {
				t.Errorf("got %v, want %q", err, tt.msg)
			}
			for _, input := range []error{ErrNeedKernelBTF, ErrNeedAttachTarget} {
				if got := errors.Is(err, input); got != (tt.want != nil && errors.Is(tt.want, input)) {
					t.Errorf("errors.Is(%v, %v) = %v", err, input, got)
				}
			}
		})
	}
}

// TestCheckerMissingInput checks that the missing input reaches the caller of
// [ebpf.New].
func TestCheckerMissingInput(t *testing.T) {
	vm, err := ebpf.New([]ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, ebpf.WithProgramType(progs.TypeTracing), ebpf.WithVerifier(New()))
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Unverified(); !errors.Is(err, ebpf.ErrNotVerified) || !errors.Is(err, ErrNeedKernelBTF) {
		t.Errorf("Unverified() = %v, want ErrNeedKernelBTF", err)
	}
}
