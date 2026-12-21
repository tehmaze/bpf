package ebpf_test

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// kernelTaskBTF is a stand-in for the kernel's BTF with struct task_struct.
func kernelTaskBTF() *btf.Spec {
	ts := []btf.Type{{}}
	ts = append(ts, btf.Type{ID: 1, Kind: btf.KindInt, Name: "int", Size: 4, Encoding: 1, Bits: 32})
	ts = append(ts, btf.Type{ID: 2, Kind: btf.KindStruct, Name: "task_struct", Size: 16,
		Members: []btf.Member{{Name: "pid", Type: 1}}})
	return &btf.Spec{Types: ts}
}

// TestTaskKfuncProgramVerifiesAndRuns takes a tracepoint program that looks
// up the current task's pid, acquires and releases the task, and checks that
// the verifier accepts it and the interpreter runs it without a reference
// left over. The cgroup and cpumask kfuncs are not in the interpreter, so
// programs that call them are only verified.
func TestTaskKfuncProgramVerifiesAndRuns(t *testing.T) {
	externs := []ebpf.Extern{
		{Name: "bpf_task_from_pid", Kind: ebpf.ExternKfunc},
		{Name: "bpf_task_acquire", Kind: ebpf.ExternKfunc},
		{Name: "bpf_task_release", Kind: ebpf.ExternKfunc},
	}
	call := func(n int32) ebpf.Instruction { return kfuncCall(n) }
	insns := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R1, 1), call(0), ebpf.Mov64Reg(ebpf.R6, ebpf.R0), ebpf.JeqImm(ebpf.R6, 0, 7),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6), call(1), ebpf.JeqImm(ebpf.R0, 0, 2),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call(2),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6), call(2),
		ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	}
	p := &verifier.Program{Instructions: insns, Type: progs.TypeTracepoint, GPL: true, Externs: externs}
	if _, err := verifier.Verify(p, verifier.WithKernel(bpf.KernelVersion{Major: 7, Minor: 3}),
		verifier.WithKernelBTF(kernelTaskBTF())); err != nil {
		t.Fatalf("the verifier rejects the program: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithExterns(externs), ebpf.WithProgramType(progs.TypeTracepoint))
	if err != nil {
		t.Fatal(err)
	}
	task := &ctx.Task{Addr: 0xffff0000, PID: 1}
	env := &ctx.Env{Task: task}
	if _, err := vm.RunContext(ctx.NewRawTracepoint(), env); err != nil {
		t.Fatalf("run: %v", err)
	}

	// Without the release of the second reference the verifier refuses the
	// program, as the interpreter does at the end of the run.
	leak := append(append([]ebpf.Instruction(nil), insns[:9]...), insns[11:]...)
	leak[3] = ebpf.JeqImm(ebpf.R6, 0, 5)
	p.Instructions = leak
	if _, err := verifier.Verify(p, verifier.WithKernel(bpf.KernelVersion{Major: 7, Minor: 3}),
		verifier.WithKernelBTF(kernelTaskBTF())); err == nil || errors.Is(err, verifier.ErrNotImplemented) {
		t.Errorf("the verifier takes a program that leaks a reference: %v", err)
	}
	vm, err = ebpf.New(leak, ebpf.WithExterns(externs), ebpf.WithProgramType(progs.TypeTracepoint))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(ctx.NewRawTracepoint(), env); !errors.Is(err, ebpf.ErrReferenceLeak) {
		t.Errorf("run of the leaking program: %v, want a leak", err)
	}
}
