package ebpf_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func kfuncCall(idx int32) ebpf.Instruction {
	return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: idx}
}

// stackPtr points reg at fp+off.
func stackPtr(reg ebpf.Register, off int32) []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Reg(reg, ebpf.R10), ebpf.Add64Imm(reg, off)}
}

// TestDynptrKfuncProgramVerifiesAndRuns takes a tc program that makes a
// dynptr over the packet, writes through a slice of it and narrows it, and
// checks that the verifier accepts it and the interpreter runs it to the
// value that the kfuncs give.
func TestDynptrKfuncProgramVerifiesAndRuns(t *testing.T) {
	const (
		fromSkb = iota
		sliceRdwr
		adjust
		size
	)
	externs := []ebpf.Extern{
		{Name: "bpf_dynptr_from_skb", Kind: ebpf.ExternKfunc},
		{Name: "bpf_dynptr_slice_rdwr", Kind: ebpf.ExternKfunc},
		{Name: "bpf_dynptr_adjust", Kind: ebpf.ExternKfunc},
		{Name: "bpf_dynptr_size", Kind: ebpf.ExternKfunc},
	}
	var insns []ebpf.Instruction
	add := func(in ...ebpf.Instruction) { insns = append(insns, in...) }
	add(ebpf.Mov64Reg(ebpf.R6, ebpf.R1), ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Mov64Imm(ebpf.R2, 0))
	add(stackPtr(ebpf.R3, -16)...)
	add(kfuncCall(fromSkb))
	// A slice of 16 bytes at 0, with its buffer at fp-32, written behind its
	// null check.
	add(ebpf.StDW(ebpf.R10, -32, 0), ebpf.StDW(ebpf.R10, -24, 0))
	add(stackPtr(ebpf.R1, -16)...)
	add(ebpf.Mov64Imm(ebpf.R2, 0))
	add(stackPtr(ebpf.R3, -32)...)
	add(ebpf.Mov64Imm(ebpf.R4, 16), kfuncCall(sliceRdwr))
	add(ebpf.JeqImm(ebpf.R0, 0, 1), ebpf.StB(ebpf.R0, 15, 0x7f))
	// Narrow the dynptr to bytes 2 to 10 and return its size.
	add(stackPtr(ebpf.R1, -16)...)
	add(ebpf.Mov64Imm(ebpf.R2, 2), ebpf.Mov64Imm(ebpf.R3, 10), kfuncCall(adjust))
	add(stackPtr(ebpf.R1, -16)...)
	add(kfuncCall(size), ebpf.Exit())

	if _, err := verifier.Verify(&verifier.Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Externs: externs}); err != nil {
		t.Fatalf("the verifier rejects the program: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithExterns(externs), ebpf.WithProgramType(progs.TypeSchedCLS))
	if err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 64)
	s := ctx.NewSKB(progs.TypeSchedCLS, pkt)
	got, err := vm.RunContext(s, &ctx.Env{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got != 8 {
		t.Errorf("returned %d, want 8", got)
	}
	if b := s.Data()[15]; b != 0x7f {
		t.Errorf("packet byte 15 = %#x, want 0x7f", b)
	}
}

// TestDynptrKfuncVerifierGates checks that the verifier and the interpreter
// date each dynptr kfunc to the same release.
func TestDynptrKfuncVerifierGates(t *testing.T) {
	for _, name := range []string{
		"bpf_dynptr_from_skb", "bpf_dynptr_from_xdp", "bpf_dynptr_from_skb_meta",
		"bpf_dynptr_slice", "bpf_dynptr_slice_rdwr", "bpf_dynptr_adjust", "bpf_dynptr_is_null",
		"bpf_dynptr_is_rdonly", "bpf_dynptr_size", "bpf_dynptr_clone", "bpf_dynptr_memset",
		"bpf_dynptr_copy", "bpf_probe_read_user_dynptr", "bpf_probe_read_kernel_dynptr",
		"bpf_probe_read_user_str_dynptr", "bpf_probe_read_kernel_str_dynptr",
	} {
		since, ok := ebpf.KfuncSince(name)
		if !ok {
			t.Errorf("%s has no release in package ebpf", name)
			continue
		}
		p := &verifier.Program{
			Instructions: []ebpf.Instruction{kfuncCall(0), ebpf.Exit()},
			Type:         progs.TypeSchedCLS, GPL: true,
			Externs: []ebpf.Extern{{Name: name, Kind: ebpf.ExternKfunc}},
		}
		before := since
		before.Minor--
		_, err := verifier.Verify(p, verifier.WithKernel(before))
		if !errors.Is(err, verifier.ErrNotImplemented) || err == nil || !strings.Contains(err.Error(), "before Linux") {
			t.Errorf("%s on %v: %v, want a refusal before the release", name, before, err)
		}
		if _, err := verifier.Verify(p, verifier.WithKernel(since)); err != nil && strings.Contains(err.Error(), "before Linux") {
			t.Errorf("%s on %v: %v", name, since, err)
		}
	}
}

// TestCpumaskKfuncProgramVerifiesAndRuns takes a syscall program that makes a
// cpumask, sets and tests a CPU and releases it, and checks that the verifier
// accepts it and the interpreter runs it to the result of the test.
func TestCpumaskKfuncProgramVerifiesAndRuns(t *testing.T) {
	const create, acquire, release, set, test = 0, 1, 2, 3, 4
	_ = acquire
	externs := []ebpf.Extern{
		{Name: "bpf_cpumask_create", Kind: ebpf.ExternKfunc},
		{Name: "bpf_cpumask_acquire", Kind: ebpf.ExternKfunc},
		{Name: "bpf_cpumask_release", Kind: ebpf.ExternKfunc},
		{Name: "bpf_cpumask_set_cpu", Kind: ebpf.ExternKfunc},
		{Name: "bpf_cpumask_test_cpu", Kind: ebpf.ExternKfunc},
	}
	insns := []ebpf.Instruction{
		kfuncCall(create), ebpf.Mov64Reg(ebpf.R6, ebpf.R0), ebpf.JeqImm(ebpf.R6, 0, 11),
		ebpf.Mov64Imm(ebpf.R1, 5), ebpf.Mov64Reg(ebpf.R2, ebpf.R6), kfuncCall(set),
		ebpf.Mov64Imm(ebpf.R1, 5), ebpf.Mov64Reg(ebpf.R2, ebpf.R6), kfuncCall(test), ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6), kfuncCall(release),
		ebpf.Mov64Reg(ebpf.R0, ebpf.R7), ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	}
	spec := &btf.Spec{Types: []btf.Type{{}, {ID: 1, Kind: btf.KindStruct, Name: "bpf_cpumask", Size: 16}}}
	if _, err := verifier.Verify(&verifier.Program{Instructions: insns, Type: progs.TypeSyscall, GPL: true, Externs: externs},
		verifier.WithKernelBTF(spec)); err != nil {
		t.Fatalf("the verifier rejects the program: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithExterns(externs))
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{CPUs: 8})
	if err != nil || got != 1 {
		t.Fatalf("run = %d, %v, want 1", got, err)
	}
}
