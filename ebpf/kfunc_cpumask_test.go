package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

var cpumaskExterns = []Extern{
	{Name: "bpf_cpumask_create", Kind: ExternKfunc},
	{Name: "bpf_cpumask_acquire", Kind: ExternKfunc},
	{Name: "bpf_cpumask_release", Kind: ExternKfunc},
	{Name: "bpf_cpumask_set_cpu", Kind: ExternKfunc},
	{Name: "bpf_cpumask_test_cpu", Kind: ExternKfunc},
}

const (
	kmCreate = iota
	kmAcquire
	kmRelease
	kmSet
	kmTest
)

// cpumaskRun runs a program that starts with the mask in r6 (r7 and r8 free)
// and returns r0 at the end.
func cpumaskRun(t *testing.T, cpus uint32, body ...Instruction) (uint64, error) {
	t.Helper()
	insns := prog(kcall(kmCreate), Mov64Reg(R6, R0), body, exit())
	return runEnv(t, insns, &ctx.Env{CPUs: cpus}, WithExterns(cpumaskExterns))
}

// setTest sets cpu, tests test and returns the result of the test, then
// releases the mask.
func setTest(set, test int32) []Instruction {
	return prog(
		movK(R1, set), Mov64Reg(R2, R6), kcall(kmSet),
		movK(R1, test), Mov64Reg(R2, R6), kcall(kmTest), Mov64Reg(R7, R0),
		Mov64Reg(R1, R6), kcall(kmRelease), Mov64Reg(R0, R7))
}

func TestKfuncCpumaskBits(t *testing.T) {
	tests := []struct {
		name      string
		cpus      uint32
		set, test int32
		want      uint64
	}{
		{"set then test", 8, 3, 3, 1},
		{"another cpu", 8, 3, 4, 0},
		{"last cpu", 8, 7, 7, 1},
		{"first cpu", 8, 0, 0, 1},
		{"set at the count", 8, 8, 8, 0},
		{"set below, test at the count", 8, 7, 8, 0},
		{"no count: 8191", 0, 8191, 8191, 1},
		{"no count: 8192", 0, 8192, 8192, 0},
		{"no count: 64", 0, 64, 64, 1},
		{"1<<31", 0, -1 << 31, -1 << 31, 0},
		{"all ones", 0, -1, -1, 0},
		{"all ones with a count", 4, -1, -1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cpumaskRun(t, tt.cpus, setTest(tt.set, tt.test)...)
			if err != nil || got != tt.want {
				t.Fatalf("got %d, %v, want %d", got, err, tt.want)
			}
		})
	}
}

func TestKfuncCpumaskEmptyAndTwice(t *testing.T) {
	got, err := cpumaskRun(t, 4, prog(
		movK(R1, 1), Mov64Reg(R2, R6), kcall(kmTest), Mov64Reg(R7, R0), // 0
		movK(R1, 1), Mov64Reg(R2, R6), kcall(kmSet),
		movK(R1, 1), Mov64Reg(R2, R6), kcall(kmSet),
		movK(R1, 1), Mov64Reg(R2, R6), kcall(kmTest), Lsh64Imm(R0, 1), Or64Reg(R7, R0), // 1
		Mov64Reg(R1, R6), kcall(kmRelease), Mov64Reg(R0, R7))...)
	if err != nil || got != 2 {
		t.Fatalf("got %d, %v, want 2 (empty, then set twice)", got, err)
	}
}

func TestKfuncCpumaskSeveral(t *testing.T) {
	// Masks in r6, r7 and r8 with cpus 0, 1 and 2; the result has bit i
	// for "mask i has cpu i".
	insns := prog(
		kcall(kmCreate), Mov64Reg(R6, R0), kcall(kmCreate), Mov64Reg(R7, R0), kcall(kmCreate), Mov64Reg(R8, R0),
		movK(R1, 0), Mov64Reg(R2, R6), kcall(kmSet),
		movK(R1, 1), Mov64Reg(R2, R7), kcall(kmSet),
		movK(R1, 2), Mov64Reg(R2, R8), kcall(kmSet),
		movK(R1, 0), Mov64Reg(R2, R7), kcall(kmTest), Mov64Reg(R9, R0), // must be 0
		movK(R1, 1), Mov64Reg(R2, R7), kcall(kmTest), Lsh64Imm(R0, 1), Or64Reg(R9, R0),
		movK(R1, 2), Mov64Reg(R2, R8), kcall(kmTest), Lsh64Imm(R0, 2), Or64Reg(R9, R0),
		Mov64Reg(R1, R8), kcall(kmRelease), Mov64Reg(R1, R6), kcall(kmRelease), Mov64Reg(R1, R7), kcall(kmRelease),
		Mov64Reg(R0, R9), exit())
	got, err := runEnv(t, insns, &ctx.Env{CPUs: 4}, WithExterns(cpumaskExterns))
	if err != nil || got != 6 {
		t.Fatalf("got %d, %v, want 6", got, err)
	}
}

func TestKfuncCpumaskAcquireRelease(t *testing.T) {
	// Acquire, release the original, use the second reference, release it.
	got, err := cpumaskRun(t, 4, prog(
		movK(R1, 2), Mov64Reg(R2, R6), kcall(kmSet),
		Mov64Reg(R1, R6), kcall(kmAcquire), Mov64Reg(R7, R0),
		Mov64Reg(R1, R6), kcall(kmRelease),
		movK(R1, 2), Mov64Reg(R2, R7), kcall(kmTest), Mov64Reg(R8, R0),
		Mov64Reg(R1, R7), kcall(kmRelease), Mov64Reg(R0, R8))...)
	if err != nil || got != 1 {
		t.Fatalf("got %d, %v, want 1", got, err)
	}
	// The same, releasing the acquired one first.
	got, err = cpumaskRun(t, 4, prog(
		movK(R1, 2), Mov64Reg(R2, R6), kcall(kmSet),
		Mov64Reg(R1, R6), kcall(kmAcquire), Mov64Reg(R7, R0),
		Mov64Reg(R1, R7), kcall(kmRelease),
		movK(R1, 2), Mov64Reg(R2, R6), kcall(kmTest), Mov64Reg(R8, R0),
		Mov64Reg(R1, R6), kcall(kmRelease), Mov64Reg(R0, R8))...)
	if err != nil || got != 1 {
		t.Fatalf("got %d, %v, want 1", got, err)
	}
}

func TestKfuncCpumaskMisuse(t *testing.T) {
	rel := prog(Mov64Reg(R1, R6), kcall(kmRelease))
	tests := []struct {
		name string
		body []Instruction
		want error
	}{
		{"leak", prog(movK(R0, 0)), ErrReferenceLeak},
		{"acquired and not released", prog(Mov64Reg(R1, R6), kcall(kmAcquire), rel), ErrReferenceLeak},
		{"double release", prog(rel, rel), bpf.ErrInvalidProgram},
		{"test after release", prog(rel, movK(R1, 0), Mov64Reg(R2, R6), kcall(kmTest)), bpf.ErrInvalidProgram},
		{"set after release", prog(rel, movK(R1, 0), Mov64Reg(R2, R6), kcall(kmSet)), bpf.ErrInvalidProgram},
		{"acquire after release", prog(rel, Mov64Reg(R1, R6), kcall(kmAcquire)), bpf.ErrInvalidProgram},
		{"release of a number", prog(rel, movK(R1, 7), kcall(kmRelease)), bpf.ErrInvalidProgram},
		{"test of NULL", prog(movK(R1, 0), movK(R2, 0), kcall(kmTest), rel), bpf.ErrInvalidProgram},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := cpumaskRun(t, 4, tt.body...); !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestKfuncCpumaskLeavesNothingBehind(t *testing.T) {
	insns := prog(kcall(kmCreate), Mov64Reg(R6, R0), movK(R1, 1), Mov64Reg(R2, R6), kcall(kmSet), movK(R0, 0), exit())
	vm, err := New(insns, WithExterns(cpumaskExterns))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := vm.RunContext(ctx.NewXDP(make([]byte, 64)), &ctx.Env{}); !errors.Is(err, ErrReferenceLeak) {
			t.Fatalf("error = %v, want ErrReferenceLeak every run", err)
		}
	}
}

func TestKfuncCpumaskBounded(t *testing.T) {
	// Create and release 1030 masks: the run stops at 1024.
	insns := prog(movK(R8, 1030),
		kcall(kmCreate), Mov64Reg(R1, R0), kcall(kmRelease), Add64Imm(R8, -1), JneImm(R8, 0, -5),
		movK(R0, 0), exit())
	if _, err := runEnv(t, insns, &ctx.Env{}, WithExterns(cpumaskExterns)); !errors.Is(err, ErrKptrUnsupported) {
		t.Fatalf("error = %v, want ErrKptrUnsupported", err)
	}
}

// TestCgroupKfuncsLeftOut checks that the kfuncs the package documents as left
// out are refused.
func TestCgroupKfuncsLeftOut(t *testing.T) {
	for _, name := range []string{"bpf_cgroup_from_id", "bpf_cgroup_acquire", "bpf_cgroup_release"} {
		_, err := New(prog(kcall(0), exit()), WithExterns([]Extern{{Name: name, Kind: ExternKfunc}}))
		if !errors.Is(err, ErrUnknownKfunc) {
			t.Errorf("%s: New = %v, want ErrUnknownKfunc", name, err)
		}
	}
}
