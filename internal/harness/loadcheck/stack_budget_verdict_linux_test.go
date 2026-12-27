//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleStackBudget loads programs around the stack limit: 512 bytes, and
// from Linux 7.4 2048 bytes under a JIT, except in a program that calls
// bpf_clone_redirect.
func TestOracleStackBudget(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	// The helper gets the context, the loopback device and no flags.
	redirect := []ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 1), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(13)}
	deep := func(n int16) kpList { return kpList{ebpf.StDW(cR10, -n, 0)} }
	start := kpList{ebpf.Mov64Reg(cR6, cR1)}
	end := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	twice := func(n int16) []ebpf.Instruction {
		return kpCat(deep(n), kpList{ebpf.CallRel(2)}, end, deep(n), end)
	}
	// R1 is the context, never zero, so a branch on it being zero never runs.
	never := kpList{ebpf.JneImm(cR6, 0, int16(len(redirect)))}
	for _, c := range []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"512 bytes", kpCat(deep(512), end)},
		{"520 bytes", kpCat(deep(520), end)},
		{"2048 bytes", kpCat(deep(2048), end)},
		{"2056 bytes", kpCat(deep(2056), end)},
		{"two frames of 320", twice(320)},
		{"two frames of 1056", twice(1056)},
		{"clone_redirect, 512 bytes", kpCat(start, deep(512), redirect, end)},
		{"clone_redirect, 520 bytes", kpCat(start, deep(520), redirect, end)},
		{"clone_redirect that never runs, 520 bytes", kpCat(start, deep(520), never, redirect, end)},
	} {
		traceProbe{name: "stack; " + c.name, typ: progs.TypeSchedCLS, insns: c.insns}.check(t, k, rel, nil)
	}
	if k.AtLeast(bpf.KernelVersion{Major: 7, Minor: 4}) {
		runDeepStack(t, k)
	}
}

// runDeepStack runs a program that uses 1024 bytes of stack in two frames, by
// its own stores and a helper's, and compares the result with our
// interpreter's.
func runDeepStack(t *testing.T, k bpf.KernelVersion) {
	t.Helper()
	insns := []ebpf.Instruction{
		ebpf.Mov64Reg(cR6, cR1),
		// skb_load_bytes(skb, 0, fp-1024, 4)
		ebpf.Mov64Imm(cR2, 0),
		ebpf.Mov64Reg(cR3, cR10),
		ebpf.Add64Imm(cR3, -1024),
		ebpf.Mov64Imm(cR4, 4),
		ebpf.CallImm(26),
		ebpf.LdxW(cR7, cR10, -1024),
		ebpf.StDW(cR10, -1016, 1000),
		ebpf.CallRel(4),
		ebpf.LdxDW(cR1, cR10, -1016),
		ebpf.Add64Reg(cR0, cR1),
		ebpf.Add64Reg(cR0, cR7),
		ebpf.Exit(),
		ebpf.StDW(cR10, -1016, 2),
		ebpf.LdxDW(cR0, cR10, -1016),
		ebpf.Exit(),
	}
	frame := make([]byte, 64)
	copy(frame, []byte{1, 2, 3, 4})
	prog, res, err := LoadProgram(ProgramSpec{Type: progs.TypeSchedCLS, License: "GPL", Instructions: insns})
	if err != nil {
		t.Fatal(err)
	}
	if prog == nil {
		t.Fatalf("the kernel rejected the program: %v\n%s", res.Errno, res.Log)
	}
	defer func() { _ = prog.Close() }()
	want, err := prog.TestRun(frame, 1)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := ebpf.New(insns, ebpf.WithKernel(k), ebpf.WithProgramType(progs.TypeSchedCLS))
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.RunContext(ctx.NewSKB(progs.TypeSchedCLS, frame), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != uint64(want) {
		t.Errorf("our VM returned %#x, the kernel %#x", got, want)
	}
	t.Logf("CILH stack run accepts=true, agreed=%v: ours %#x, kernel %#x", got == uint64(want), got, want)
}
