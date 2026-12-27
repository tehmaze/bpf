//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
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
}
