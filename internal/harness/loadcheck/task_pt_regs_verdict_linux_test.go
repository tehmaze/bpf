//go:build linux

package loadcheck

import (
	"cmp"
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// ptHook is a kind of program that the bpf_task_pt_regs programs run as.
type ptHook struct {
	name    string
	typ     progs.Type
	attach  progs.AttachType
	target  string
	license string
}

// ptCheck loads one program and compares the verdicts.
func ptCheck(t *testing.T, k bpf.KernelVersion, rel string, vmlinux *btf.Spec, h ptHook, name string, insns []ebpf.Instruction) {
	t.Helper()
	license := cmp.Or(h.license, "GPL")
	spec := ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), License: license, Instructions: insns}
	if h.typ == progs.TypeSyscall {
		spec.Flags = bpfFSleepable
	}
	if h.target != "" {
		target := h.target
		switch {
		case h.typ == progs.TypeLSM:
			target = "bpf_lsm_" + target
		case h.attach == progs.AttachTraceIter:
			target = "bpf_iter_" + target
		}
		f := vmlinux.Func(target)
		if f == nil {
			t.Logf("no function %s", target)
			return
		}
		spec.AttachBTFID = f.ID
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else if why = tailLog(res.Log, 2); res.Log == "" {
		why = fmt.Sprintf("no log, %v", res.Errno)
	}
	vp := &verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, AttachTo: h.target, GPL: license == "GPL"}
	if h.typ == progs.TypeSyscall {
		vp.Flags = verifier.FlagSleepable
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
	verdict := "agreed"
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%s, %s: the kernel accepts=%v, the verifier says %v; %s", h.name, name, accepts, errOrOK(err), why)
	}
	t.Logf("PTREGS %s\t%s\t%s\tkernel=%v\t%s\tverifier: %v; %s", rel, h.name, name, accepts, verdict, errOrOK(err), why)
}

// ptRegsLayout returns the size of struct pt_regs and the offset of one of its
// registers.
func ptRegsLayout(t *testing.T, vmlinux *btf.Spec) (size, reg int16) {
	t.Helper()
	ts := vmlinux.TypesByName("pt_regs", btf.KindStruct)
	if len(ts) != 1 {
		t.Fatalf("%d structs pt_regs", len(ts))
	}
	for _, m := range ts[0].Members {
		if m.Name == "di" {
			return int16(ts[0].Size), int16(m.Offset / 8) //nolint:gosec // a small struct
		}
	}
	t.Fatal("struct pt_regs has no member di")
	return 0, 0
}

// TestOracleTaskPtRegs calls bpf_task_pt_regs and uses what it returns.
func TestOracleTaskPtRegs(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	size, di := ptRegsLayout(t, vmlinux)

	const taskPtRegs = 175
	type list = []ebpf.Instruction
	current := list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR1, cR0)}
	call := list{ebpf.CallImm(taskPtRegs), ebpf.Mov64Reg(ebpf.R7, cR0)}
	cat := func(parts ...list) list {
		var out list
		for _, p := range parts {
			out = append(out, p...)
		}
		return append(out, ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	}
	regs := func(use ...ebpf.Instruction) list { return cat(current, call, use) }
	read := func(base ebpf.Register, off int32) list {
		return list{ebpf.Mov64Reg(cR3, base), ebpf.Add64Imm(cR3, off), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8),
			ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperProbeReadKernel)}
	}
	cases := []struct {
		name  string
		insns list
	}{
		{"the call", regs()},
		{"a load of a register", regs(ebpf.LdxDW(cR1, ebpf.R7, di))},
		{"a load of half a register", regs(ebpf.LdxW(cR1, ebpf.R7, di))},
		{"a load after a null check", regs(ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.LdxDW(cR1, ebpf.R7, di))},
		{"a load where the result is null", regs(ebpf.JneImm(ebpf.R7, 0, 1), ebpf.LdxDW(cR1, ebpf.R7, di))},
		{"a load past the struct", regs(ebpf.LdxDW(cR1, ebpf.R7, size))},
		{"a load before the struct", regs(ebpf.LdxDW(cR1, ebpf.R7, -8))},
		{"a load after a spill", regs(ebpf.StxDW(cR10, ebpf.R7, -8), ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxDW(cR1, cR1, di))},
		{"a load after a move", regs(ebpf.Add64Imm(ebpf.R7, int32(di)), ebpf.LdxDW(cR1, ebpf.R7, 0))},
		{"the result as a number", regs(ebpf.StxDW(cR10, ebpf.R7, -8))},
		{"probe_read_kernel of a register", cat(current, call, read(ebpf.R7, int32(di)))},
		{"probe_read_kernel of the result", cat(current, call, read(ebpf.R7, 0))},
		{"a number for the task", cat(list{ebpf.Mov64Imm(cR1, 1)}, call)},
		{"NULL for the task", cat(list{ebpf.Mov64Imm(cR1, 0)}, call)},
		{"bpf_get_current_task for the task", cat(list{ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Reg(cR1, cR0)}, call)},
		{"the stack for the task", cat(list{ebpf.Mov64Reg(cR1, cR10)}, call)},
		{"the context for the task", cat(call)},
		{"the parent of the task", cat(current, list{ebpf.LdxDW(cR1, cR1, taskParent(t, vmlinux))}, call)},
		{"a moved task", cat(current, list{ebpf.Add64Imm(cR1, 8)}, call)},
		{"the result for the task", cat(current, call, list{ebpf.Mov64Reg(cR1, ebpf.R7)}, call)},
		{"the argument after the call", cat(current, call, list{ebpf.Mov64Reg(cR0, cR1)})},
	}
	hooks := []ptHook{
		{name: "kprobe", typ: progs.TypeKprobe},
		{name: "kprobe,MIT", typ: progs.TypeKprobe, license: "MIT"},
		{name: "tracepoint", typ: progs.TypeTracepoint},
		{name: "raw_tracepoint", typ: progs.TypeRawTracepoint},
		{name: "perf_event", typ: progs.TypePerfEvent},
		{name: "fentry", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, target: "bpf_fentry_test1"},
		{name: "fexit", typ: progs.TypeTracing, attach: progs.AttachTraceFexit, target: "bpf_fentry_test1"},
		{name: "fmod_ret", typ: progs.TypeTracing, attach: progs.AttachModifyReturn, target: "bpf_modify_return_test"},
		{name: "lsm", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, target: "file_open"},
		{name: "syscall", typ: progs.TypeSyscall},
		{name: "socket_filter", typ: progs.TypeSocketFilter},
	}
	for _, h := range hooks {
		for _, c := range cases {
			ptCheck(t, k, rel, vmlinux, h, c.name, c.insns)
		}
	}

	// The task as an argument of a hook.
	ptCheck(t, k, rel, vmlinux, ptHook{name: "lsm/task_free", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, target: "task_free"},
		"the task of the hook", cat(list{ebpf.LdxDW(cR1, cR1, 0)}, call, list{ebpf.LdxDW(cR1, ebpf.R7, di)}))
	iter := ptHook{name: "iter/task", typ: progs.TypeTracing, attach: progs.AttachTraceIter, target: "task"}
	ptCheck(t, k, rel, vmlinux, iter, "the task of the iterator",
		cat(list{ebpf.LdxDW(cR1, cR1, 8), ebpf.JeqImm(cR1, 0, 3)}, call, list{ebpf.LdxDW(cR1, ebpf.R7, di)}))
	ptCheck(t, k, rel, vmlinux, iter, "the task of the iterator without a null check",
		cat(list{ebpf.LdxDW(cR1, cR1, 8)}, call))
}

// taskParent is the offset of the member real_parent of struct task_struct.
func taskParent(t *testing.T, vmlinux *btf.Spec) int16 {
	t.Helper()
	ts := vmlinux.TypesByName("task_struct", btf.KindStruct)
	if len(ts) == 1 {
		for _, m := range ts[0].Members {
			if m.Name == "real_parent" {
				return int16(m.Offset / 8) //nolint:gosec // within the struct
			}
		}
	}
	t.Fatal("no real_parent in struct task_struct")
	return 0
}
