package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// hTaskPtRegs is bpf_task_pt_regs.
const hTaskPtRegs int32 = 175

func TestTaskPtRegs(t *testing.T) {
	type list = []ebpf.Instruction
	current := list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(r1, r0)}
	call := list{ebpf.CallImm(hTaskPtRegs), ebpf.Mov64Reg(r7, r0)}
	regs := func(use ...ebpf.Instruction) list { return then0(current, call, use) }
	read := func(off int32) []ebpf.Instruction {
		return list{ebpf.Mov64Reg(r3, r7), ebpf.Add64Imm(r3, off), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8),
			ebpf.Mov64Imm(r2, 8), ebpf.CallImm(ebpf.HelperProbeReadKernel)}
	}
	for _, tc := range []struct {
		name  string
		insns list
		want  string
		on    []string
	}{
		{name: "call", insns: regs()},
		{name: "load", insns: regs(ebpf.LdxDW(r1, r7, 8))},
		{name: "load after a null check", insns: regs(ebpf.JeqImm(r7, 0, 1), ebpf.LdxDW(r1, r7, 0))},
		{name: "load past the struct", insns: regs(ebpf.LdxDW(r1, r7, 16)), want: "access beyond struct pt_regs"},
		{name: "probe read a register", insns: then0(current, call, read(8))},
		{name: "number for the task", insns: then0(list{ebpf.Mov64Imm(r1, 1)}, call), want: "R1 type=scalar"},
		{name: "NULL for the task", insns: then0(list{ebpf.Mov64Imm(r1, 0)}, call), want: "R1 type=scalar"},
		{name: "current task as a number", insns: then0(list{ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Reg(r1, r0)}, call), want: "R1 type=scalar"},
		{name: "stack for the task", insns: then0(list{ebpf.Mov64Reg(r1, r10)}, call), want: "R1 type=fp"},
		{name: "context for the task", insns: then0(call), want: "R1 type=ctx"},
		{name: "parent of the task", insns: then0(current, list{ebpf.LdxDW(r1, r1, 8)}, call), want: "not implemented"},
		{name: "moved task", insns: then0(current, list{ebpf.Add64Imm(r1, 8)}, call), want: "not implemented"},
		{name: "regs for the task", insns: then0(current, call, list{ebpf.Mov64Reg(r1, r7)}, call), want: "not implemented"},
		{name: "arguments are gone", insns: then0(current, call, list{ebpf.Mov64Reg(r0, r1)}), want: "R1 !read_ok"},
		{name: "before 5.15", insns: regs(), want: "invalid func", on: []string{"5.10"}},
	} {
		on := tc.on
		if on == nil {
			on = []string{"5.15", "6.12", "7.3"}
		}
		for _, kernel := range on {
			// Without bpf_get_current_task_btf there is nothing to
			// pass, so the call before 5.15 is judged alone.
			insns := tc.insns
			if kernel == "5.10" {
				insns = then0(list{ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Reg(r1, r0)}, call)
			}
			t.Run(tc.name+" on "+kernel, oneMap{kernel: kernel, typ: progs.TypeKprobe, insns: insns, want: tc.want}.run)
		}
	}
	for _, c := range []oneMap{
		{name: "tracepoint", typ: progs.TypeTracepoint}, {name: "perf_event", typ: progs.TypePerfEvent}, {name: "raw_tp", typ: progs.TypeRawTracepoint},
		{name: "fentry", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, to: "vfs_fn"},
		{name: "fmod_ret", typ: progs.TypeTracing, attach: progs.AttachModifyReturn, to: "security_file_fn"},
		{name: "lsm", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, to: "file_open"},
		{name: "socket filter", typ: progs.TypeSocketFilter, want: "not implemented"},
	} {
		c.kernel, c.insns = "6.12", then0(current, call, list{ebpf.LdxDW(r1, r7, 8)})
		t.Run(c.name, c.run)
	}
	t.Run("task argument of a hook", oneMap{kernel: "6.12", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, to: "task_free",
		insns: then0(list{ebpf.LdxDW(r1, r1, 0)}, call, list{ebpf.LdxDW(r1, r7, 0)})}.run)
}
