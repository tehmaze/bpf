package verifier

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestTaskStorage(t *testing.T) {
	storage := MapSpec{Name: "ts", Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1}
	array := MapSpec{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}
	locked := storage
	locked.HasSpinLock = true
	type list = []ebpf.Instruction
	task := list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(r7, r0)}
	get := func(who, value ebpf.Instruction) list {
		return list{ebpf.LdMapFD(r1, 0), who, value, ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperTaskStorageGet)}
	}
	del := func(who ebpf.Instruction) list {
		return list{ebpf.LdMapFD(r1, 0), who, ebpf.CallImm(ebpf.HelperTaskStorageDelete)}
	}
	self, null := ebpf.Mov64Reg(r2, r7), ebpf.Mov64Imm(r3, 0)
	stack := list{ebpf.StDW(r10, -8, 0), ebpf.StDW(r10, -16, 0), ebpf.Mov64Reg(r8, r10), ebpf.Add64Imm(r8, -16)}
	for _, tc := range []struct {
		name  string
		insns list
		want  string
		m     *MapSpec
		on    string
	}{
		{name: "pid", insns: then0(task, list{ebpf.LdxW(r1, r7, 0)})},
		{name: "store to the task", insns: then0(task, list{ebpf.StW(r7, 0, 0)}), want: "not implemented"},
		{name: "get", insns: then0(task, get(self, null))},
		{name: "get and read", insns: then0(task, get(self, null), list{ebpf.JeqImm(r0, 0, 1), ebpf.LdxDW(r1, r0, 8)})},
		{name: "get and read past the value", insns: then0(task, get(self, null), list{ebpf.JeqImm(r0, 0, 1), ebpf.LdxDW(r1, r0, 16)}), want: "invalid access to map value"},
		{name: "get and read without a check", insns: then0(task, get(self, null), list{ebpf.LdxDW(r1, r0, 8)}), want: "map_value_or_null"},
		{name: "initial value", insns: then0(stack, task, get(self, ebpf.Mov64Reg(r3, r8)))},
		{name: "half an initial value", insns: then0(stack, list{ebpf.Add64Imm(r8, 8)}, task, get(self, ebpf.Mov64Reg(r3, r8))), want: "R3"},
		{name: "number for the initial value", insns: then0(task, get(self, ebpf.Mov64Imm(r3, 1))), want: "R3 type="},
		{name: "task for the initial value", insns: then0(task, get(self, ebpf.Mov64Reg(r3, r7))), want: "R3 type="},
		{name: "lookup for the initial value", insns: then0(task, get(self, null), list{ebpf.Mov64Reg(r8, r0)}, get(self, ebpf.Mov64Reg(r3, r8))), want: "not implemented"},
		{name: "unset flags", insns: then0(task, list{ebpf.LdMapFD(r1, 0), self, null, ebpf.CallImm(ebpf.HelperTaskStorageGet)}), want: "R4 !read_ok"},
		{name: "number for the task", insns: then0(get(ebpf.Mov64Imm(r2, 1), null)), want: "R2 type="},
		{name: "stack for the task", insns: then0(get(ebpf.Mov64Reg(r2, r10), null)), want: "R2 type="},
		{name: "NULL for the task", insns: then0(get(ebpf.Mov64Imm(r2, 0), null)), on: "6.6"},
		{name: "NULL for the task on 6.1", insns: then0(get(ebpf.Mov64Imm(r2, 0), null)), on: "6.1", want: "R2 type="},
		{name: "NULL for the task on 6.3", insns: then0(get(ebpf.Mov64Imm(r2, 0), null)), on: "6.3", want: "not implemented"},
		{name: "moved task", insns: then0(task, list{ebpf.Add64Imm(r7, 8)}, get(self, null)), want: "R2 must have zero offset"},
		{name: "array", insns: then0(task, get(self, null)), m: &array, want: "cannot pass map_type 2"},
		{name: "value with a lock", insns: then0(task, get(self, null)), m: &locked, want: "cannot use bpf_spin_lock"},
		{name: "delete", insns: then0(task, del(self))},
		{name: "delete of an array", insns: then0(task, del(self)), m: &array, want: "cannot pass map_type 2"},
		{name: "before 5.15", insns: then0(task), on: "5.14", want: "not implemented"},
	} {
		on := []string{"5.15", "7.3"}
		if tc.on != "" {
			on = []string{tc.on}
		}
		for _, kernel := range on {
			c := oneMap{kernel: kernel, typ: progs.TypeKprobe, m: storage, insns: tc.insns, want: tc.want}
			if tc.m != nil {
				c.m = *tc.m
			}
			t.Run(tc.name+" on "+kernel, c.run)
		}
	}
	// Each program type that the oracle runs cover, and one that they do not.
	for _, c := range []oneMap{
		{name: "tracepoint", typ: progs.TypeTracepoint}, {name: "perf_event", typ: progs.TypePerfEvent}, {name: "raw_tp", typ: progs.TypeRawTracepoint},
		{name: "fentry", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, to: "vfs_fn"},
		{name: "fmod_ret", typ: progs.TypeTracing, attach: progs.AttachModifyReturn, to: "security_file_fn"},
		{name: "lsm", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, to: "file_open"},
		{name: "socket filter", typ: progs.TypeSocketFilter, want: "not implemented"},
	} {
		c.kernel, c.m, c.insns = "6.12", storage, then0(task, get(self, null))
		t.Run(c.name, c.run)
	}
	for kernel, want := range map[string]string{"5.15": "Sleepable programs can only use", "5.19": "not implemented", "6.1": ""} {
		t.Run("sleepable on "+kernel, oneMap{kernel: kernel, typ: progs.TypeLSM, attach: progs.AttachLSMMAC, to: "file_open",
			flags: FlagSleepable, m: storage, insns: then0(task, get(self, null)), want: want}.run)
	}
}

// TestModifyReturn checks what sets an fmod_ret program apart from fentry and
// fexit programs: its targets and that it may return anything.
func TestModifyReturn(t *testing.T) {
	const fn = "security_file_fn"
	ret := func(v int32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.Mov64Imm(r0, v), ebpf.Exit()} }
	first, latest := bpf.KernelVersion{Major: 5, Minor: 10}, bpf.KernelVersion{Major: 7, Minor: 3}
	for _, v := range []bpf.KernelVersion{first, latest} {
		kernel := fmt.Sprintf("%d.%d", v.Major, v.Minor)
		for name, insns := range map[string][]ebpf.Instruction{
			"0": ret(0), "1": ret(1), "-1": ret(-1), "-4096": ret(-4096),
			"a random number":    {ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Exit()},
			"the context":        {ebpf.Mov64Reg(r0, r1), ebpf.Exit()},
			"the returned value": {ebpf.LdxDW(r0, r1, 8), ebpf.Exit()},
		} {
			t.Run("fmod_ret returns "+name+" on "+kernel, oneMap{kernel: kernel, typ: progs.TypeTracing, attach: progs.AttachModifyReturn, to: fn, insns: insns}.run)
			if name == "0" {
				continue
			}
			for _, at := range []progs.AttachType{progs.AttachTraceFentry, progs.AttachTraceFexit} {
				if name == "the returned value" && at == progs.AttachTraceFentry {
					continue
				}
				t.Run(fmt.Sprintf("%v returns %s on %s", at, name, kernel), oneMap{kernel: kernel, typ: progs.TypeTracing, attach: at, to: fn, insns: insns, want: "At program exit"}.run)
			}
		}
	}
	for _, c := range []oneMap{
		{name: "the function of the kernel's tests", to: "bpf_modify_return_test"},
		{name: "a function that may not be modifiable", to: "vfs_fn", want: "not implemented"},
		{name: "the hook of an LSM program", to: "bpf_lsm_file_open", want: "not implemented"},
		{name: "a function without an address", to: "security_dump_masked_av", want: "not implemented"},
		{name: "sleepable", to: fn, flags: FlagSleepable, want: "not implemented"},
	} {
		c.kernel, c.typ, c.attach, c.insns = "6.12", progs.TypeTracing, progs.AttachModifyReturn, ret(0)
		t.Run(c.name, c.run)
	}
	out := []ebpf.Instruction{ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.CallImm(ebpf.HelperGetFuncRet)}
	for _, c := range []oneMap{
		{name: "get_func_ret", kernel: "6.1", insns: then0(out)},
		{name: "get_func_ret before 6.1", kernel: "5.15", insns: then0(out), want: "invalid func"},
		{name: "get_func_ret off its alignment", kernel: "7.3", insns: then0(append([]ebpf.Instruction{ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -12)}, out[2])), want: "misaligned"},
		{name: "get_func_ret in NULL", kernel: "7.3", insns: then0([]ebpf.Instruction{ebpf.Mov64Imm(r2, 0), out[2]}), want: "R2 type="},
		{name: "get_func_arg_cnt as a pointer", kernel: "7.3", insns: then0([]ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetFuncArgCnt), ebpf.LdxDW(r1, r0, 0)}), want: "R0 invalid mem access"},
	} {
		c.typ, c.attach, c.to = progs.TypeTracing, progs.AttachTraceFexit, "vfs_fn"
		t.Run(c.name, c.run)
	}
}
