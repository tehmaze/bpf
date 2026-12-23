//go:build linux

package loadcheck

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleModifyReturn loads fmod_ret programs, and the same programs with
// fentry, fexit and LSM to compare with: what each may return, what it reads
// from its context, and bpf_get_func_ret, bpf_get_func_arg and
// bpf_get_func_arg_cnt.
func TestOracleModifyReturn(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1, Flags: maps.FlagRdonlyProg},
		{Name: "progs", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		{Name: "h", Type: maps.TypeHash, KeySize: 8, ValueSize: 8, MaxEntries: 4},
	}
	type list = []ebpf.Instruction
	cat := func(parts ...list) list {
		var out list
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	ret := func(v int32) list { return list{ebpf.Mov64Imm(cR0, v), ebpf.Exit()} }
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	fp := func(reg ebpf.Register, off int32) list {
		return list{ebpf.Mov64Reg(reg, cR10), ebpf.Add64Imm(reg, off)}
	}
	ctx := list{ebpf.Mov64Reg(cR1, cR6)}
	set8, set16 := list{ebpf.StDW(cR10, -8, 0)}, list{ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0)}
	funcRet := func(out list) list { return cat(ctx, out, list{ebpf.CallImm(ebpf.HelperGetFuncRet)}) }
	funcArg := func(n, out list) list { return cat(ctx, n, out, list{ebpf.CallImm(ebpf.HelperGetFuncArg)}) }
	value := func(reg ebpf.Register, m, off int32) list {
		return list{ebpf.LdMapValue(reg, m, uint32(off))} //nolint:gosec // an offset into the value
	}
	imm := func(reg ebpf.Register, v int32) list { return list{ebpf.Mov64Imm(reg, v)} }

	cases := []struct {
		name string
		body list
	}{
		{"returns 0", ret(0)},
		{"returns 1", ret(1)},
		{"returns -1", ret(-1)},
		{"returns -4095", ret(-4095)},
		{"returns -4096", ret(-4096)},
		{"returns -1 in the low half", list{ebpf.Mov32Imm(cR0, -1), ebpf.Exit()}},
		{"returns a random number", list{random, ebpf.Exit()}},
		{"returns 0 or 1", list{random, ebpf.And64Imm(cR0, 1), ebpf.Exit()}},
		{"returns a number of 2 signed bytes", list{random, ebpf.Lsh64Imm(cR0, 48), ebpf.Arsh64Imm(cR0, 48), ebpf.Exit()}},
		{"returns nothing", list{ebpf.Exit()}},
		{"returns the context", list{ebpf.Mov64Reg(cR0, cR1), ebpf.Exit()}},
		{"returns the stack", list{ebpf.Mov64Reg(cR0, cR10), ebpf.Exit()}},
		{"returns a map value", cat(value(cR0, 0, 0), list{ebpf.Exit()})},
		{"returns an argument", list{ebpf.LdxDW(cR0, cR1, 0), ebpf.Exit()}},

		{"slot 0", cat(list{ebpf.LdxDW(cR2, cR1, 0)}, ret(0))},
		{"slot 1", cat(list{ebpf.LdxDW(cR2, cR1, 8)}, ret(0))},
		{"slot 1 returned", list{ebpf.LdxDW(cR0, cR1, 8), ebpf.Exit()}},
		{"4 bytes of slot 1", cat(list{ebpf.LdxW(cR2, cR1, 8)}, ret(0))},
		{"slot 2", cat(list{ebpf.LdxDW(cR2, cR1, 16)}, ret(0))},
		{"slot 5", cat(list{ebpf.LdxDW(cR2, cR1, 40)}, ret(0))},
		{"slot 6", cat(list{ebpf.LdxDW(cR2, cR1, 48)}, ret(0))},
		{"the slot before the context", cat(list{ebpf.LdxDW(cR2, cR1, -8)}, ret(0))},
		{"store to slot 1", cat(list{ebpf.StDW(cR1, 8, 0)}, ret(0))},
		{"load through slot 0", cat(list{ebpf.LdxDW(cR2, cR1, 0), ebpf.LdxDW(cR2, cR2, 0)}, ret(0))},

		{"tail call", cat(list{ebpf.LdMapFD(cR2, 2), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall)}, ret(0))},
		{"tail call, then returns -1", cat(list{ebpf.LdMapFD(cR2, 2), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall)}, ret(-1))},
		{"override_return", cat(list{ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperOverrideReturn)}, ret(0))},
		{"lookup, signal and delete, then the value", list{
			ebpf.CallImm(ebpf.HelperGetCurrentPidTgid), ebpf.StxDW(cR10, cR0, -8), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8),
			ebpf.LdMapFD(cR1, 3), ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR6, cR0), ebpf.Mov64Imm(cR0, 0), ebpf.JeqImm(cR6, 0, 10),
			ebpf.Mov64Imm(cR1, 9), ebpf.CallImm(ebpf.HelperSendSignal), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8),
			ebpf.LdMapFD(cR1, 3), ebpf.CallImm(ebpf.HelperMapDeleteElem), ebpf.LdxW(cR0, cR6, 0), ebpf.Lsh64Imm(cR0, 32), ebpf.Arsh64Imm(cR0, 32), ebpf.Exit()}},

		{"get_func_ret", cat(set8, funcRet(fp(cR2, -8)), ret(0))},
		{"get_func_ret in unset stack", cat(funcRet(fp(cR2, -8)), ret(0))},
		{"get_func_ret in unset stack, then read", cat(funcRet(fp(cR2, -8)), list{ebpf.LdxDW(cR7, cR10, -8)}, ret(0))},
		{"get_func_ret past the stack", cat(set8, funcRet(fp(cR2, -4)), ret(0))},
		{"get_func_ret off its alignment", cat(set16, funcRet(fp(cR2, -12)), ret(0))},
		{"get_func_ret over a pointer", cat(list{ebpf.StxDW(cR10, cR6, -8)}, funcRet(fp(cR2, -8)), list{ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxDW(cR0, cR1, 0)}, ret(0))},
		{"get_func_ret in a map value", cat(funcRet(value(cR2, 0, 56)), ret(0))},
		{"get_func_ret past a map value", cat(funcRet(value(cR2, 0, 60)), ret(0))},
		{"get_func_ret in a read-only map", cat(funcRet(value(cR2, 1, 0)), ret(0))},
		{"get_func_ret in 0", cat(funcRet(imm(cR2, 0)), ret(0))},
		{"get_func_ret in the context", cat(funcRet(list{ebpf.Mov64Reg(cR2, cR6)}), ret(0))},
		{"get_func_ret with 0 for the context", cat(set8, imm(cR1, 0), fp(cR2, -8), list{ebpf.CallImm(ebpf.HelperGetFuncRet)}, ret(0))},
		{"get_func_ret with a moved context", cat(set8, ctx, list{ebpf.Add64Imm(cR1, 8)}, fp(cR2, -8), list{ebpf.CallImm(ebpf.HelperGetFuncRet)}, ret(0))},
		{"get_func_ret returned", cat(set8, funcRet(fp(cR2, -8)), list{ebpf.Exit()})},
		{"get_func_ret, the value returned", cat(set8, funcRet(fp(cR2, -8)), list{ebpf.LdxDW(cR0, cR10, -8), ebpf.Exit()})},
		{"get_func_ret, the value as an offset", cat(set8, funcRet(fp(cR2, -8)), list{ebpf.LdxDW(cR2, cR10, -8)}, value(cR1, 0, 0), list{ebpf.Add64Reg(cR1, cR2), ebpf.LdxB(cR0, cR1, 0)}, ret(0))},
		{"get_func_ret, the stored 0 as an offset", cat(set8, funcRet(value(cR2, 0, 0)), list{ebpf.LdxDW(cR2, cR10, -8)}, value(cR1, 0, 0), list{ebpf.Add64Reg(cR1, cR2), ebpf.LdxB(cR0, cR1, 0)}, ret(0))},
		{"get_func_ret, then the context", cat(set8, funcRet(fp(cR2, -8)), list{ebpf.LdxDW(cR7, cR6, 0)}, ret(0))},

		{"get_func_arg", cat(set8, funcArg(imm(cR2, 0), fp(cR3, -8)), ret(0))},
		{"get_func_arg 99", cat(set8, funcArg(imm(cR2, 99), fp(cR3, -8)), ret(0))},
		{"get_func_arg of a random number", cat(set8, list{random}, ctx, list{ebpf.Mov64Reg(cR2, cR0)}, fp(cR3, -8), list{ebpf.CallImm(ebpf.HelperGetFuncArg)}, ret(0))},
		{"get_func_arg of an unset number", cat(set8, ctx, fp(cR3, -8), list{ebpf.CallImm(ebpf.HelperGetFuncArg)}, ret(0))},
		{"get_func_arg in unset stack", cat(funcArg(imm(cR2, 0), fp(cR3, -8)), ret(0))},
		{"get_func_arg, the value dereferenced", cat(set8, funcArg(imm(cR2, 0), fp(cR3, -8)), list{ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxDW(cR0, cR1, 0)}, ret(0))},
		{"get_func_arg_cnt", cat(ctx, list{ebpf.CallImm(ebpf.HelperGetFuncArgCnt)}, ret(0))},
		{"get_func_arg_cnt returned", cat(ctx, list{ebpf.CallImm(ebpf.HelperGetFuncArgCnt), ebpf.Exit()})},
		{"get_func_arg_cnt as an offset", cat(ctx, list{ebpf.CallImm(ebpf.HelperGetFuncArgCnt)}, value(cR1, 0, 0), list{ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR0, cR1, 0)}, ret(0))},
	}
	// What the verifier refuses and some releases take: the value that an LSM
	// hook returns is known to be in the range that a program may return, a
	// pointer to a character is no struct, and Linux 7.0 to 7.2 let an LSM
	// program write to its context (CVE-2026-139661).
	safe := map[string]bool{"lsm; slot 1 returned": true, "fentry struct; slot 1": true, "lsm; store to slot 1": true}
	for _, h := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		target string
		flags  uint32
	}{
		{"fmod_ret", progs.TypeTracing, progs.AttachModifyReturn, "security_file_open", 0},
		{"fmod_ret prctl", progs.TypeTracing, progs.AttachModifyReturn, "security_task_prctl", 0},
		{"fmod_ret void", progs.TypeTracing, progs.AttachModifyReturn, "security_file_free", 0},
		{"fmod_ret void, 2 arguments", progs.TypeTracing, progs.AttachModifyReturn, "security_task_to_inode", 0},
		{"fmod_ret bool", progs.TypeTracing, progs.AttachModifyReturn, "security_inet_conn_established", 0},
		{"fmod_ret.s", progs.TypeTracing, progs.AttachModifyReturn, "security_file_open", verifier.FlagSleepable},
		{"fmod_ret vfs_read", progs.TypeTracing, progs.AttachModifyReturn, "vfs_read", 0},
		{"fmod_ret bpf_modify_return_test", progs.TypeTracing, progs.AttachModifyReturn, "bpf_modify_return_test", 0},
		{"fmod_ret bpf_lsm_file_open", progs.TypeTracing, progs.AttachModifyReturn, "bpf_lsm_file_open", 0},
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "security_file_open", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"fentry struct", progs.TypeTracing, progs.AttachTraceFentry, "security_socket_getpeersec_stream", 0},
	} {
		for _, c := range cases {
			traceProbe{name: h.name + "; " + c.name, typ: h.typ, attach: h.attach, target: h.target, flags: h.flags,
				insns: cat(list{ebpf.Mov64Reg(cR6, cR1)}, c.body), maps: specs, stricter: safe[h.name+"; "+c.name]}.check(t, k, rel, vmlinux)
		}
	}

	// The functions of the kernel that start with security_, by what they
	// return.
	n := 0
	for i := range vmlinux.Types {
		f := &vmlinux.Types[i]
		if f.Kind != btf.KindFunc || len(f.Name) < 9 || f.Name[:9] != "security_" {
			continue
		}
		n++
		traceProbe{name: "every fmod_ret; " + f.Name + " " + returnKind(vmlinux, f), typ: progs.TypeTracing, attach: progs.AttachModifyReturn, target: f.Name,
			insns: ret(0)}.check(t, k, rel, vmlinux)
	}
	t.Logf("%d security_ functions", n)
}

// returnKind names what the function f returns.
func returnKind(spec *btf.Spec, f *btf.Type) string {
	proto := spec.Strip(f.Ref)
	if proto.Ref == 0 {
		return "void"
	}
	return spec.Strip(proto.Ref).Kind.String()
}

// TestOracleCurrentTask loads programs that take the current task from
// bpf_get_current_task_btf, read it and look up its storage.
func TestOracleCurrentTask(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) {
		t.Skipf("needs Linux 5.15, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "ts", Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		{Name: "small", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1},
		{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, Flags: maps.FlagRdonlyProg},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
	}
	pid, parent := structMember(t, vmlinux, "task_struct", "pid"), structMember(t, vmlinux, "task_struct", "real_parent")
	type list = []ebpf.Instruction
	cat := func(parts ...list) list {
		var out list
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	ret := list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	task := list{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR7, cR0)}
	get := func(m int32, who, value, flags ebpf.Instruction) list {
		return list{ebpf.LdMapFD(cR1, m), who, value, flags, ebpf.CallImm(ebpf.HelperTaskStorageGet)}
	}
	del := func(m int32, who ebpf.Instruction) list {
		return list{ebpf.LdMapFD(cR1, m), who, ebpf.CallImm(ebpf.HelperTaskStorageDelete)}
	}
	self, none, noFlags := ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0)
	stored := get(0, self, none, noFlags)
	stack16 := list{ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR8, cR10), ebpf.Add64Imm(cR8, -16)}
	fromR8 := ebpf.Mov64Reg(cR3, cR8)
	ifSet := func(body ...ebpf.Instruction) list {
		n := 0
		for _, in := range body {
			n += in.Slots()
		}
		return cat(list{ebpf.JeqImm(cR0, 0, int16(n))}, body) //nolint:gosec // a few instructions
	}

	cases := []struct {
		name        string
		body        list
		proprietary bool
	}{
		{"task", cat(task, ret), false},
		{"task without the GPL", cat(task, ret), true},
		{"task returned", cat(task, list{ebpf.Exit()}), false},
		{"task, then R1", cat(task, list{ebpf.Mov64Reg(cR8, cR1)}, ret), false},
		{"task pid", cat(task, list{ebpf.LdxW(cR1, cR7, pid)}, ret), false},
		{"task pid without the GPL", cat(task, list{ebpf.LdxW(cR1, cR7, pid)}, ret), true},
		{"task pid from the stack", cat(task, list{ebpf.StxDW(cR10, cR7, -8), ebpf.LdxDW(cR7, cR10, -8), ebpf.LdxW(cR1, cR7, pid)}, ret), false},
		{"task pid after a null check", cat(task, list{ebpf.JeqImm(cR7, 0, 1), ebpf.LdxW(cR1, cR7, pid)}, ret), false},
		{"task pid as an offset", cat(task, list{ebpf.LdxW(cR1, cR7, pid), ebpf.LdMapValue(cR2, 1, 0), ebpf.Add64Reg(cR2, cR1), ebpf.LdxB(cR1, cR2, 0)}, ret), false},
		{"task member past the end", cat(task, list{ebpf.LdxDW(cR1, cR7, 32000)}, ret), false},
		{"task member at -8", cat(task, list{ebpf.LdxDW(cR1, cR7, -8)}, ret), false},
		{"task store", cat(task, list{ebpf.StW(cR7, pid, 0)}, ret), false},
		{"task moved, then read", cat(task, list{ebpf.Add64Imm(cR7, int32(pid)), ebpf.LdxW(cR1, cR7, 0)}, ret), false},
		{"task parent", cat(task, list{ebpf.LdxDW(cR1, cR7, parent)}, ret), false},
		{"task parent pid", cat(task, list{ebpf.LdxDW(cR1, cR7, parent), ebpf.LdxW(cR1, cR1, pid)}, ret), false},
		{"task to probe_read_kernel", cat(task, list{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 4), ebpf.Mov64Reg(cR3, cR7), ebpf.Add64Imm(cR3, int32(pid)), ebpf.CallImm(ebpf.HelperProbeReadKernel)}, ret), false},

		{"get", cat(task, stored, ret), false},
		{"get without the GPL", cat(task, stored, ret), true},
		{"get, then read", cat(task, stored, ifSet(ebpf.LdxW(cR1, cR0, 12)), ret), false},
		{"get, then write", cat(task, stored, ifSet(ebpf.StDW(cR0, 8, 1)), ret), false},
		{"get, then read past the value", cat(task, stored, ifSet(ebpf.LdxW(cR1, cR0, 16)), ret), false},
		{"get, then read without a check", cat(task, stored, list{ebpf.LdxW(cR1, cR0, 0)}, ret), false},
		{"get, then the task", cat(task, stored, list{ebpf.LdxW(cR1, cR7, pid)}, ret), false},
		{"get twice", cat(task, stored, list{ebpf.Mov64Reg(cR8, cR0)}, stored, list{ebpf.JeqImm(cR8, 0, 2), ebpf.JeqImm(cR0, 0, 1), ebpf.StW(cR8, 0, 0)}, ret), false},
		{"get twice, one check", cat(task, stored, list{ebpf.Mov64Reg(cR8, cR0)}, stored, ifSet(ebpf.StW(cR8, 0, 0)), ret), false},
		{"get and create", cat(task, get(0, self, none, ebpf.Mov64Imm(cR4, 1)), ret), false},
		{"get with other flags", cat(task, get(0, self, none, ebpf.Mov64Imm(cR4, 99)), ret), false},
		{"get with a pointer for the flags", cat(task, get(0, self, none, ebpf.Mov64Reg(cR4, cR10)), ret), false},
		{"get with unset flags", cat(task, list{ebpf.LdMapFD(cR1, 0), self, none, ebpf.CallImm(ebpf.HelperTaskStorageGet)}, ret), false},
		{"get with the flags of a scalar", cat(task, list{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR8, cR0)}, get(0, self, none, ebpf.Mov64Reg(cR4, cR8)), ret), false},
		{"get with a value", cat(stack16, task, get(0, self, fromR8, ebpf.Mov64Imm(cR4, 1)), ret), false},
		{"get with half a value", cat(list{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR8, cR10), ebpf.Add64Imm(cR8, -8)}, task, get(0, self, fromR8, ebpf.Mov64Imm(cR4, 1)), ret), false},
		{"get with an unset value", cat(list{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR8, cR10), ebpf.Add64Imm(cR8, -16)}, task, get(0, self, fromR8, ebpf.Mov64Imm(cR4, 1)), ret), false},
		{"get with a pointer in the value", cat(stack16, list{ebpf.StxDW(cR10, cR6, -8)}, task, get(0, self, fromR8, ebpf.Mov64Imm(cR4, 1)), ret), false},
		{"get with a map value", cat(task, list{ebpf.LdMapFD(cR1, 0), self, ebpf.LdMapValue(cR3, 1, 0), noFlags, ebpf.CallImm(ebpf.HelperTaskStorageGet)}, ret), false},
		{"get with a small map value", cat(task, list{ebpf.LdMapFD(cR1, 0), self, ebpf.LdMapValue(cR3, 2, 0), noFlags, ebpf.CallImm(ebpf.HelperTaskStorageGet)}, ret), false},
		{"get with a read-only map value", cat(task, list{ebpf.LdMapFD(cR1, 0), self, ebpf.LdMapValue(cR3, 3, 0), noFlags, ebpf.CallImm(ebpf.HelperTaskStorageGet)}, ret), false},
		{"get with 1 for the value", cat(task, get(0, self, ebpf.Mov64Imm(cR3, 1), noFlags), ret), false},
		{"get with the context for the value", cat(task, get(0, self, ebpf.Mov64Reg(cR3, cR6), noFlags), ret), false},
		{"get with the task for the value", cat(task, get(0, self, ebpf.Mov64Reg(cR3, cR7), noFlags), ret), false},
		{"get with an unchecked lookup for the value", cat(task, stored, list{ebpf.Mov64Reg(cR8, cR0)}, get(0, self, fromR8, noFlags), ret), false},
		{"get of 0", cat(get(0, ebpf.Mov64Imm(cR2, 0), none, noFlags), ret), false},
		{"get of 1", cat(get(0, ebpf.Mov64Imm(cR2, 1), none, noFlags), ret), false},
		{"get of the stack", cat(get(0, ebpf.Mov64Reg(cR2, cR10), none, noFlags), ret), false},
		{"get of the context", cat(get(0, ebpf.Mov64Reg(cR2, cR6), none, noFlags), ret), false},
		{"get of the number of the task", cat(list{ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Reg(cR7, cR0)}, stored, ret), false},
		{"get of a moved task", cat(task, list{ebpf.Add64Imm(cR7, 8)}, stored, ret), false},
		{"get of the task from the stack", cat(task, list{ebpf.StxDW(cR10, cR7, -8), ebpf.LdxDW(cR7, cR10, -8)}, stored, ret), false},
		{"get of the task after a null check", cat(task, list{ebpf.JneImm(cR7, 0, 2)}, ret, stored, ret), false},
		{"get of the parent", cat(task, list{ebpf.LdxDW(cR7, cR7, parent)}, stored, ret), false},
		{"get of task or 0", cat(task, list{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.JeqImm(cR0, 0, 1), ebpf.Mov64Imm(cR7, 0)}, stored, ret), false},
		{"get in an array", cat(task, get(1, self, none, noFlags), ret), false},
		{"get in 0", cat(task, list{ebpf.Mov64Imm(cR1, 0), self, none, noFlags, ebpf.CallImm(ebpf.HelperTaskStorageGet)}, ret), false},
		{"delete", cat(task, del(0, self), ret), false},
		{"delete of 0", cat(del(0, ebpf.Mov64Imm(cR2, 0)), ret), false},
		{"delete of the parent", cat(task, list{ebpf.LdxDW(cR7, cR7, parent)}, del(0, self), ret), false},
		{"delete in an array", cat(task, del(1, self), ret), false},
		{"delete, then the value", cat(task, stored, list{ebpf.Mov64Reg(cR8, cR0)}, del(0, self), list{ebpf.JeqImm(cR8, 0, 1), ebpf.LdxW(cR1, cR8, 0)}, ret), false},
		{"delete, then its result as an offset", cat(task, del(0, self), list{ebpf.LdMapValue(cR1, 1, 0), ebpf.Add64Reg(cR1, cR0), ebpf.LdxB(cR1, cR1, 0)}, ret), false},
		{"map_lookup_elem in the storage", cat(list{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.LdMapFD(cR1, 0), ebpf.CallImm(ebpf.HelperMapLookupElem)}, ret), false},
		{"map_update_elem in the storage", cat(stack16, list{ebpf.Mov64Reg(cR2, cR8), ebpf.Mov64Reg(cR3, cR8), noFlags, ebpf.LdMapFD(cR1, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem)}, ret), false},
		{"map_delete_elem in the storage", cat(stack16, list{ebpf.Mov64Reg(cR2, cR8), ebpf.LdMapFD(cR1, 0), ebpf.CallImm(ebpf.HelperMapDeleteElem)}, ret), false},
		{"address of the storage", cat(list{ebpf.LdMapValue(cR1, 0, 0)}, ret), false},
		{"value past the end to the ring buffer", cat(task, stored, ifSet(ebpf.LdMapFD(cR1, 4), ebpf.Mov64Reg(cR2, cR0), ebpf.Mov64Imm(cR3, 17), noFlags, ebpf.CallImm(ebpf.HelperRingbufOutput)), ret), false},
		{"value to the ring buffer", cat(task, stored, ifSet(ebpf.LdMapFD(cR1, 4), ebpf.Mov64Reg(cR2, cR0), ebpf.Mov64Imm(cR3, 16), noFlags, ebpf.CallImm(ebpf.HelperRingbufOutput)), ret), false},
	}
	for _, h := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		target string
		flags  uint32
	}{
		{"kprobe", progs.TypeKprobe, 0, "", 0},
		{"kprobe.s", progs.TypeKprobe, 0, "", verifier.FlagSleepable},
		{"tracepoint", progs.TypeTracepoint, 0, "", 0},
		{"perf_event", progs.TypePerfEvent, 0, "", 0},
		{"raw_tp", progs.TypeRawTracepoint, 0, "", 0},
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "security_file_open", 0},
		{"fmod_ret", progs.TypeTracing, progs.AttachModifyReturn, "security_file_open", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"lsm.s", progs.TypeLSM, progs.AttachLSMMAC, "file_open", verifier.FlagSleepable},
		{"socket", progs.TypeSocketFilter, 0, "", 0},
		{"tc", progs.TypeSchedCLS, 0, "", 0},
	} {
		for _, c := range cases {
			traceProbe{name: h.name + "; " + c.name, typ: h.typ, attach: h.attach, target: h.target, flags: h.flags, proprietary: c.proprietary,
				insns: cat(list{ebpf.Mov64Reg(cR6, cR1)}, c.body), maps: specs, btf: taskBTF()}.check(t, k, rel, vmlinux)
		}
	}
}

// TestOracleModifyReturnHelpers compares which helpers the kernel offers to
// fmod_ret programs with those it offers to fentry programs, which
// ebpf/verifier/testdata/oracle/helpers.tsv records.
func TestOracleModifyReturnHelpers(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	f := kernelBTF(t).Func("security_file_open")
	if f == nil {
		t.Skip("no security_file_open")
	}
	offered := func(attach progs.AttachType, id int32) bool {
		p, res, err := LoadProgram(ProgramSpec{Type: progs.TypeTracing, AttachType: uint32(attach), AttachBTFID: f.ID, License: "GPL",
			Instructions: []ebpf.Instruction{ebpf.CallImm(id), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}}, WithLogLevel(1))
		if err != nil {
			t.Fatal(err)
		}
		if p != nil {
			_ = p.Close()
			return true
		}
		return !strings.Contains(res.Log, "unknown func") && !strings.Contains(res.Log, "invalid func") && !strings.Contains(res.Log, "cannot use helper")
	}
	n := 0
	for id := int32(1); id <= 211; id++ {
		fentry, fmod := offered(progs.AttachTraceFentry, id), offered(progs.AttachModifyReturn, id)
		if fentry {
			n++
		}
		if fentry != fmod {
			name, _ := ebpf.HelperName(id)
			t.Errorf("helper %s: offered to fentry %v, to fmod_ret %v", name, fentry, fmod)
		}
	}
	t.Logf("HELPERS %d of 211 helpers offered to fentry", n)
}
