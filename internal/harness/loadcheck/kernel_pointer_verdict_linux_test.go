//go:build linux

package loadcheck

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// kpList is part of a program.
type kpList = []ebpf.Instruction

// kpCat joins the parts of a program.
func kpCat(parts ...kpList) kpList {
	var out kpList
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// kpHook is a kind of program that the kernel pointer programs run as.
type kpHook struct {
	name   string
	typ    progs.Type
	attach progs.AttachType
	target string
	flags  uint32
}

// TestOracleKernelPointerArith moves pointers to kernel objects and uses
// them.
func TestOracleKernelPointerArith(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "ts", Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
	}
	pid, parent := structMember(t, vmlinux, "task_struct", "pid"), structMember(t, vmlinux, "task_struct", "group_leader")
	flags, inode := structMember(t, vmlinux, "file", "f_flags"), structMember(t, vmlinux, "file", "f_inode")
	ino, sb := structMember(t, vmlinux, "inode", "i_mode"), structMember(t, vmlinux, "inode", "i_sb")
	ret := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)

	// Each source leaves a pointer to a kernel object in R7. num is the
	// offset of a number of at least 2 bytes in it, ptr that of a pointer to
	// a struct.
	arg := kpList{ebpf.LdxDW(cR7, cR1, 0)}
	sources := []struct {
		name     string
		get      kpList
		num, ptr int16

		// task says that any program type has it, and is a task.
		task bool
	}{
		{"task", kpList{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR7, cR0)}, pid, parent, true},
		{"file", arg, flags, inode, false},
		{"inode of file, checked", kpCat(arg, kpList{ebpf.LdxDW(cR7, cR7, inode), ebpf.JneImm(cR7, 0, 2)}, ret), ino, sb, false},
		{"inode of file, not checked", kpCat(arg, kpList{ebpf.LdxDW(cR7, cR7, inode)}), ino, sb, false},
	}
	add := func(v int32) ebpf.Instruction { return ebpf.Add64Imm(cR7, v) }
	load := func(off int16) ebpf.Instruction { return ebpf.LdxH(cR1, cR7, off) }
	bad := kpList{ebpf.Mov64Imm(cR3, 0), ebpf.LdxDW(cR3, cR3, 0)}
	read := func(id, from int32) kpList {
		return kpList{ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Reg(cR3, ebpf.Register(from)), ebpf.CallImm(id)} //nolint:gosec // a register
	}
	readers := []struct {
		name string
		id   int32
	}{
		{"probe_read", ebpf.HelperProbeRead}, {"probe_read_str", ebpf.HelperProbeReadStr},
		{"probe_read_kernel", ebpf.HelperProbeReadKernel}, {"probe_read_kernel_str", ebpf.HelperProbeReadKernelStr},
		{"probe_read_user", ebpf.HelperProbeReadUser}, {"probe_read_user_str", ebpf.HelperProbeReadUserStr},
	}
	for _, h := range []kpHook{
		{"kprobe", progs.TypeKprobe, 0, "", 0},
		{"kprobe.s", progs.TypeKprobe, 0, "", verifier.FlagSleepable},
		{"perf_event", progs.TypePerfEvent, 0, "", 0},
		{"raw_tp", progs.TypeRawTracepoint, 0, "", 0},
		{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0},
		{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "security_file_open", 0},
		{"fmod_ret", progs.TypeTracing, progs.AttachModifyReturn, "security_file_open", 0},
		{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
		{"lsm.s", progs.TypeLSM, progs.AttachLSMMAC, "file_open", verifier.FlagSleepable},
	} {
		for _, s := range sources {
			if s.task && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) || !s.task && h.target == "" {
				continue
			}
			n, p := s.num, s.ptr
			type use struct {
				name string
				body kpList
			}
			uses := []use{
				{"moved", kpList{add(8)}},
				{"moved by 0, then read", kpList{add(0), load(n)}},
				{"moved to a number", kpList{add(int32(n)), load(0)}},
				{"moved past a number", kpList{add(int32(n) + 8), load(-8)}},
				{"moved forth and back", kpList{add(int32(n)), add(-int32(n)), load(n)}},
				{"moved with a subtraction", kpList{add(int32(n) + 8), ebpf.Sub64Imm(cR7, 8), load(0)}},
				{"moved with a register", kpList{ebpf.Mov64Imm(cR2, int32(n)), ebpf.Add64Reg(cR7, cR2), load(0)}},
				{"moved with a register, subtracted", kpList{ebpf.Mov64Imm(cR2, -int32(n)), ebpf.Sub64Reg(cR7, cR2), load(0)}},
				{"added to a register", kpList{ebpf.Mov64Imm(cR2, int32(n)), ebpf.Add64Reg(cR2, cR7), ebpf.LdxH(cR1, cR2, 0)}},
				{"added to a register, then the pointer", kpList{ebpf.Mov64Imm(cR2, int32(n)), ebpf.Add64Reg(cR2, cR7), load(n)}},
				{"subtracted from a register", kpList{ebpf.Mov64Imm(cR2, 8), ebpf.Sub64Reg(cR2, cR7)}},
				{"moved before the object", kpList{add(-8), load(0)}},
				{"moved before the object, then in", kpList{add(-8), load(n + 8)}},
				{"moved in, then before the object", kpList{add(8), load(-16)}},
				{"moved past the object", kpList{add(1 << 20), load(0)}},
				{"moved past the object and back in", kpList{add(1 << 14), load(n - 1<<14)}},
				{"moved very far", kpList{add(1<<29 - 1)}},
				{"moved very far, then read", kpList{add(1<<29 - 1), load(0)}},
				{"moved too far", kpList{add(1 << 29)}},
				{"moved too far in two steps", kpList{add(1<<29 - 1), add(1<<29 - 1)}},
				{"moved too far back", kpList{add(-(1 << 29))}},
				{"moved by 1", kpList{add(1), ebpf.LdxB(cR1, cR7, n)}},
				{"moved by 1, 2 bytes", kpList{add(1), load(n)}},
				{"moved by 1, 2 aligned bytes", kpList{add(1), load(n - 1)}},
				{"moved to a pointer", kpList{add(int32(p)), ebpf.LdxDW(cR1, cR7, 0)}},
				{"moved to a pointer, half of it", kpList{add(int32(p)), ebpf.LdxW(cR1, cR7, 0)}},
				{"moved into a pointer", kpList{add(int32(p) + 4), ebpf.LdxW(cR1, cR7, 0)}},
				{"moved into a pointer, 8 bytes", kpList{add(int32(p) + 4), ebpf.LdxDW(cR1, cR7, 0)}},
				{"moved to a pointer, then through it", kpList{add(int32(p)), ebpf.LdxDW(cR1, cR7, 0), ebpf.LdxW(cR1, cR1, 0)}},
				{"moved to a pointer, then through it, checked", kpList{add(int32(p)), ebpf.LdxDW(cR1, cR7, 0), ebpf.JeqImm(cR1, 0, 1), ebpf.LdxH(cR1, cR1, 0x7ff0)}},
				{"moved, signed load", kpList{add(int32(n)), ebpf.LdxsH(cR1, cR7, 0)}},
				{"moved by any of 0 and 8", kpList{random, ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR7, cR0)}},
				{"moved by any of 0 and 8, then read", kpList{random, ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR7, cR0), load(n)}},
				{"moved by any number", kpList{random, ebpf.Add64Reg(cR7, cR0)}},
				{"moved by one of two constants, one bad", kpList{random, ebpf.Mov64Imm(cR2, int32(n)), ebpf.JeqImm(cR0, 7, 1), ebpf.Mov64Imm(cR2, 1<<20), ebpf.Add64Reg(cR7, cR2), load(0)}},
				{"moved on one of two paths, the other bad", kpList{random, ebpf.JeqImm(cR0, 7, 1), add(1 << 20), load(n)}},
				{"moved on one of two paths, the first bad", kpList{random, ebpf.JneImm(cR0, 7, 1), add(1 << 20), load(n)}},
				{"moved by one of two constants, one a pointer", kpList{random, ebpf.Mov64Imm(cR2, int32(n)), ebpf.JeqImm(cR0, 7, 1), ebpf.Mov64Imm(cR2, int32(p)), ebpf.Add64Reg(cR7, cR2), load(0)}},
				{"moved by the context", kpList{ebpf.Add64Reg(cR7, cR6)}},
				{"moved, minus itself", kpList{ebpf.Mov64Reg(cR2, cR7), add(8), ebpf.Sub64Reg(cR7, cR2)}},
				{"multiplied", kpList{ebpf.Mul64Imm(cR7, 8)}},
				{"masked", kpList{ebpf.And64Imm(cR7, -8)}},
				{"negated", kpList{ebpf.Neg64(cR7)}},
				{"moved in 32 bits", kpList{ebpf.Add32Imm(cR7, 8)}},
				{"moved, then on the stack", kpList{add(int32(n)), ebpf.StxDW(cR10, cR7, -8), ebpf.LdxDW(cR7, cR10, -8), load(0)}},
				{"moved, then half on the stack", kpList{add(int32(n)), ebpf.StxW(cR10, cR7, -8)}},
				{"moved, then into a map", kpList{add(8), ebpf.LdMapValue(cR1, 0, 0), ebpf.StxDW(cR1, cR7, 0)}},
				{"moved, then a store", kpList{add(int32(n)), ebpf.StH(cR7, 0, 0)}},
				{"moved, then an atomic add", kpList{add(int32(p)), ebpf.Mov64Imm(cR1, 1), ebpf.AtomicAdd64(cR7, cR1, 0)}},
				{"moved, then a null check", kpList{add(int32(n)), ebpf.JeqImm(cR7, 0, 1), load(0)}},
				{"moved, a bad load where it is null", kpCat(kpList{add(int32(n)), ebpf.JneImm(cR7, 0, 2)}, bad)},
				{"moved, a bad load where it is not null", kpCat(kpList{add(int32(n)), ebpf.JeqImm(cR7, 0, 2)}, bad)},
				{"moved, compared with itself", kpList{ebpf.Mov64Reg(cR2, cR7), add(8), ebpf.JeqReg(cR2, cR7, 0)}},
				{"a check after the copy moved", kpList{ebpf.Mov64Reg(cR8, cR7), add(int32(n)), ebpf.JeqImm(cR8, 0, 1), load(0)}},
				{"moved, then a lookup with it as the key", kpList{add(int32(n)), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR7), ebpf.CallImm(ebpf.HelperMapLookupElem)}},
				{"moved, then probe_read_kernel into it", kpList{add(int32(n)), ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 2), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)}},
				{"moved, then the size of a read", kpList{add(8), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -16), ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)}},
			}
			for _, r := range readers {
				uses = append(uses,
					use{r.name + " from it", read(r.id, 7)},
					use{r.name + " from it moved", kpCat(kpList{add(int32(n))}, read(r.id, 7))},
					use{r.name + " from it moved, then a read", kpCat(kpList{add(int32(n))}, read(r.id, 7), kpList{load(0)})},
					use{r.name + " from it moved by any of 0 and 8", kpCat(kpList{random, ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR7, cR0)}, read(r.id, 7))},
					use{r.name + " from it moved far", kpCat(kpList{add(1<<29 - 1)}, read(r.id, 7))},
					use{r.name + " from it moved back", kpCat(kpList{add(-64)}, read(r.id, 7))})
			}
			if s.task {
				uses = append(uses, use{"moved, then its storage", kpList{add(8), ebpf.LdMapFD(cR1, 1), ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperTaskStorageGet)}},
					use{"moved forth and back, then its storage", kpList{add(8), add(-8), ebpf.LdMapFD(cR1, 1), ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperTaskStorageGet)}})
			}
			for _, u := range uses {
				c := traceProbe{name: h.name + "/" + s.name + "; " + u.name, typ: h.typ, attach: h.attach, target: h.target, flags: h.flags,
					insns: kpCat(kpList{ebpf.Mov64Reg(cR6, cR1)}, s.get, u.body, ret), maps: specs[:1],
					// From Linux 6.6 on the kernel knows that such a
					// pointer is not NULL and skips the path.
					stricter: u.name == "moved, a bad load where it is null"}
				if s.task {
					c.maps, c.btf = specs, taskBTF()
				}
				c.check(t, k, rel, vmlinux)
			}
		}
	}
}

// TestOracleIMAHelpers calls the helpers that copy the hash of a file or an
// inode.
func TestOracleIMAHelpers(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	specs := []MapSpec{
		{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1},
		{Name: "ro", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1, Flags: maps.FlagRdonlyProg},
	}
	inode := structMember(t, vmlinux, "file", "f_inode")
	bprmFile, bprmMM := structMember(t, vmlinux, "linux_binprm", "file"), structMember(t, vmlinux, "linux_binprm", "mm")
	ret := kpList{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
	random := ebpf.CallImm(ebpf.HelperGetPrandomU32)
	ctx := ebpf.LdxDW(cR7, cR1, 0)
	checked := func(off int16) kpList { return kpCat(kpList{ebpf.LdxDW(cR7, cR7, off), ebpf.JneImm(cR7, 0, 2)}, ret) }

	type source struct {
		name string
		get  kpList
	}
	const sleeps = verifier.FlagSleepable
	for _, h := range []struct {
		kpHook
		sources []source
	}{
		{kpHook{"lsm.s file_open", progs.TypeLSM, progs.AttachLSMMAC, "file_open", sleeps}, []source{
			{"argument", kpList{ctx}},
			{"argument after a null check", kpList{ctx, ebpf.JneImm(cR7, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}},
			{"argument from the stack", kpList{ctx, ebpf.StxDW(cR10, cR7, -80), ebpf.LdxDW(cR7, cR10, -80)}},
			{"argument moved", kpList{ctx, ebpf.Add64Imm(cR7, 8)}},
			{"argument moved by 0", kpList{ctx, ebpf.Add64Imm(cR7, 0)}},
			{"argument moved forth and back", kpList{ctx, ebpf.Add64Imm(cR7, 8), ebpf.Add64Imm(cR7, -8)}},
			{"argument moved by any of 0 and 8", kpList{ctx, random, ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR7, cR0)}},
			{"inode of it", kpList{ctx, ebpf.LdxDW(cR7, cR7, inode)}},
			{"inode of it, checked", kpCat(kpList{ctx}, checked(inode))},
			{"inode of it moved", kpCat(kpList{ctx, ebpf.LdxDW(cR7, cR7, inode), ebpf.Add64Imm(cR7, 8)})},
			{"argument or 0", kpList{ctx, random, ebpf.JeqImm(cR0, 7, 1), ebpf.Mov64Imm(cR7, 0)}},
			{"0", kpList{ebpf.Mov64Imm(cR7, 0)}},
			{"1", kpList{ebpf.Mov64Imm(cR7, 1)}},
			{"a random number", kpList{random, ebpf.Mov64Reg(cR7, cR0)}},
			{"stack", kpList{ebpf.Mov64Reg(cR7, cR10), ebpf.Add64Imm(cR7, -64)}},
			{"context", kpList{ebpf.Mov64Reg(cR7, cR1)}},
			{"map value", kpList{ebpf.LdMapValue(cR7, 0, 0)}},
			{"map", kpList{ebpf.LdMapFD(cR7, 0)}},
			{"current task", kpList{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR7, cR0)}},
			{"unset", nil},
		}},
		{kpHook{"lsm.s bprm_check_security", progs.TypeLSM, progs.AttachLSMMAC, "bprm_check_security", sleeps}, []source{
			{"argument", kpList{ctx}},
			{"file of bprm", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmFile)}},
			{"file of bprm, bprm moved", kpList{ctx, ebpf.Add64Imm(cR7, int32(bprmFile)), ebpf.LdxDW(cR7, cR7, 0)}},
			{"file of bprm, checked", kpCat(kpList{ctx}, checked(bprmFile))},
			{"file of bprm, checked, from the stack", kpCat(kpList{ctx}, checked(bprmFile), kpList{ebpf.StxDW(cR10, cR7, -80), ebpf.LdxDW(cR7, cR10, -80)})},
			{"file of bprm moved", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmFile), ebpf.Add64Imm(cR7, 8)}},
			{"mm of bprm", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmMM)}},
			{"inode of the file of bprm", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmFile), ebpf.LdxDW(cR7, cR7, inode)}},
			{"inode of the file of bprm, checked", kpCat(kpList{ctx}, checked(bprmFile), checked(inode))},
		}},
		{kpHook{"lsm.s bprm_committed_creds", progs.TypeLSM, progs.AttachLSMMAC, "bprm_committed_creds", sleeps}, []source{
			{"file of bprm", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmFile)}},
		}},
		{kpHook{"lsm.s inode_rename", progs.TypeLSM, progs.AttachLSMMAC, "inode_rename", sleeps}, []source{
			{"argument", kpList{ctx}},
		}},
		{kpHook{"lsm.s mmap_file", progs.TypeLSM, progs.AttachLSMMAC, "mmap_file", sleeps}, []source{
			{"argument", kpList{ctx}},
			{"argument, checked", kpList{ctx, ebpf.JneImm(cR7, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}},
		}},
		{kpHook{"lsm file_open", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0}, []source{
			{"argument", kpList{ctx}},
			{"inode of it", kpList{ctx, ebpf.LdxDW(cR7, cR7, inode)}},
		}},
		{kpHook{"lsm bprm_check_security", progs.TypeLSM, progs.AttachLSMMAC, "bprm_check_security", 0}, []source{
			{"file of bprm", kpList{ctx, ebpf.LdxDW(cR7, cR7, bprmFile)}},
		}},
		{kpHook{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open", 0}, []source{{"argument", kpList{ctx}}}},
		{kpHook{"fmod_ret", progs.TypeTracing, progs.AttachModifyReturn, "security_file_open", 0}, []source{{"argument", kpList{ctx}}}},
		{kpHook{"kprobe.s", progs.TypeKprobe, 0, "", sleeps}, []source{{"0", kpList{ebpf.Mov64Imm(cR7, 0)}}}},
	} {
		for _, helper := range []struct {
			name string
			id   int32
		}{{"file", ebpf.HelperImaFileHash}, {"inode", ebpf.HelperImaInodeHash}} {
			call := func(dst kpList, size kpList) kpList {
				return kpCat(dst, size, kpList{ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(helper.id)})
			}
			stack := kpList{ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -64)}
			imm := func(v int32) kpList { return kpList{ebpf.Mov64Imm(cR3, v)} }
			run := func(name string, s source, body kpList, proprietary bool) {
				traceProbe{name: h.name + "; " + name, typ: h.typ, attach: h.attach, target: h.target, flags: h.flags, proprietary: proprietary,
					insns: kpCat(kpList{ebpf.Mov64Reg(cR6, cR1)}, s.get, body, ret), maps: specs,
					// Linux 5.15 lets the program read stack that nothing set.
					stricter: !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}) && strings.HasSuffix(name, "then a read past them")}.check(t, k, rel, vmlinux)
			}
			for i, s := range h.sources {
				if s.get == nil {
					// R7 is not set at all.
					run("ima "+helper.name+" of "+s.name, s, call(stack, imm(64)), false)
					continue
				}
				run("ima "+helper.name+" of "+s.name, s, call(stack, imm(64)), false)
				if i > 0 && s.name != "inode of it" {
					continue
				}
				value := func(m, off int32) kpList { return kpList{ebpf.LdMapValue(cR2, m, uint32(off))} } //nolint:gosec // an offset
				for _, u := range []struct {
					name string
					body kpList
				}{
					{"then a read of it", kpCat(call(stack, imm(64)), kpList{ebpf.LdxDW(cR1, cR10, -8)})},
					{"16 bytes, then a read past them", kpCat(call(stack, imm(16)), kpList{ebpf.LdxDW(cR1, cR10, -8)})},
					{"65 bytes", call(stack, imm(65))},
					{"0 bytes", call(stack, imm(0))},
					{"-1 bytes", call(stack, imm(-1))},
					{"unset size", kpCat(stack, kpList{ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(helper.id)})},
					{"random size", kpCat(kpList{random}, call(stack, kpList{ebpf.Mov64Reg(cR3, cR0)}))},
					{"size below 64", kpCat(kpList{random, ebpf.And64Imm(cR0, 63)}, call(stack, kpList{ebpf.Mov64Reg(cR3, cR0)}))},
					{"size below 128", kpCat(kpList{random, ebpf.And64Imm(cR0, 127)}, call(stack, kpList{ebpf.Mov64Reg(cR3, cR0)}))},
					{"a pointer for the size", call(stack, kpList{ebpf.Mov64Reg(cR3, cR10)})},
					{"into NULL", call(kpList{ebpf.Mov64Imm(cR2, 0)}, imm(64))},
					{"0 bytes into NULL", call(kpList{ebpf.Mov64Imm(cR2, 0)}, imm(0))},
					{"into a map value", call(value(0, 0), imm(64))},
					{"past a map value", call(value(0, 8), imm(64))},
					{"into a read-only map", call(value(1, 0), imm(64))},
					{"into the object", call(kpList{ebpf.Mov64Reg(cR2, cR7)}, imm(8))},
					{"into the context", call(kpList{ebpf.Mov64Reg(cR2, cR6)}, imm(8))},
					{"over a pointer", kpCat(kpList{ebpf.StxDW(cR10, cR6, -64)}, call(stack, imm(64)), kpList{ebpf.LdxDW(cR1, cR10, -64), ebpf.LdxDW(cR1, cR1, 0)})},
					{"its result as an offset", kpCat(call(stack, imm(64)), value(0, 0), kpList{ebpf.Add64Reg(cR2, cR0), ebpf.LdxB(cR1, cR2, 0)})},
					{"then R1", kpCat(call(stack, imm(64)), kpList{ebpf.Mov64Reg(cR2, cR1)})},
					{"then the object", kpCat(call(stack, imm(64)), kpList{ebpf.LdxB(cR2, cR7, 0)})},
				} {
					run(fmt.Sprintf("ima %s of %s, %s", helper.name, s.name, u.name), s, u.body, false)
				}
				run("ima "+helper.name+" of "+s.name+" without the GPL", s, call(stack, imm(64)), true)
			}
		}
		traceProbe{name: h.name + "; nothing", typ: h.typ, attach: h.attach, target: h.target, flags: h.flags, insns: ret}.check(t, k, rel, vmlinux)
	}
}
