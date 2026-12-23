//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// The maps of the kptr programs. The values of the first three are 48 bytes
// with a number at 0 and 40, a referenced kptr to a task at kvRef, one to a
// cgroup at kvCgroup, an unreferenced one to a task at kvWeak and one to a
// cgroup at kvWeakCgroup. Before Linux 6.6 the two referenced ones are plain
// numbers, as those kernels have no way to release a task.
const (
	kvArray = iota
	kvHash
	kvOther
	kvPlain
	kvRing
	kvPerCPU
	kvPerCPUHash
	kvLRU
	kvLocked
)

const (
	kvRef        = 8
	kvCgroup     = 16
	kvWeak       = 24
	kvWeakCgroup = 32
)

// kvEnv is what a kptr program is written with.
type kvEnv struct {
	*ebpf.Assembler

	// kfunc calls a kfunc.
	kfunc func(name string)

	// member returns the offset of a member of a struct of the kernel.
	member func(of, name string) int16
}

// kvPart emits part of a program.
type kvPart func(e *kvEnv)

func kvEmit(insns ...ebpf.Instruction) kvPart {
	return func(e *kvEnv) { e.Emit(insns...) }
}

func kvSeq(parts ...kvPart) kvPart {
	return func(e *kvEnv) {
		for _, p := range parts {
			p(e)
		}
	}
}

func kvKfunc(name string) kvPart { return func(e *kvEnv) { e.kfunc(name) } }

// kvCase is a program that uses kptrs.
type kvCase struct {
	name  string
	typ   progs.Type
	flags uint32

	// main runs with the context in R6 and the value of kvArray in R7. A
	// jump to "out" ends it.
	main kvPart

	// sub is a function that main calls by the label "sub", or nil.
	sub kvPart

	// ref says that the program needs the referenced fields.
	ref bool

	// locked adds kvLocked, whose value has a spin lock at 0 and a
	// referenced kptr to a task at kvRef.
	locked bool

	// oops says that the program stores something that is no kernel pointer
	// over a whole field, which crashes Linux 6.19.12 (CVE-2026-53032).
	oops bool

	// proprietary gives the program a license that is not GPL-compatible.
	proprietary bool
}

func checkKptr(t *testing.T, k bpf.KernelVersion, rel string, vmlinux *btf.Spec, c kvCase) {
	t.Helper()
	refs := k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6})
	if c.ref && !refs || c.oops && k.Major == 6 && k.Minor == 19 {
		return
	}
	weak := maps.TagKptr
	if refs {
		weak = maps.TagKptrUntrusted
	}
	b := btfBase()
	u64 := b.add("u64", kernel.BTFInt, false, 0, 8, 64)
	task := b.add("task_struct", kernel.BTFStruct, false, 1, 8, b.name("pid"), 1, 0)
	cgroup := b.add("cgroup", kernel.BTFStruct, false, 1, 8, b.name("id"), 1, 0)
	ptr := func(tag string, to uint32) uint32 {
		return b.add("", kernel.BTFPtr, false, 0, b.add(tag, kernel.BTFTypeTag, false, 0, to))
	}
	fields := []maps.KptrField{{Offset: kvWeak, Tag: weak, Name: "task_struct"}, {Offset: kvWeakCgroup, Tag: weak, Name: "cgroup"}}
	rt, rc := u64, u64
	if refs {
		rt, rc = ptr(maps.TagKptr, task), ptr(maps.TagKptr, cgroup)
		fields = append([]maps.KptrField{{Offset: kvRef, Tag: maps.TagKptr, Name: "task_struct"}, {Offset: kvCgroup, Tag: maps.TagKptr, Name: "cgroup"}}, fields...)
	}
	val := b.add("kpval", kernel.BTFStruct, false, 6, 48, b.name("w"), u64, 0, b.name("r"), rt, kvRef*8, b.name("c"), rc, kvCgroup*8,
		b.name("u"), ptr(weak, task), kvWeak*8, b.name("v"), ptr(weak, cgroup), kvWeakCgroup*8, b.name("x"), u64, 40*8)
	lock := b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, b.name("val"), 1, 0)
	locked := b.add("kplocked", kernel.BTFStruct, false, 3, 16, b.name("l"), lock, 0, b.name("p"), 1, 32, b.name("r"), rt, kvRef*8)

	// The kernel wants the BTF ID of a kfunc, the verifier the index of an
	// extern.
	var externs []ebpf.Extern
	ids := map[int]int32{}
	var a ebpf.Assembler
	env := &kvEnv{Assembler: &a}
	missing := ""
	env.kfunc = func(name string) {
		f := vmlinux.Func(name)
		if f == nil {
			missing = name
			return
		}
		ids[a.Len()] = int32(f.ID) //nolint:gosec // a BTF id
		a.Emit(ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: int32(len(externs))})
		externs = append(externs, ebpf.Extern{Name: name, Kind: ebpf.ExternKfunc})
	}
	env.member = func(of, name string) int16 {
		for _, s := range vmlinux.TypesByName(of, btf.KindStruct) {
			for _, m := range s.Members {
				if m.Name == name {
					return int16(m.Offset / 8)
				}
			}
		}
		t.Fatalf("struct %s has no member %s", of, name)
		return 0
	}
	a.Emit(ebpf.Mov64Reg(cR6, cR1), ebpf.LdMapValue(cR7, kvArray, 0))
	c.main(env)
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	if c.sub != nil {
		a.Label("sub")
		c.sub(env)
	}
	if missing != "" {
		t.Logf("no kfunc %s for %s", missing, c.name)
		return
	}
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	forKernel := append([]ebpf.Instruction(nil), insns...)
	for i, id := range ids {
		forKernel[i].Imm = id
	}
	ms := []MapSpec{
		{Name: "kp", Type: maps.TypeArray, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "kphash", Type: maps.TypeHash, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "kpother", Type: maps.TypeArray, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "plain", Type: maps.TypeArray, KeySize: 4, ValueSize: 48, MaxEntries: 1},
		{Name: "rb", Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Name: "percpu", Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "percpuhash", Type: maps.TypePerCPUHash, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
		{Name: "lru", Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 48, MaxEntries: 1, BTFKey: 1, BTFValue: val},
	}
	if !refs {
		// Linux 6.1 has no kptrs in per-CPU maps.
		for i := range ms {
			if ms[i].Type == maps.TypePerCPUArray || ms[i].Type == maps.TypePerCPUHash {
				ms[i].BTFKey, ms[i].BTFValue = 0, 0
			}
		}
	}
	if c.locked {
		ms = append(ms, MapSpec{Name: "locked", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, BTFKey: 1, BTFValue: locked})
	}
	license := "GPL"
	if c.proprietary {
		license = "Proprietary"
	}
	p, res, err := LoadProgram(ProgramSpec{Type: c.typ, Flags: c.flags, License: license, Instructions: forKernel, Maps: ms, BTF: b.bytes()}, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.MapBTFDropped) != 0 {
		t.Fatalf("%s: the kernel does not take the BTF of the maps %v", c.name, res.MapBTFDropped)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = tailLog(res.Log, 2)
		if res.Log == "" {
			why = fmt.Sprintf("no log, %v", res.Errno)
		}
	}
	vp := &verifier.Program{Instructions: insns, Type: c.typ, GPL: !c.proprietary, Externs: externs}
	if c.flags&bpfFSleepable != 0 {
		vp.Flags = verifier.FlagSleepable
	}
	for i, m := range ms {
		s := verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries}
		switch {
		case i == kvLocked:
			s.HasSpinLock = true
			s.Kptrs = []maps.KptrField{{Offset: kvRef, Tag: maps.TagKptr, Name: "task_struct"}}
		case m.BTFValue != 0:
			s.Kptrs = fields
		}
		vp.Maps = append(vp.Maps, s)
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k), verifier.WithKernelBTF(vmlinux))
	verdict := "agreed"
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%v %s: the kernel accepts=%v, the verifier says %v", c.typ, c.name, accepts, errOrOK(err))
	}
	t.Logf("CILH kptr %s [%v; %s] accepts=%v, %s: %v; %s", rel, c.typ, c.name, accepts, verdict, errOrOK(err), why)
}

// runKptrs runs the cases on Linux 6.1 and later.
func runKptrs(t *testing.T, cases []kvCase) {
	t.Helper()
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}) {
		t.Skipf("needs Linux 6.1, this is %v", k)
	}
	vmlinux := kernelBTF(t)
	for _, c := range cases {
		if c.typ == 0 {
			c.typ = progs.TypeSchedCLS
		}
		if c.typ == progs.TypeSyscall {
			c.flags = bpfFSleepable
		}
		checkKptr(t, k, rel, vmlinux, c)
	}
}

// kvSlot puts the address of the field at off of the value into R1.
func kvSlot(off int32) kvPart { return kvEmit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, off)) }

// kvXchg exchanges R2 into the field at off.
func kvXchg(off int32) kvPart { return kvSeq(kvSlot(off), kvEmit(ebpf.CallImm(ebpf.HelperKptrXchg))) }

// kvTake exchanges NULL into the field at off, which leaves its pointer in R0.
func kvTake(off int32) kvPart { return kvSeq(kvEmit(ebpf.Mov64Imm(cR2, 0)), kvXchg(off)) }

// kvLookup looks element 0 of a map up.
func kvLookup(m int32) kvPart {
	return kvEmit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem))
}

// kvOut leaves the program when R0 is null.
func kvOut(e *kvEnv) { e.Jump(ebpf.JeqImm(cR0, 0, 0), "out") }

// kvPut stores the pointer in r into the field at off and drops what was
// there, when a release kfunc is given.
func kvPut(r ebpf.Register, off int32, release string) kvPart {
	return func(e *kvEnv) {
		e.Emit(ebpf.Mov64Reg(cR2, r))
		kvXchg(off)(e)
		kvOut(e)
		e.Emit(ebpf.Mov64Reg(cR1, cR0))
		e.kfunc(release)
	}
}

const (
	taskRelease   = "bpf_task_release"
	cgroupRelease = "bpf_cgroup_release"
)

// TestOracleKptrField reads and writes around the kptr fields of a map value.
func TestOracleKptrField(t *testing.T) {
	var cases []kvCase
	add := func(name string, main kvPart) { cases = append(cases, kvCase{name: name, main: main}) }
	oops := func(name string, main kvPart) { cases = append(cases, kvCase{name: name, main: main, oops: true}) }
	for _, off := range []int16{0, 1, 4, 6, 7, 8, 9, 12, 15, 16, 20, 23, 24, 25, 28, 32, 36, 39, 40} {
		for size, in := range map[int][4]ebpf.Instruction{
			1: {ebpf.LdxB(cR2, cR7, off), ebpf.StB(cR7, off, 0), ebpf.StxB(cR7, cR10, off), ebpf.StxB(cR7, cR0, off)},
			2: {ebpf.LdxH(cR2, cR7, off), ebpf.StH(cR7, off, 0), ebpf.StxH(cR7, cR10, off), ebpf.StxH(cR7, cR0, off)},
			4: {ebpf.LdxW(cR2, cR7, off), ebpf.StW(cR7, off, 0), ebpf.StxW(cR7, cR10, off), ebpf.StxW(cR7, cR0, off)},
			8: {ebpf.LdxDW(cR2, cR7, off), ebpf.StDW(cR7, off, 0), ebpf.StxDW(cR7, cR10, off), ebpf.StxDW(cR7, cR0, off)},
		} {
			add(fmt.Sprintf("load of %d at %d", size, off), kvEmit(in[0]))
			add(fmt.Sprintf("store of %d at %d", size, off), kvEmit(in[1]))
			oops(fmt.Sprintf("store of a pointer, %d at %d", size, off), kvEmit(in[2]))
			oops(fmt.Sprintf("store of a number, %d at %d", size, off), kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), in[3]))
		}
		add(fmt.Sprintf("store of 1 as 8 at %d", off), kvEmit(ebpf.StDW(cR7, off, 1)))
		add(fmt.Sprintf("store of a zero register at %d", off), kvEmit(ebpf.Mov64Imm(cR0, 0), ebpf.StxDW(cR7, cR0, off)))
		oops(fmt.Sprintf("store of a register of one at %d", off), kvEmit(ebpf.Mov64Imm(cR0, 1), ebpf.StxDW(cR7, cR0, off)))
		oops(fmt.Sprintf("store of a value pointer at %d", off), kvEmit(ebpf.StxDW(cR7, cR7, off)))
		add(fmt.Sprintf("sign-extending load at %d", off), kvEmit(ebpf.LdxsW(cR2, cR7, off)))
		add(fmt.Sprintf("atomic add at %d", off), kvEmit(ebpf.Mov64Imm(cR2, 1), ebpf.AtomicAdd64(cR7, cR2, off)))
		add(fmt.Sprintf("load-acquire at %d", off), kvEmit(ebpf.AtomicLoadAcq64(cR2, cR7, off)))
		add(fmt.Sprintf("store-release at %d", off), kvEmit(ebpf.Mov64Imm(cR2, 0), ebpf.AtomicStoreRel64(cR7, cR2, off)))
		add(fmt.Sprintf("atomic exchange at %d", off), kvEmit(ebpf.Mov64Imm(cR2, 0), ebpf.AtomicXchg64(cR7, cR2, off)))
		for _, size := range []int32{0, 1, 4, 8} {
			add(fmt.Sprintf("helper writes %d at %d", size, off), kvEmit(ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Imm(cR1, int32(off)), ebpf.Mov64Imm(cR2, size),
				ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))
			add(fmt.Sprintf("helper reads %d at %d", size, off), kvEmit(ebpf.LdMapFD(cR1, kvRing), ebpf.Mov64Reg(cR2, cR7), ebpf.Add64Imm(cR2, int32(off)), ebpf.Mov64Imm(cR3, size),
				ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperRingbufOutput)))
		}
		for _, mask := range []int32{0, 1, 7, 8, 15, 16} {
			move := kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, mask), ebpf.Add64Reg(cR7, cR0))
			add(fmt.Sprintf("load of 1 at %d and up to %#x", off, mask), kvSeq(move, kvEmit(ebpf.LdxB(cR2, cR7, off))))
			add(fmt.Sprintf("load of 8 at %d and up to %#x", off, mask), kvSeq(move, kvEmit(ebpf.LdxDW(cR2, cR7, off))))
			add(fmt.Sprintf("store of 8 at %d and up to %#x", off, mask), kvSeq(move, kvEmit(ebpf.StDW(cR7, off, 0))))
		}
	}
	for m, name := range map[int32]string{kvArray: "array", kvHash: "hash", kvPlain: "plain array"} {
		key := kvEmit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4))
		add(name+" updated from a value with kptrs", kvSeq(key, kvEmit(ebpf.Mov64Reg(cR3, cR7), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))))
		zero := kvEmit()
		for off := int16(-56); off < -8; off += 8 {
			zero = kvSeq(zero, kvEmit(ebpf.StDW(cR10, off, 0)))
		}
		add(name+" updated from the stack", kvSeq(zero, key, kvEmit(ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -56), ebpf.Mov64Imm(cR4, 0), ebpf.CallImm(ebpf.HelperMapUpdateElem))))
		for _, off := range []int32{0, 4, 6, 8, 20, 24, 40} {
			add(fmt.Sprintf("%s looked up with the key at %d of a value with kptrs", name, off), kvEmit(ebpf.LdMapFD(cR1, m), ebpf.Mov64Reg(cR2, cR7), ebpf.Add64Imm(cR2, off), ebpf.CallImm(ebpf.HelperMapLookupElem)))
		}
	}
	add("an element deleted", kvEmit(ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, kvHash), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapDeleteElem)))
	add("the map in the program, nothing else", kvEmit())
	for _, m := range []struct {
		name string
		id   int32
	}{{"the hash", kvHash}, {"the per-CPU array", kvPerCPU}, {"the per-CPU hash", kvPerCPUHash}, {"the LRU hash", kvLRU}} {
		for _, off := range []int16{kvRef, kvWeak} {
			for name, use := range map[string]kvPart{
				"a load": kvEmit(ebpf.LdxDW(cR1, cR0, off)), "half a load": kvEmit(ebpf.LdxW(cR1, cR0, off)), "a store": kvEmit(ebpf.StDW(cR0, off, 0)),
				"an exchange": kvSeq(kvEmit(ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, int32(off)), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperKptrXchg)),
					kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease)),
			} {
				cases = append(cases, kvCase{name: fmt.Sprintf("%s at %d in %s", name, off, m.name), ref: true, main: kvSeq(kvLookup(m.id), kvOut, use)})
			}
		}
	}
	add("a kptr of the hash", kvSeq(kvLookup(kvHash), kvOut, kvEmit(ebpf.LdxDW(cR1, cR0, kvWeak))))
	runKptrs(t, cases)
}

// TestOracleKptrLoaded uses the pointer that a load from a field gives.
func TestOracleKptrLoaded(t *testing.T) {
	var cases []kvCase
	uses := []struct {
		name string
		part kvPart

		// ref says that the use needs a referenced field.
		ref bool
	}{
		{"nothing", kvEmit(), false},
		{"a load of the pid", func(e *kvEnv) { e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "pid"))) }, false},
		{"a load of half the pid", func(e *kvEnv) { e.Emit(ebpf.LdxH(cR1, cR8, e.member("task_struct", "pid"))) }, false},
		{"a load of the pid as a pointer to use", func(e *kvEnv) {
			e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "pid")), ebpf.LdxW(cR1, cR1, 0))
		}, false},
		{"a load of 8 at the pid", func(e *kvEnv) { e.Emit(ebpf.LdxDW(cR1, cR8, e.member("task_struct", "pid"))) }, false},
		{"a signed load of the pid", func(e *kvEnv) { e.Emit(ebpf.LdxsW(cR1, cR8, e.member("task_struct", "pid"))) }, false},
		{"a load of a pointer", func(e *kvEnv) { e.Emit(ebpf.LdxDW(cR1, cR8, e.member("task_struct", "group_leader"))) }, false},
		{"a load of half a pointer", func(e *kvEnv) { e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "group_leader"))) }, false},
		{"a load through a loaded pointer", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR1, cR8, e.member("task_struct", "group_leader")), ebpf.LdxW(cR1, cR1, e.member("task_struct", "pid")))
		}, false},
		{"a load through a loaded pointer, checked", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR9, cR8, e.member("task_struct", "group_leader")))
			e.Jump(ebpf.JeqImm(cR9, 0, 0), "out")
			e.Emit(ebpf.LdxW(cR1, cR9, e.member("task_struct", "pid")), ebpf.LdxDW(cR1, cR9, e.member("task_struct", "group_leader")))
		}, false},
		{"a load of half a pointer through a loaded pointer", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR9, cR8, e.member("task_struct", "group_leader")))
			e.Jump(ebpf.JeqImm(cR9, 0, 0), "out")
			e.Emit(ebpf.LdxW(cR1, cR9, e.member("task_struct", "group_leader")))
		}, false},
		{"a store of a loaded pointer of the object into the field", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR9, cR8, e.member("task_struct", "group_leader")), ebpf.StxDW(cR7, cR9, kvWeak))
		}, false},
		{"probe_read_kernel from a loaded pointer of the object", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR3, cR8, e.member("task_struct", "group_leader")), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.CallImm(ebpf.HelperProbeReadKernel))
		}, false},
		{"a load past the struct", kvEmit(ebpf.LdxDW(cR1, cR8, 0x7ff0)), false},
		{"a load before the struct", kvEmit(ebpf.LdxDW(cR1, cR8, -8)), false},
		{"a store of the pid", func(e *kvEnv) { e.Emit(ebpf.StW(cR8, e.member("task_struct", "pid"), 0)) }, false},
		{"an atomic add", func(e *kvEnv) {
			e.Emit(ebpf.Mov64Imm(cR1, 1), ebpf.AtomicAdd64(cR8, cR1, e.member("task_struct", "utime")))
		}, false},
		{"a load of the pid after an addition", func(e *kvEnv) {
			e.Emit(ebpf.Add64Imm(cR8, int32(e.member("task_struct", "pid"))), ebpf.LdxW(cR1, cR8, 0))
		}, false},
		{"an addition", kvEmit(ebpf.Add64Imm(cR8, 8)), false},
		{"an addition of a number", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 8), ebpf.Add64Reg(cR8, cR0)), false},
		{"a multiplication", kvEmit(ebpf.Mul64Imm(cR8, 8)), false},
		{"a 32-bit addition", kvEmit(ebpf.Add32Imm(cR8, 8)), false},
		{"a 32-bit move", kvEmit(ebpf.Mov32Reg(cR1, cR8)), false},
		{"a comparison with one", kvEmit(ebpf.JeqImm(cR8, 1, 0)), false},
		{"a comparison with a number", kvEmit(ebpf.JgtImm(cR8, 1, 0)), false},
		{"a comparison with itself", kvEmit(ebpf.JeqReg(cR8, cR8, 0)), false},
		{"a comparison with the value", kvEmit(ebpf.JeqReg(cR8, cR7, 0)), false},
		{"the stack and a load of the pid", func(e *kvEnv) {
			e.Emit(ebpf.StxDW(cR10, cR8, -8), ebpf.LdxDW(cR1, cR10, -8), ebpf.LdxW(cR1, cR1, e.member("task_struct", "pid")))
		}, false},
		{"half of it on the stack", kvEmit(ebpf.StxW(cR10, cR8, -8)), false},
		{"a store into the number of the value", kvEmit(ebpf.StxDW(cR7, cR8, 0)), false},
		{"a store into its field", kvEmit(ebpf.StxDW(cR7, cR8, kvWeak)), false},
		{"a store into its field after an addition", kvEmit(ebpf.Add64Imm(cR8, 8), ebpf.StxDW(cR7, cR8, kvWeak)), false},
		{"a store into the field of a cgroup", kvEmit(ebpf.StxDW(cR7, cR8, kvWeakCgroup)), false},
		{"a store into a referenced field", kvEmit(ebpf.StxDW(cR7, cR8, kvRef)), true},
		{"a store into another map", kvEmit(ebpf.LdMapValue(cR1, kvOther, 0), ebpf.StxDW(cR1, cR8, kvWeak)), false},
		{"an exchange", kvPut(cR8, kvRef, taskRelease), true},
		{"a release", kvSeq(kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease)), true},
		{"an acquire", kvSeq(kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc("bpf_task_acquire"), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease)), true},
		{"probe_read_kernel from it", kvEmit(ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Reg(cR3, cR8), ebpf.CallImm(ebpf.HelperProbeReadKernel)), false},
		{"probe_read_kernel into it", kvEmit(ebpf.Mov64Reg(cR1, cR8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)), false},
		{"a lookup with it as the key", kvEmit(ebpf.LdMapFD(cR1, kvArray), ebpf.Mov64Reg(cR2, cR8), ebpf.CallImm(ebpf.HelperMapLookupElem)), false},
		{"it as the result", kvEmit(ebpf.Mov64Reg(cR0, cR8), ebpf.Exit()), false},
	}
	for off, field := range map[int16]string{kvRef: "referenced", kvWeak: "unreferenced"} {
		for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeTracepoint, progs.TypeSyscall} {
			for _, u := range uses {
				for _, null := range []bool{true, false} {
					name := field + ", checked for null, "
					load := kvEmit(ebpf.LdxDW(cR8, cR7, off))
					if null {
						load = kvSeq(load, func(e *kvEnv) { e.Jump(ebpf.JeqImm(cR8, 0, 0), "out") })
					} else {
						name = field + ", not checked, "
					}
					cases = append(cases, kvCase{name: name + u.name, typ: typ, main: kvSeq(load, u.part), ref: u.ref || off == kvRef})
				}
			}
		}
	}
	for _, off := range []int16{kvRef, kvWeak} {
		cases = append(cases, kvCase{name: fmt.Sprintf("a load at %d that is null", off), ref: off == kvRef, main: func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR8, cR7, off))
			e.Jump(ebpf.JneImm(cR8, 0, 0), "out")
			e.Emit(ebpf.StxDW(cR7, cR8, kvWeak), ebpf.Add64Reg(cR7, cR8), ebpf.LdxDW(cR1, cR7, 0))
		}})
		cases = append(cases, kvCase{name: fmt.Sprintf("two loads at %d, one checked", off), ref: off == kvRef, main: func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR8, cR7, off), ebpf.LdxDW(cR9, cR7, off))
			e.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
			e.Emit(ebpf.LdxW(cR1, cR9, e.member("task_struct", "pid")))
		}})
	}
	runKptrs(t, cases)
}

// TestOracleKptrXchg passes good and bad arguments to bpf_kptr_xchg and uses
// what it returns.
func TestOracleKptrXchg(t *testing.T) {
	var cases []kvCase
	each := func(name string, main kvPart) {
		for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeTracepoint, progs.TypeSyscall} {
			cases = append(cases, kvCase{name: name, typ: typ, main: main, ref: true})
		}
	}
	null := kvEmit(ebpf.Mov64Imm(cR2, 0))
	xchg := kvEmit(ebpf.CallImm(ebpf.HelperKptrXchg))
	drop := kvSeq(kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease))
	back := kvPut(cR0, kvRef, taskRelease)
	for _, s := range []struct {
		name string
		set  kvPart
	}{
		{"its field", kvSlot(kvRef)},
		{"the field of a cgroup", kvSlot(kvCgroup)},
		{"an unreferenced field", kvSlot(kvWeak)},
		{"a number of the value", kvSlot(0)},
		{"the last number of the value", kvSlot(40)},
		{"the middle of the field", kvSlot(12)},
		{"past the value", kvSlot(48)},
		{"before the value", kvSlot(-8)},
		{"a variable offset", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 8), ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Reg(cR1, cR0))},
		{"a variable offset of zero", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 0), ebpf.Mov64Reg(cR1, cR7), ebpf.Add64Reg(cR1, cR0), ebpf.Add64Imm(cR1, 8))},
		{"zero", kvEmit(ebpf.Mov64Imm(cR1, 0))},
		{"a number", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR0))},
		{"the stack", kvEmit(ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8))},
		{"the context", kvEmit(ebpf.Mov64Reg(cR1, cR6))},
		{"the map", kvEmit(ebpf.LdMapFD(cR1, kvArray))},
		{"nothing", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS))},
		{"another array", kvEmit(ebpf.LdMapValue(cR1, kvOther, kvRef))},
		{"a map without kptrs", kvEmit(ebpf.LdMapValue(cR1, kvPlain, kvRef))},
		{"a lookup in the hash", kvSeq(kvLookup(kvHash), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0), ebpf.Add64Imm(cR1, kvRef)))},
		{"a lookup in the hash, not checked", kvSeq(kvLookup(kvHash), kvEmit(ebpf.Mov64Reg(cR1, cR0)))},
		{"the pointer in the field", kvEmit(ebpf.LdxDW(cR1, cR7, kvRef))},
	} {
		each("null into "+s.name+", released", kvSeq(s.set, null, xchg, drop))
		each("null into "+s.name+", put back", kvSeq(s.set, null, xchg, back))
		each("null into "+s.name+", released as a cgroup", kvSeq(s.set, null, xchg, kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(cgroupRelease)))
	}
	taken := kvSeq(kvTake(kvRef), kvOut, kvEmit(ebpf.Mov64Reg(cR8, cR0)))
	for _, s := range []struct {
		name string
		set  kvPart
	}{
		{"one", kvEmit(ebpf.Mov64Imm(cR2, 1))},
		{"a number", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR2, cR0))},
		{"a number that is zero", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.And64Imm(cR0, 0), ebpf.Mov64Reg(cR2, cR0))},
		{"nothing", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS))},
		{"the stack", kvEmit(ebpf.Mov64Reg(cR2, cR10))},
		{"the value", kvEmit(ebpf.Mov64Reg(cR2, cR7))},
		{"the current task", kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR2, cR0))},
		{"the pointer in the field", kvEmit(ebpf.LdxDW(cR2, cR7, kvRef))},
		{"the pointer in the field, checked", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR2, cR7, kvRef))
			e.Jump(ebpf.JeqImm(cR2, 0, 0), "out")
		}},
		{"what it took", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8)))},
		{"what it took, not checked", kvSeq(kvTake(kvRef), kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
		{"what it took, moved", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8), ebpf.Add64Imm(cR2, 8)))},
		{"what it took, moved and back", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8), ebpf.Add64Imm(cR2, 8), ebpf.Add64Imm(cR2, -8)))},
		{"what it took of a cgroup", kvSeq(kvTake(kvCgroup), kvOut, kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
		{"a task from a pid", kvSeq(kvEmit(ebpf.Mov64Imm(cR1, 1)), kvKfunc("bpf_task_from_pid"), kvOut, kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
		{"a task from a pid, not checked", kvSeq(kvEmit(ebpf.Mov64Imm(cR1, 1)), kvKfunc("bpf_task_from_pid"), kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
		{"the current task, acquired", kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR1, cR0)), kvKfunc("bpf_task_acquire"), kvOut, kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
		{"a cpumask", kvSeq(kvKfunc("bpf_cpumask_create"), kvOut, kvEmit(ebpf.Mov64Reg(cR2, cR0)))},
	} {
		each(s.name+" into the field", kvSeq(s.set, kvXchg(kvRef), drop))
		each(s.name+" into the field of a cgroup", kvSeq(s.set, kvXchg(kvCgroup), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(cgroupRelease)))
	}
	pid := func(r ebpf.Register) kvPart {
		return func(e *kvEnv) { e.Emit(ebpf.LdxW(cR1, r, e.member("task_struct", "pid"))) }
	}
	each("the result dropped", kvTake(kvRef))
	each("the result checked and dropped", kvSeq(kvTake(kvRef), kvOut))
	each("the result released unchecked", kvSeq(kvTake(kvRef), kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease)))
	each("the result released twice", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease), kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease)))
	each("the result put back twice", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop, kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("the result used", kvSeq(taken, pid(cR8), kvEmit(ebpf.Mov64Reg(cR0, cR8)), back))
	each("the result used unchecked", kvSeq(kvTake(kvRef), kvEmit(ebpf.Mov64Reg(cR8, cR0)), pid(cR8), kvEmit(ebpf.Mov64Reg(cR0, cR8)), back))
	each("the result used after it was put back", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), kvEmit(ebpf.Mov64Reg(cR9, cR0)), pid(cR8), kvEmit(ebpf.Mov64Reg(cR0, cR9)), drop))
	each("the result kept after it was put back", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), kvEmit(ebpf.StxDW(cR7, cR8, 0)), drop))
	each("the result released after it was put back", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease)))
	each("the result stored in an unreferenced field and put back", kvSeq(taken, kvEmit(ebpf.StxDW(cR7, cR8, kvWeak), ebpf.Mov64Reg(cR0, cR8)), back))
	each("the result acquired", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc("bpf_task_acquire"), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease)))
	each("the result acquired and both released", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR1, cR8)), kvKfunc("bpf_task_acquire"), kvEmit(ebpf.Mov64Reg(cR9, cR0), ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease),
		kvEmit(ebpf.Mov64Reg(cR0, cR9)), drop))
	each("the result written", kvSeq(taken, func(e *kvEnv) { e.Emit(ebpf.StW(cR8, e.member("task_struct", "pid"), 0)) }, kvEmit(ebpf.Mov64Reg(cR0, cR8)), back))
	each("the result on the stack and put back", kvSeq(taken, kvEmit(ebpf.StxDW(cR10, cR8, -16)), kvEmit(ebpf.LdxDW(cR0, cR10, -16)), back))
	each("the result as a number", kvSeq(taken, kvEmit(ebpf.StxDW(cR7, cR8, 0), ebpf.Mov64Reg(cR0, cR8)), back))
	each("a loaded pointer used after an exchange", kvSeq(kvEmit(ebpf.LdxDW(cR9, cR7, kvRef)), kvTake(kvRef), func(e *kvEnv) {
		drop(e)
		e.Jump(ebpf.JeqImm(cR9, 0, 0), "out")
	}, pid(cR9)))
	pick := func(yes, no kvPart) kvPart {
		return func(e *kvEnv) {
			e.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))
			e.Jump(ebpf.JeqImm(cR0, 7, 0), "yes")
			no(e)
			e.Jump(ebpf.JA(0), "join")
			e.Label("yes")
			yes(e)
			e.Label("join")
		}
	}
	zero, one := kvEmit(ebpf.Mov64Imm(cR8, 0)), kvEmit(ebpf.Mov64Imm(cR8, 1))
	intoR8 := kvEmit(ebpf.Mov64Reg(cR8, cR0))
	each("zero or one into the field", kvSeq(pick(one, zero), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("one or zero into the field", kvSeq(pick(zero, one), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("zero or what it took into the field", kvSeq(pick(zero, taken), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("what it took or zero into the field", kvSeq(pick(taken, zero), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("a loaded pointer or what it took into the field", kvSeq(pick(kvSeq(kvEmit(ebpf.LdxDW(cR0, cR7, kvRef)), kvOut, intoR8), taken), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("what it took or a loaded pointer into the field", kvSeq(pick(taken, kvSeq(kvEmit(ebpf.LdxDW(cR0, cR7, kvRef)), kvOut, intoR8)), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	each("a task or a cgroup into the field", kvSeq(pick(taken, kvSeq(kvTake(kvCgroup), kvOut, intoR8)), kvEmit(ebpf.Mov64Reg(cR2, cR8)), kvXchg(kvRef), drop))
	for name, off := range map[string]int16{"zero or one": 0, "one or zero": 1} {
		first, second := zero, one
		if off == 1 {
			first, second = one, zero
		}
		cases = append(cases, kvCase{name: name + " stored", oops: true, main: kvSeq(pick(first, second), kvEmit(ebpf.StxDW(cR7, cR8, kvWeak)))})
	}
	each("a loaded pointer released or used", kvSeq(pick(kvEmit(ebpf.LdxDW(cR8, cR7, kvRef)), kvEmit(ebpf.LdxDW(cR8, cR7, kvWeak))), func(e *kvEnv) {
		e.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
		pid(cR8)(e)
	}))
	each("a task or a cgroup read", kvSeq(pick(kvEmit(ebpf.LdxDW(cR8, cR7, kvWeak)), kvEmit(ebpf.LdxDW(cR8, cR7, kvWeakCgroup))), func(e *kvEnv) {
		e.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
		pid(cR8)(e)
	}))
	each("an exchange of what another took", kvSeq(taken, kvTake(kvCgroup), kvEmit(ebpf.Mov64Reg(cR9, cR0), ebpf.Mov64Reg(cR1, cR8)), kvKfunc(taskRelease),
		kvEmit(ebpf.Mov64Reg(cR0, cR9)), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(cgroupRelease)))
	each("a tail call with what it took", kvSeq(taken, kvEmit(ebpf.Mov64Reg(cR1, cR6), ebpf.LdMapFD(cR2, kvPlain), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall))))
	each("R2 used after an exchange", kvSeq(kvTake(kvRef), kvEmit(ebpf.Mov64Reg(cR3, cR2)), drop))
	for _, inside := range []bool{true, false} {
		lock := kvEmit(ebpf.Mov64Imm(cR0, 0), ebpf.LdMapValue(cR8, kvLocked, 0), ebpf.Mov64Reg(cR1, cR8), ebpf.CallImm(ebpf.HelperSpinLock), ebpf.Mov64Imm(cR0, 0))
		unlock := kvEmit(ebpf.Mov64Reg(cR9, cR0), ebpf.Mov64Reg(cR1, cR8), ebpf.CallImm(ebpf.HelperSpinUnlock), ebpf.Mov64Reg(cR0, cR9))
		take := kvEmit(ebpf.Mov64Reg(cR1, cR8), ebpf.Add64Imm(cR1, kvRef), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(ebpf.HelperKptrXchg))
		name, main := "an exchange beside a lock", kvSeq(lock, unlock, take, drop)
		if inside {
			name, main = "an exchange under a lock", kvSeq(lock, take, unlock, drop)
		}
		cases = append(cases, kvCase{name: name, main: main, ref: true, locked: true})
		cases = append(cases, kvCase{name: name + ", loads", main: kvSeq(lock, kvEmit(ebpf.LdxDW(cR0, cR8, kvRef)), unlock), ref: true, locked: true})
	}
	for name, main := range map[string]kvPart{
		"a load": kvEmit(ebpf.LdxDW(cR1, cR7, kvRef)), "a store of a loaded pointer": kvEmit(ebpf.LdxDW(cR1, cR7, kvRef), ebpf.StxDW(cR7, cR1, kvWeak)),
		"an exchange that leaks": kvTake(kvRef), "an exchange": kvSeq(kvTake(kvRef), drop), "a null into a referenced field": kvEmit(ebpf.StDW(cR7, kvRef, 0)),
		"a read":                 kvSeq(kvEmit(ebpf.LdxDW(cR0, cR7, kvWeak)), kvOut, pid(cR0)),
		"an exchange and a read": kvSeq(taken, pid(cR8)),
		"an exchange and a loop": kvSeq(kvTake(kvRef), func(e *kvEnv) {
			// The kernel must reach the exit: only the null leaves the loop.
			e.Label("again")
			e.Jump(ebpf.JeqImm(cR0, 0, 0), "out")
			e.Emit(ebpf.Mov64Reg(cR2, cR0))
			kvXchg(kvRef)(e)
			e.Jump(ebpf.JA(0), "again")
		}),
	} {
		for _, prop := range []bool{false, true} {
			cases = append(cases, kvCase{name: fmt.Sprintf("%s, proprietary %v", name, prop), main: main, ref: name != "a read", proprietary: prop})
		}
	}
	runKptrs(t, cases)
}

// TestOracleKptrAcquire passes pointers that the program does not own to the
// kfuncs that acquire and release tasks and cgroups.
func TestOracleKptrAcquire(t *testing.T) {
	var cases []kvCase
	const taskAcquire, cgroupAcquire = "bpf_task_acquire", "bpf_cgroup_acquire"
	types := []progs.Type{progs.TypeSchedCLS, progs.TypeTracepoint, progs.TypeSyscall}
	add := func(name string, main, sub kvPart) {
		for _, typ := range types {
			cases = append(cases, kvCase{name: name, typ: typ, main: main, sub: sub, ref: true})
		}
	}
	each := func(name string, main kvPart) { add(name, main, nil) }
	arg := func(r ebpf.Register) kvPart { return kvEmit(ebpf.Mov64Reg(cR1, r)) }
	isNull := func(r ebpf.Register) kvPart {
		return func(e *kvEnv) { e.Jump(ebpf.JeqImm(r, 0, 0), "out") }
	}
	load := func(off int16) kvPart { return kvSeq(kvEmit(ebpf.LdxDW(cR8, cR7, off)), isNull(cR8)) }
	drop := func(kfunc string) kvPart { return kvSeq(kvOut, arg(cR0), kvKfunc(kfunc)) }
	acquire := func(r ebpf.Register) kvPart { return kvSeq(arg(r), kvKfunc(taskAcquire), drop(taskRelease)) }
	member := func(dst, src ebpf.Register, of, name string) kvPart {
		return func(e *kvEnv) { e.Emit(ebpf.LdxDW(dst, src, e.member(of, name))) }
	}
	for _, f := range []struct {
		name string
		off  int16
	}{{"a referenced task", kvRef}, {"a referenced cgroup", kvCgroup}, {"an unreferenced task", kvWeak}, {"an unreferenced cgroup", kvWeakCgroup}} {
		for _, k := range [][2]string{{taskAcquire, taskRelease}, {cgroupAcquire, cgroupRelease}} {
			each(f.name+" to "+k[0], kvSeq(load(f.off), arg(cR8), kvKfunc(k[0]), drop(k[1])))
			each(f.name+" to "+k[0]+", not checked", kvSeq(kvEmit(ebpf.LdxDW(cR8, cR7, f.off)), arg(cR8), kvKfunc(k[0]), drop(k[1])))
			each(f.name+" to "+k[1], kvSeq(load(f.off), arg(cR8), kvKfunc(k[1])))
			each(f.name+" to "+k[1]+", not checked", kvSeq(kvEmit(ebpf.LdxDW(cR1, cR7, f.off)), kvKfunc(k[1])))
		}
	}
	for _, v := range []struct {
		name string
		set  kvPart
	}{
		{"zero", kvEmit(ebpf.Mov64Imm(cR1, 0))}, {"one", kvEmit(ebpf.Mov64Imm(cR1, 1))},
		{"a number", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR0))},
		{"a loaded pointer that is null", func(e *kvEnv) {
			e.Emit(ebpf.LdxDW(cR1, cR7, kvRef))
			e.Jump(ebpf.JneImm(cR1, 0, 0), "out")
		}},
		{"the stack", kvEmit(ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8))},
		{"the value", arg(cR7)}, {"the context", arg(cR6)}, {"nothing", kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS))},
	} {
		each(v.name+" acquired", kvSeq(v.set, kvKfunc(taskAcquire), drop(taskRelease)))
		each(v.name+" released", kvSeq(v.set, kvKfunc(taskRelease)))
	}
	each("an acquire that leaks", kvSeq(load(kvRef), arg(cR8), kvKfunc(taskAcquire)))
	each("the result used unchecked", kvSeq(load(kvRef), arg(cR8), kvKfunc(taskAcquire), arg(cR0), kvKfunc(taskRelease)))
	each("the result acquired unchecked", kvSeq(load(kvRef), arg(cR8), kvKfunc(taskAcquire), kvEmit(ebpf.Mov64Reg(cR9, cR0)), arg(cR0), kvKfunc(taskAcquire), drop(taskRelease)))
	each("the result put into the field", kvSeq(load(kvRef), arg(cR8), kvKfunc(taskAcquire), kvOut, kvPut(cR0, kvRef, taskRelease)))
	each("the loaded pointer acquired twice", kvSeq(load(kvRef), acquire(cR8), acquire(cR8)))
	each("the loaded pointer released after its acquire", kvSeq(load(kvRef), arg(cR8), kvKfunc(taskAcquire), kvOut, arg(cR8), kvKfunc(taskRelease)))
	each("the loaded pointer read after its acquire", kvSeq(load(kvRef), acquire(cR8), func(e *kvEnv) { e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "pid"))) }))
	each("an acquire after an addition", kvSeq(load(kvRef), kvEmit(ebpf.Add64Imm(cR8, 8)), acquire(cR8)))
	each("an acquire after an addition and back", kvSeq(load(kvRef), kvEmit(ebpf.Add64Imm(cR8, 8), ebpf.Add64Imm(cR8, -8)), acquire(cR8)))
	each("an acquire from the stack", kvSeq(load(kvRef), kvEmit(ebpf.StxDW(cR10, cR8, -8), ebpf.LdxDW(cR9, cR10, -8)), acquire(cR9)))
	each("an acquire through an unreferenced field", kvSeq(load(kvRef), kvEmit(ebpf.StxDW(cR7, cR8, kvWeak)), load(kvWeak), acquire(cR8)))
	each("an acquire after a store into an unreferenced field", kvSeq(load(kvRef), kvEmit(ebpf.StxDW(cR7, cR8, kvWeak)), acquire(cR8)))
	each("an acquire after an exchange of the field", kvSeq(kvEmit(ebpf.LdxDW(cR9, cR7, kvRef)), kvTake(kvRef), kvEmit(ebpf.Mov64Reg(cR8, cR0)), isNull(cR8), arg(cR8), kvKfunc(taskRelease), isNull(cR9), acquire(cR9)))
	each("an acquire after a helper", kvSeq(load(kvRef), kvEmit(ebpf.CallImm(ebpf.HelperKtimeGetNS)), acquire(cR8)))
	each("an acquire of the leader of a loaded task", kvSeq(load(kvRef), member(cR9, cR8, "task_struct", "group_leader"), isNull(cR9), acquire(cR9)))
	each("an acquire of the leader of a loaded task, not checked", kvSeq(load(kvRef), member(cR9, cR8, "task_struct", "group_leader"), acquire(cR9)))
	each("an acquire of the real parent of a loaded task", kvSeq(load(kvRef), member(cR9, cR8, "task_struct", "real_parent"), isNull(cR9), acquire(cR9)))
	each("an acquire of the leader of an unreferenced task", kvSeq(load(kvWeak), member(cR9, cR8, "task_struct", "group_leader"), isNull(cR9), acquire(cR9)))
	each("the current task acquired", kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), acquire(cR0)))
	each("the current task acquired as a cgroup", kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), arg(cR0), kvKfunc(cgroupAcquire), drop(cgroupRelease)))
	each("the current task released", kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), arg(cR0), kvKfunc(taskRelease)))
	each("the leader of the current task acquired", kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), member(cR9, cR0, "task_struct", "group_leader"), acquire(cR9)))
	either := func(a, b kvPart) kvPart {
		return func(e *kvEnv) {
			e.Emit(ebpf.CallImm(ebpf.HelperKtimeGetNS))
			e.Jump(ebpf.JeqImm(cR0, 7, 0), "yes")
			b(e)
			e.Jump(ebpf.JA(0), "join")
			e.Label("yes")
			a(e)
			e.Label("join")
		}
	}
	owned := kvSeq(kvTake(kvRef), kvOut, kvEmit(ebpf.Mov64Reg(cR8, cR0)))
	current := kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(cR8, cR0))
	for name, p := range map[string][2]kvPart{
		"a referenced or an unreferenced one": {load(kvRef), load(kvWeak)}, "a task or a cgroup": {load(kvRef), load(kvCgroup)},
		"a loaded or an unchecked one": {load(kvRef), kvEmit(ebpf.LdxDW(cR8, cR7, kvRef))}, "a loaded or an owned one": {load(kvRef), owned},
		"a loaded one or zero": {load(kvRef), kvEmit(ebpf.Mov64Imm(cR8, 0))}, "a loaded one or the current task": {load(kvRef), current},
		"an unreferenced one or the current task": {load(kvWeak), current},
	} {
		each(name+", acquired", kvSeq(either(p[0], p[1]), acquire(cR8)))
		each(name+", acquired, the other way round", kvSeq(either(p[1], p[0]), acquire(cR8)))
	}
	call := func(e *kvEnv) { e.Call("sub") }
	done := kvEmit(ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
	inSub := func(e *kvEnv) {
		e.Emit(ebpf.LdMapValue(cR7, kvArray, 0), ebpf.LdxDW(cR1, cR7, kvRef))
		e.Jump(ebpf.JeqImm(cR1, 0, 0), "subout")
		e.kfunc(taskAcquire)
		e.Jump(ebpf.JeqImm(cR0, 0, 0), "subout")
		e.Emit(ebpf.Mov64Reg(cR1, cR0))
		e.kfunc(taskRelease)
		e.Label("subout")
		done(e)
	}
	argSub := func(e *kvEnv) {
		e.kfunc(taskAcquire)
		e.Jump(ebpf.JeqImm(cR0, 0, 0), "subout")
		e.Emit(ebpf.Mov64Reg(cR1, cR0))
		e.kfunc(taskRelease)
		e.Label("subout")
		done(e)
	}
	add("a function that loads and acquires", call, inSub)
	add("a function that acquires its argument", kvSeq(load(kvRef), arg(cR8), call), argSub)
	add("a function that acquires an unreferenced argument", kvSeq(load(kvWeak), arg(cR8), call), argSub)
	add("a function that acquires an unchecked argument", kvSeq(kvEmit(ebpf.LdxDW(cR1, cR7, kvRef)), call), argSub)
	add("an acquire after a function", kvSeq(load(kvRef), call, acquire(cR8)), done)
	add("an acquire of what a function loads", kvSeq(call, kvOut, acquire(cR0)), kvEmit(ebpf.LdMapValue(cR1, kvArray, 0), ebpf.LdxDW(cR0, cR1, kvRef), ebpf.Exit()))
	lock := kvEmit(ebpf.LdMapValue(cR9, kvLocked, 0), ebpf.Mov64Reg(cR1, cR9), ebpf.CallImm(ebpf.HelperSpinLock))
	unlock := kvEmit(ebpf.Mov64Reg(cR1, cR9), ebpf.CallImm(ebpf.HelperSpinUnlock))
	for name, main := range map[string]kvPart{
		"an acquire after a lock":                     kvSeq(load(kvRef), lock, unlock, acquire(cR8)),
		"an acquire of a pointer loaded under a lock": kvSeq(lock, kvEmit(ebpf.LdxDW(cR8, cR7, kvRef)), unlock, isNull(cR8), acquire(cR8)),
		"an acquire under a lock":                     kvSeq(load(kvRef), lock, arg(cR8), kvKfunc(taskAcquire), kvEmit(ebpf.Mov64Reg(cR8, cR0)), unlock, kvEmit(ebpf.Mov64Reg(cR0, cR8)), drop(taskRelease)),
	} {
		for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeXDP} {
			cases = append(cases, kvCase{name: name, typ: typ, main: main, ref: true, locked: true})
		}
	}
	for _, prop := range []bool{false, true} {
		cases = append(cases, kvCase{name: fmt.Sprintf("an acquire, proprietary %v", prop), main: kvSeq(load(kvRef), acquire(cR8)), ref: true, proprietary: prop})
	}
	begin, end := kvKfunc("bpf_rcu_read_lock"), kvKfunc("bpf_rcu_read_unlock")
	each("an acquire in a read-side section", kvSeq(begin, kvEmit(ebpf.LdxDW(cR8, cR7, kvRef)), func(e *kvEnv) {
		e.Jump(ebpf.JeqImm(cR8, 0, 0), "none")
		e.Emit(ebpf.Mov64Reg(cR1, cR8))
		e.kfunc(taskAcquire)
		e.Emit(ebpf.Mov64Reg(cR8, cR0))
		end(e)
		e.Emit(ebpf.Mov64Reg(cR0, cR8))
		drop(taskRelease)(e)
		e.Jump(ebpf.JA(0), "out")
		e.Label("none")
		end(e)
	}))
	each("an acquire after a read-side section", kvSeq(begin, kvEmit(ebpf.LdxDW(cR8, cR7, kvRef)), end, isNull(cR8), acquire(cR8)))
	each("an acquire of a pointer from before a read-side section", kvSeq(load(kvRef), begin, end, acquire(cR8)))
	for _, m := range []int32{kvHash, kvPerCPU, kvPerCPUHash, kvLRU} {
		each(fmt.Sprintf("an acquire from map %d", m), kvSeq(kvLookup(m), kvOut, kvEmit(ebpf.LdxDW(cR8, cR0, kvRef)), isNull(cR8), acquire(cR8)))
	}
	for _, typ := range []progs.Type{
		progs.TypeSocketFilter, progs.TypeKprobe, progs.TypeSchedACT, progs.TypeXDP, progs.TypePerfEvent,
		progs.TypeCgroupSKB, progs.TypeCgroupSock, progs.TypeLWTIn, progs.TypeLWTXmit, progs.TypeSockOps, progs.TypeSKSKB, progs.TypeCgroupDevice, progs.TypeSKMsg,
		progs.TypeRawTracepoint, progs.TypeCgroupSysctl, progs.TypeRawTracepointWritable, progs.TypeFlowDissector,
	} {
		for name, main := range map[string]kvPart{
			"a loaded task acquired":           kvSeq(load(kvRef), acquire(cR8)),
			"an unreferenced task acquired":    kvSeq(load(kvWeak), acquire(cR8)),
			"a loaded cgroup acquired":         kvSeq(load(kvCgroup), arg(cR8), kvKfunc(cgroupAcquire), drop(cgroupRelease)),
			"a loaded task released":           kvSeq(load(kvRef), arg(cR8), kvKfunc(taskRelease)),
			"the current task acquired":        kvSeq(kvEmit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), acquire(cR0)),
			"a loaded task acquired unchecked": kvSeq(kvEmit(ebpf.LdxDW(cR8, cR7, kvRef)), acquire(cR8)),
		} {
			cases = append(cases, kvCase{name: name, typ: typ, main: main, ref: true})
		}
	}
	runKptrs(t, cases)
}

// TestOracleKptrProgTypes uses the fields in each program type.
func TestOracleKptrProgTypes(t *testing.T) {
	var cases []kvCase
	for _, typ := range []progs.Type{
		progs.TypeSocketFilter, progs.TypeKprobe, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeTracepoint, progs.TypeXDP, progs.TypePerfEvent,
		progs.TypeCgroupSKB, progs.TypeCgroupSock, progs.TypeLWTIn, progs.TypeLWTXmit, progs.TypeSockOps, progs.TypeSKSKB, progs.TypeCgroupDevice, progs.TypeSKMsg,
		progs.TypeRawTracepoint, progs.TypeCgroupSysctl, progs.TypeRawTracepointWritable, progs.TypeFlowDissector, progs.TypeSyscall,
	} {
		cases = append(cases,
			kvCase{name: "the map in the program", typ: typ, main: kvEmit()},
			kvCase{name: "a load", typ: typ, main: kvEmit(ebpf.LdxDW(cR1, cR7, kvWeak))},
			kvCase{name: "a load of the pid", typ: typ, main: func(e *kvEnv) {
				e.Emit(ebpf.LdxDW(cR8, cR7, kvWeak))
				e.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
				e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "pid")))
			}},
			kvCase{name: "a store", typ: typ, main: kvEmit(ebpf.StDW(cR7, kvWeak, 0))},
			kvCase{name: "a load of the referenced field", typ: typ, ref: true, main: func(e *kvEnv) {
				e.Emit(ebpf.LdxDW(cR8, cR7, kvRef))
				e.Jump(ebpf.JeqImm(cR8, 0, 0), "out")
				e.Emit(ebpf.LdxW(cR1, cR8, e.member("task_struct", "pid")))
			}},
			kvCase{name: "an exchange that leaks", typ: typ, main: kvTake(kvRef), ref: true},
			kvCase{name: "an exchange of a null", typ: typ, ref: true, main: func(e *kvEnv) {
				// The program ends only where nothing was taken.
				kvTake(kvRef)(e)
				kvOut(e)
				e.Emit(ebpf.Mov64Reg(cR2, cR0))
				kvXchg(kvRef)(e)
				kvOut(e)
				e.Emit(ebpf.Mov64Reg(cR1, cR0))
				e.kfunc(taskRelease)
			}},
			kvCase{name: "a task from a pid", typ: typ, ref: true, main: kvSeq(kvEmit(ebpf.Mov64Imm(cR1, 1)), kvKfunc("bpf_task_from_pid"), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(taskRelease))},
			kvCase{name: "a cgroup from an id", typ: typ, ref: true, main: kvSeq(kvEmit(ebpf.Mov64Imm(cR1, 1)), kvKfunc("bpf_cgroup_from_id"), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(cgroupRelease))},
			kvCase{name: "a cgroup acquired", typ: typ, ref: true, main: kvSeq(kvTake(kvCgroup), kvOut, kvEmit(ebpf.Mov64Reg(cR8, cR0), ebpf.Mov64Reg(cR1, cR0)), kvKfunc("bpf_cgroup_acquire"),
				kvEmit(ebpf.Mov64Reg(cR9, cR0), ebpf.Mov64Reg(cR1, cR8)), kvKfunc(cgroupRelease), kvEmit(ebpf.Mov64Reg(cR0, cR9)), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc(cgroupRelease))},
			kvCase{name: "a cpumask", typ: typ, ref: true, main: kvSeq(kvKfunc("bpf_cpumask_create"), kvOut, kvEmit(ebpf.Mov64Reg(cR1, cR0)), kvKfunc("bpf_cpumask_release"))},
			kvCase{name: "a task from a pid put into the field", typ: typ, ref: true, main: kvSeq(kvEmit(ebpf.Mov64Imm(cR1, 1)), kvKfunc("bpf_task_from_pid"), kvOut, kvPut(cR0, kvRef, taskRelease))},
		)
	}
	runKptrs(t, cases)
}
