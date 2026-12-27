//go:build linux

package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// traceProbe is a program for the kernel and the verifier to judge.
type traceProbe struct {
	name   string
	typ    progs.Type
	attach progs.AttachType
	target string
	flags  uint32
	insns  []ebpf.Instruction
	maps   []MapSpec
	btf    []byte

	// externs are the kernel functions that the calls and address loads of
	// insns index.
	externs []ebpf.Extern

	// proprietary gives the program a licence that is not GPL-compatible.
	proprietary bool

	// stricter says that the verifier may refuse what the kernel accepts.
	stricter bool

	// knownGap says that the verifier may accept what the kernel refuses,
	// a difference that docs/verifier.md describes.
	knownGap bool
}

// check loads the program and compares the verdicts.
func (c traceProbe) check(t *testing.T, k bpf.KernelVersion, rel string, vmlinux *btf.Spec) {
	t.Helper()
	spec := ProgramSpec{Type: c.typ, AttachType: uint32(c.attach), License: "GPL", Instructions: c.insns, Maps: c.maps, BTF: c.btf, Flags: c.flags}
	if c.proprietary {
		spec.License = "Proprietary"
	}
	if c.target != "" {
		target := c.target
		if c.typ == progs.TypeLSM {
			target = "bpf_lsm_" + target
		}
		if c.attach == progs.AttachTraceIter {
			target = "bpf_iter_" + target
		}
		f := vmlinux.Func(target)
		if f == nil {
			t.Logf("no function %s", target)
			return
		}
		spec.AttachBTFID = f.ID
	}
	if c.externs != nil {
		spec.Instructions = linkFunctions(c.insns, c.externs, vmlinux)
	}
	var models []verifier.MapSpec
	for _, m := range c.maps {
		model := verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags}
		if in := m.Inner; in != nil {
			model.Inner = &verifier.MapSpec{Type: in.Type, KeySize: in.KeySize, ValueSize: in.ValueSize, MaxEntries: in.MaxEntries, Flags: in.Flags}
		}
		models = append(models, model)
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = res.Errno.Error() + " " + tailLog(res.Log, 2)
	}
	opts := []verifier.Option{verifier.WithKernel(k)}
	if vmlinux != nil {
		opts = append(opts, verifier.WithKernelBTF(vmlinux))
	}
	_, err = verifier.Verify(&verifier.Program{Instructions: c.insns, Type: c.typ, AttachType: c.attach, AttachTo: c.target,
		GPL: !c.proprietary, Flags: c.flags, Maps: models, Externs: c.externs}, opts...)
	verdict := "agreed"
	if c.btf != nil && res.BTF != BTFUsed {
		t.Errorf("%s: the kernel did not take the BTF: %s", c.name, res.BTF)
	}
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case accepts && err != nil && c.stricter:
		verdict = "stricter"
	case !accepts && err == nil && c.knownGap:
		verdict = "known gap"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%s: the kernel accepts=%v, the verifier says %v; %s", c.name, accepts, errOrOK(err), why)
	}
	t.Logf("CILH trace %s [%s] accepts=%v, %s: verifier: %v; %s", rel, c.name, accepts, verdict, errOrOK(err), why)
}

// taskBTF returns a blob with int (1) and struct val of 16 bytes (2), the
// value of a map of task storage.
func taskBTF() []byte {
	b := btfBase()
	b.add("val", kernel.BTFStruct, false, 4, 16, b.name("a"), 1, 0, b.name("b"), 1, 32, b.name("c"), 1, 64, b.name("d"), 1, 96)
	return b.bytes()
}

// plainTypes are the program types that load without an attach target, with
// the attach type that the kernel wants for some.
var plainTypes = []struct {
	typ    progs.Type
	attach progs.AttachType
}{
	{progs.TypeSocketFilter, 0}, {progs.TypeKprobe, 0}, {progs.TypeSchedCLS, 0}, {progs.TypeSchedACT, 0}, {progs.TypeTracepoint, 0},
	{progs.TypeXDP, 0}, {progs.TypePerfEvent, 0}, {progs.TypeCgroupSKB, 0}, {progs.TypeCgroupSock, progs.AttachCgroupInetSockCreate},
	{progs.TypeLWTIn, 0}, {progs.TypeLWTXmit, 0}, {progs.TypeSockOps, progs.AttachCgroupSockOps}, {progs.TypeSKSKB, 0}, {progs.TypeCgroupDevice, progs.AttachCgroupDevice},
	{progs.TypeSKMsg, 0}, {progs.TypeRawTracepoint, 0}, {progs.TypeCgroupSockAddr, progs.AttachCgroupInet4Connect},
	{progs.TypeSKReuseport, 0}, {progs.TypeFlowDissector, 0}, {progs.TypeCgroupSysctl, progs.AttachCgroupSysctl},
	{progs.TypeCgroupSockopt, progs.AttachCgroupGetsockopt}, {progs.TypeSKLookup, progs.AttachSKLookup}, {progs.TypeSyscall, 0},
	{progs.TypeLWTOut, 0}, {progs.TypeLWTSeg6Local, 0}, {progs.TypeLircMode2, 0}, {progs.TypeRawTracepointWritable, 0}, {progs.TypeNetfilter, progs.AttachNetfilter},
}

// TestOracleSleepableTypes loads a program of each type as a sleepable one.
func TestOracleSleepableTypes(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("needs Linux 5.10, this is %v", k)
	}
	for _, p := range plainTypes {
		traceProbe{name: p.typ.String() + "; sleepable", typ: p.typ, attach: p.attach, flags: verifier.FlagSleepable,
			insns: []ebpf.Instruction{ebpf.Mov64Imm(cR0, 1), ebpf.Exit()}}.check(t, k, rel, nil)
	}
}

// TestOracleMapHelperTypes loads the helpers that look up and change the
// elements of a map with a map of each type.
func TestOracleMapHelperTypes(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	var vmlinux *btf.Spec
	type list = []ebpf.Instruction
	stack := list{ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.Mov64Reg(cR3, cR10), ebpf.Add64Imm(cR3, -16), ebpf.Mov64Imm(cR4, 0)}
	value2 := list{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.Mov64Imm(cR3, 0)}
	helpers := []struct {
		name string
		id   int32
		args list
	}{
		{"map_lookup_elem", ebpf.HelperMapLookupElem, stack}, {"map_update_elem", ebpf.HelperMapUpdateElem, stack}, {"map_delete_elem", ebpf.HelperMapDeleteElem, stack},
		{"map_push_elem", 87, value2}, {"map_pop_elem", 88, value2}, {"map_peek_elem", 89, value2}, {"map_lookup_percpu_elem", 195, stack},
	}
	for _, m := range []MapSpec{
		{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "array", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "prog_array", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "perf_event_array", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "percpu_hash", Type: maps.TypePerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "percpu_array", Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "stack_trace", Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4},
		{Name: "cgroup_array", Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "lru_hash", Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "lru_percpu", Type: maps.TypeLRUPerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "lpm_trie", Type: maps.TypeLPMTrie, KeySize: 8, ValueSize: 8, MaxEntries: 4, Flags: 1},
		{Name: "devmap", Type: maps.TypeDevMap, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "devmap_hash", Type: maps.TypeDevMapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "cpumap", Type: maps.TypeCPUMap, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "xskmap", Type: maps.TypeXSKMap, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "sockmap", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "sockhash", Type: maps.TypeSockHash, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "reuseport", Type: maps.TypeReusePortSockArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Name: "array_of_maps", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: &MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		{Name: "hash_of_maps", Type: maps.TypeHashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: &MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		{Name: "insn_array", Type: maps.TypeInsnArray, KeySize: 4, ValueSize: 16, MaxEntries: 4},
		{Name: "arena", Type: maps.TypeArena, MaxEntries: 1, Flags: 1 << 10},
		{Name: "queue", Type: maps.TypeQueue, ValueSize: 8, MaxEntries: 4},
		{Name: "stack", Type: maps.TypeStack, ValueSize: 8, MaxEntries: 4},
		{Name: "bloom", Type: maps.TypeBloomFilter, ValueSize: 8, MaxEntries: 4},
		{Name: "ringbuf", Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Name: "user_ringbuf", Type: maps.TypeUserRingBuf, MaxEntries: 4096},
		{Name: "sk_storage", Type: maps.TypeSkStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
		{Name: "inode_storage", Type: maps.TypeInodeStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
		{Name: "task_storage", Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
		{Name: "cgrp_storage", Type: maps.TypeCgrpStorage, KeySize: 4, ValueSize: 16, Flags: 1, BTFKey: 1, BTFValue: 2},
	} {
		var blob []byte
		if m.BTFValue != 0 {
			blob = taskBTF()
		}
		if _, err := LoadEBPF(ProgramSpec{Type: progs.TypeKprobe, License: "GPL", Maps: []MapSpec{m}, BTF: blob, Instructions: list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}}); err != nil {
			t.Logf("no map of type %s: %v", m.Name, err)
			continue
		}
		sockets := m.Type == maps.TypeSockMap || m.Type == maps.TypeSockHash
		for _, p := range plainTypes {
			if typ := p.typ; !sockets && typ != progs.TypeKprobe && typ != progs.TypeSchedCLS && typ != progs.TypeXDP {
				continue
			}
			for _, h := range helpers {
				insns := append(append(list{}, h.args...), ebpf.LdMapFD(cR1, 0), ebpf.CallImm(h.id), ebpf.Mov64Imm(cR0, 1), ebpf.Exit())
				traceProbe{name: p.typ.String() + "; " + h.name + " in " + m.Name, typ: p.typ, attach: p.attach, insns: insns, maps: []MapSpec{m}, btf: blob}.check(t, k, rel, vmlinux)
			}
		}
	}
}
