//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// The oracle tests of this file compare the kptr support of ebpf/maps and of
// the interpreter with the kernel's.
//
//   - TestOracleKptrTags: which type tags a release takes as a kptr, observed
//     by whether bpf_kptr_xchg on a slot with that tag loads. The answer is
//     compared with maps.KptrField.Kind.
//   - TestOracleKptrMapTypes: which map types a release creates with a kptr in
//     the value, compared with maps.New.
//   - TestOracleKptrLayout: alignment, limits and the shapes of values around
//     kptrs.
//   - TestOracleKptrStore: a program stores the current task in a map value
//     with bpf_task_acquire and bpf_kptr_xchg, and later runs and user-space
//     updates and deletes show what the map keeps and releases, step by step
//     against the interpreter. Syscall programs are used because they are
//     the only tracing-like type that BPF_PROG_TEST_RUN runs.
//   - TestOracleTaskFromPID: bpf_task_from_pid for the pid of the test
//     process, for an unknown pid and for pid 0.
//
// The tests need a disposable kernel; the kptr helpers start in Linux 5.19.

// kpSince is the release of bpf_kptr_xchg and of the kptr type tags.
var kpSince = bpf.KernelVersion{Major: 5, Minor: 19}

// needKptr skips unless the kernel is disposable, takes BTF type tags and has
// the kptr helpers, and returns the running release.
func needKptr(t *testing.T) bpf.KernelVersion {
	t.Helper()
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(kpSince) {
		t.Skipf("kptrs need Linux %v, this is %v", kpSince, kv)
	}
	return kv
}

// kpBTF builds the BTF that a program with kptr maps carries: int (1), u64
// (2), struct task_struct (3, only a stand-in: the kernel looks the type up
// by name in its own BTF) and the types that the test adds.
type kpBTF struct {
	b                  *btfBlob
	u32, u64, task     uint32
	ptrs               map[string]uint32
	lockType, timerTyp uint32
}

func newKpBTF() *kpBTF {
	b := btfBase()
	k := &kpBTF{b: b, u32: 1, ptrs: map[string]uint32{}}
	k.u64 = b.add("long long unsigned int", kernel.BTFInt, false, 0, 8, 64)
	k.task = b.add("task_struct", kernel.BTFStruct, false, 1, 8, b.name("pid"), k.u32, 0)
	return k
}

// ptr returns the type of a pointer to struct task_struct behind the type tag
// tag, or a plain pointer for "".
func (k *kpBTF) ptr(tag string) uint32 {
	if id, ok := k.ptrs[tag]; ok {
		return id
	}
	target := k.task
	if tag != "" {
		target = k.b.add(tag, kernel.BTFTypeTag, false, 0, k.task)
	}
	id := k.b.add("", kernel.BTFPtr, false, 0, target)
	k.ptrs[tag] = id
	return id
}

// ptrTo returns the type of a pointer to the type typ, behind the tag.
func (k *kpBTF) ptrTo(tag string, typ uint32) uint32 {
	target := typ
	if tag != "" {
		target = k.b.add(tag, kernel.BTFTypeTag, false, 0, typ)
	}
	return k.b.add("", kernel.BTFPtr, false, 0, target)
}

func (k *kpBTF) lock() uint32 {
	if k.lockType == 0 {
		k.lockType = k.b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, k.b.name("val"), k.u32, 0)
	}
	return k.lockType
}

func (k *kpBTF) timer() uint32 {
	if k.timerTyp == 0 {
		k.timerTyp = k.b.add("bpf_timer", kernel.BTFStruct, false, 2, 16, k.b.name("a"), k.u64, 0, k.b.name("b"), k.u64, 64)
	}
	return k.timerTyp
}

// kpMember is a member of a struct at a bit offset.
type kpMember struct {
	name string
	typ  uint32
	bits uint32
}

// at returns a member at a byte offset.
func at(name string, typ, off uint32) kpMember { return kpMember{name, typ, off * 8} }

// structure adds a struct of size bytes.
func (k *kpBTF) structure(name string, size uint32, ms ...kpMember) uint32 {
	var extra []uint32
	for _, m := range ms {
		extra = append(extra, k.b.name(m.name), m.typ, m.bits)
	}
	return k.b.add(name, kernel.BTFStruct, false, uint32(len(ms)), size, extra...)
}

// kpTrivial is a program that returns 0.
var kpTrivial = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}

// kpCreate asks the kernel to create a map of the spec with the BTF of k and
// the value type val. It reports whether the kernel took the map with its BTF
// types (kptrs and all), and skips when the kernel does not take the BTF
// blob at all or does not know the map type.
func kpCreate(t *testing.T, k *kpBTF, spec MapSpec, val uint32) bool {
	t.Helper()
	taken, skip := kpTry(t, k, spec, val)
	if skip != "" {
		t.Skip(skip)
	}
	return taken
}

// kpTry is kpCreate that returns the reason to skip instead of skipping.
func kpTry(t *testing.T, k *kpBTF, spec MapSpec, val uint32) (taken bool, skip string) {
	t.Helper()
	spec.BTFKey, spec.BTFValue = k.u32, val
	p, res, err := LoadProgram(ProgramSpec{Type: ProgSocketFilter, Instructions: kpTrivial, BTF: k.b.bytes(), Maps: []MapSpec{spec}})
	if p != nil {
		_ = p.Close()
	}
	var me *MapError
	switch {
	case errors.As(err, &me):
		return false, fmt.Sprintf("the kernel cannot create a %v map at all: %v", spec.Type, me.Errno)
	case err != nil:
		t.Fatal(err)
	case res.BTF != BTFUsed:
		return false, fmt.Sprintf("the kernel refuses the BTF blob (%v)", res.BTFErrno)
	}
	return len(res.MapBTFDropped) == 0, ""
}

// kpReferencedTag returns the tag that the release v takes as a referenced
// kptr, by the table under test.
func kpReferencedTag(t *testing.T, v bpf.KernelVersion) string {
	t.Helper()
	for _, tag := range []string{maps.TagKptr, maps.TagKptrRef} {
		if k, ok := (maps.KptrField{Tag: tag}).Kind(v); ok && k == maps.KptrReferenced {
			return tag
		}
	}
	t.Fatalf("no tag is a referenced kptr in %v", v)
	return ""
}

// kpProbeLoad is a program that reads or writes the slot at offset 8 of key 0
// of map 0, as the verifier sees it by the tag of the slot.
func kpProbeLoad() []ebpf.Instruction {
	var a ebpf.Assembler
	kpLookupTC(&a)
	a.Emit(ebpf.LdxDW(ebpf.R1, ebpf.R6, 8))
	a.Jump(ebpf.JeqImm(ebpf.R1, 0, 0), "out")
	a.Emit(ebpf.LdxW(ebpf.R2, ebpf.R1, 0))
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return kpAssemble(&a)
}

func kpProbeStore() []ebpf.Instruction {
	var a ebpf.Assembler
	kpLookupTC(&a)
	a.Emit(ebpf.StDW(ebpf.R6, 8, 0))
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return kpAssemble(&a)
}

// kpLookupTC looks up key 0 of map 0 into r6 and jumps to out on a miss.
func kpLookupTC(a *ebpf.Assembler) {
	a.Emit(
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
	)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0))
}

func kpAssemble(a *ebpf.Assembler) []ebpf.Instruction {
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

// kpProbeRelease is the third probe: a sleepable syscall program that
// exchanges NULL into the slot and releases what it got with bpf_task_release,
// which loads only for a referenced slot. It reports whether it loaded and
// whether the probe could be tried at all: the kernel must have the task
// kfuncs (Linux 6.2; on 6.1 only bpf_testmod has acquire and release kfuncs,
// which a program calls through a module BTF fd_array that this loader does
// not pass) and must load a control program that calls them.
func kpProbeRelease(t *testing.T, k *kpBTF, val uint32) (loaded, usable bool, why string) {
	t.Helper()
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 14}) {
		return false, false, "no syscall programs"
	}
	vmlinux := kernelBTF(t)
	ids := map[string]int32{}
	for _, name := range []string{"bpf_task_release", "bpf_task_from_pid"} {
		f := vmlinux.Func(name)
		if f == nil {
			if _, err := os.Stat("/sys/module/bpf_testmod"); err == nil {
				return false, false, "vmlinux has no task kfuncs; bpf_testmod is loaded, but its kfuncs need a module BTF fd_array that the loader cannot pass"
			}
			return false, false, "vmlinux has no task kfuncs and bpf_testmod is not loaded"
		}
		ids[name] = int32(f.ID) //nolint:gosec // a BTF id
	}
	call := func(name string) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: ids[name]}
	}
	control := kpRoutines{{"control", kpFromPID(1)}}
	res, err := LoadEBPF(ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable, Instructions: control.kernelProgram(call)})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Loaded {
		return false, false, "the kernel does not let a syscall program call the task kfuncs: " + lastLogLine(res.Log)
	}
	var a ebpf.Assembler
	kpLookupTC(&a)
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, 8), ebpf.Mov64Imm(ebpf.R2, 0), ebpf.CallImm(ebpf.HelperKptrXchg))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_release"))
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	res, err = LoadEBPF(ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable, Instructions: kpAssemble(&a), BTF: k.b.bytes(),
		Maps: []MapSpec{{Name: "kp", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, BTFKey: k.u32, BTFValue: val}}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Loaded, true, ""
}

// TestOracleKptrTags classifies the slot behind each tag by two programs that
// need no reference: one loads the pointer in the slot and reads through it,
// which the verifier allows only for a kptr (a plain pointer is a scalar, and
// "invalid mem access 'scalar'"), and one stores 0 into the slot, which it
// refuses for a referenced kptr ("store to referenced kptr disallowed") and
// allows for an unreferenced one. The result is unknown (a plain pointer),
// unreferenced or referenced (a per-CPU kptr counts as referenced), and must be
// what KptrField.Kind says for the release. Both verifier logs are printed.
func TestOracleKptrTags(t *testing.T) {
	kv := needKptr(t)
	for _, tag := range []string{"", maps.TagKptr, maps.TagKptrRef, maps.TagKptrUntrusted, maps.TagPercpuKptr, "rcu"} {
		name := tag
		if name == "" {
			name = "plain"
		}
		t.Run(name, func(t *testing.T) {
			k := newKpBTF()
			val := k.structure("val", 16, at("pad", k.u64, 0), at("p", k.ptr(tag), 8))
			load := func(insns []ebpf.Instruction) Result {
				res, err := LoadEBPF(ProgramSpec{Type: ProgSchedCLS, Instructions: insns, BTF: k.b.bytes(),
					Maps: []MapSpec{{Name: "kp", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, BTFKey: k.u32, BTFValue: val}}})
				if err != nil {
					t.Fatal(err)
				}
				if res.BTF != BTFUsed {
					t.Skipf("the kernel refuses the BTF blob (%v): %s", res.BTFErrno, res.BTFLog)
				}
				return res
			}
			rl, rs := load(kpProbeLoad()), load(kpProbeStore())
			relLoaded, relKnown, relWhy := kpProbeRelease(t, k, val)
			known := rl.Loaded || !strings.Contains(rl.Log, "'scalar'")
			observed := "unknown"
			switch {
			case !known:
			case strings.Contains(rs.Log, "referenced kptr"):
				observed = "referenced"
			case rs.Loaded:
				observed = "unreferenced"
			default:
				observed = "unclear"
			}
			if relKnown && tag != maps.TagPercpuKptr && relLoaded && (observed == "unknown" || observed == "unclear") {
				observed = "referenced"
			}
			expected := "unknown"
			if kind, ok := (maps.KptrField{Tag: tag}).Kind(kv); ok {
				expected = "referenced"
				if kind == maps.KptrUnreferenced {
					expected = "unreferenced"
				}
			}
			t.Logf("kernel %s: load probe loaded %v, store probe loaded %v, map BTF dropped %v/%v: observed %s, Kind(%v) says %s",
				rl.Release, rl.Loaded, rs.Loaded, rl.MapBTFDropped, rs.MapBTFDropped, observed, kv, expected)
			if observed == "unknown" && expected == "referenced" && !relKnown {
				t.Skipf("tag %q: the load and store probes cannot tell a referenced slot on %v, and the exchange probe is not available: %s", tag, kv, relWhy)
			}
			if observed != expected {
				t.Errorf("tag %q: observed %s, KptrField.Kind says %s\nload probe log:\n%s\nstore probe log:\n%s", tag, observed, expected, rl.Log, rs.Log)
			}
		})
	}
}

// kpMapType is a map type that TestOracleKptrMapTypes creates.
type kpMapType struct {
	name string
	spec MapSpec
}

func kpMapTypes() []kpMapType {
	return []kpMapType{
		{"array", MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}},
		{"percpu array", MapSpec{Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}},
		{"hash", MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 16, MaxEntries: 4}},
		{"percpu hash", MapSpec{Type: maps.TypePerCPUHash, KeySize: 4, ValueSize: 16, MaxEntries: 4}},
		{"lru hash", MapSpec{Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 16, MaxEntries: 4}},
		{"lru percpu hash", MapSpec{Type: maps.TypeLRUPerCPUHash, KeySize: 4, ValueSize: 16, MaxEntries: 4}},
		{"task storage", MapSpec{Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: 1}},
		{"sk storage", MapSpec{Type: maps.TypeSkStorage, KeySize: 4, ValueSize: 16, Flags: 1}},
		{"inode storage", MapSpec{Type: maps.TypeInodeStorage, KeySize: 4, ValueSize: 16, Flags: 1}},
		{"cgrp storage", MapSpec{Type: maps.TypeCgrpStorage, KeySize: 4, ValueSize: 16, Flags: 1}},
		{"lpm trie", MapSpec{Type: maps.TypeLPMTrie, KeySize: 8, ValueSize: 16, MaxEntries: 4, Flags: 1}},
		{"queue", MapSpec{Type: maps.TypeQueue, ValueSize: 16, MaxEntries: 4}},
		{"stack", MapSpec{Type: maps.TypeStack, ValueSize: 16, MaxEntries: 4}},
		{"bloom filter", MapSpec{Type: maps.TypeBloomFilter, ValueSize: 16, MaxEntries: 4}},
		{"prog array", MapSpec{Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	}
}

// TestOracleKptrMapTypes creates a map of each type with a value that holds a
// referenced kptr and compares the verdict with maps.New. A release may take
// fewer types than New (the per-CPU maps and the local storages came after
// 5.19; the test logs it as a divergence), but never one that New refuses.
func TestOracleKptrMapTypes(t *testing.T) {
	kv := needKptr(t)
	tag := kpReferencedTag(t, kv)
	for _, mt := range kpMapTypes() {
		t.Run(mt.name, func(t *testing.T) {
			k := newKpBTF()
			val := k.structure("val", 16, at("pad", k.u64, 0), at("p", k.ptr(tag), 8))
			kernelTakes := kpCreate(t, k, mt.spec, val)
			s := maps.Spec{Type: mt.spec.Type, KeySize: mt.spec.KeySize, ValueSize: mt.spec.ValueSize, MaxEntries: mt.spec.MaxEntries, Flags: mt.spec.Flags, CPUs: 1,
				Kptrs: []maps.KptrField{{Offset: 8, Tag: tag, Name: "task_struct"}}}
			_, err := maps.New(s)
			switch {
			case errors.Is(err, maps.ErrUnsupportedType):
				t.Logf("kernel %v: takes kptrs = %v; maps.New has no %v map", kv, kernelTakes, mt.spec.Type)
				return
			case err != nil && !errors.Is(err, maps.ErrNotSupported):
				t.Fatalf("maps.New: %v", err)
			}
			ours := err == nil
			t.Logf("kernel %v: takes kptrs = %v, maps.New takes them = %v", kv, kernelTakes, ours)
			if kernelTakes && !ours {
				t.Errorf("the kernel creates a %v map with a kptr, maps.New refuses it: %v", mt.spec.Type, err)
			}
			if !kernelTakes && ours {
				// Releases differ: the local storages and the per-CPU
				// maps came after 5.19. Log which release is at fault.
				t.Logf("DIVERGENCE: maps.New accepts a %v map with a kptr that %v refuses (newer releases take it)", mt.spec.Type, kv)
			}
		})
	}
}

// TestOracleKptrLayout creates maps whose values hold kptrs in shapes around
// the rules: alignment, the number of fields, a nesting, a pointee that is
// no struct, and a kptr next to a spin lock or a timer.
func TestOracleKptrLayout(t *testing.T) {
	kv := needKptr(t)
	tag := kpReferencedTag(t, kv)
	array := func(size uint32) MapSpec {
		return MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: size, MaxEntries: 1}
	}
	check := func(t *testing.T, name string, kernelTakes bool, s maps.Spec) {
		t.Helper()
		s.Type, s.KeySize, s.MaxEntries = maps.TypeArray, 4, 1
		_, err := maps.New(s)
		t.Logf("%s: kernel %v takes it = %v, maps.New error = %v", name, kv, kernelTakes, err)
		if kernelTakes != (err == nil) {
			t.Errorf("%s: the kernel takes it = %v, maps.New says %v", name, kernelTakes, err)
		}
	}
	t.Run("aligned", func(t *testing.T) {
		k := newKpBTF()
		val := k.structure("val", 24, at("a", k.u64, 0), at("p", k.ptr(tag), 8), at("q", k.ptr(tag), 16))
		got := kpCreate(t, k, array(24), val)
		if !got {
			t.Error("the kernel refuses two aligned kptrs")
		}
		check(t, "aligned", got, maps.Spec{ValueSize: 24, Kptrs: []maps.KptrField{{Offset: 8, Tag: tag}, {Offset: 16, Tag: tag}}})
	})
	t.Run("unaligned", func(t *testing.T) {
		k := newKpBTF()
		val := k.structure("val", 16, kpMember{"a", k.u32, 0}, kpMember{"p", k.ptr(tag), 32}, kpMember{"pad", k.u32, 96})
		// Observed: 6.1 and 6.6 take the BTF and the map, 6.12 to 7.3 refuse
		// the BTF blob for the misaligned pointer member. Either way the
		// slot cannot be a kptr, and maps.New refuses it.
		got, skip := kpTry(t, k, array(16), val)
		t.Logf("kernel %v: a pointer member at offset 4: taken = %v %s (maps.New refuses a kptr there)", kv, got, skip)
		if _, err := maps.New(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, Kptrs: []maps.KptrField{{Offset: 4, Tag: tag}}}); !errors.Is(err, maps.ErrInvalidSpec) {
			t.Errorf("maps.New of a kptr at offset 4: %v", err)
		}
	})
	t.Run("spin lock", func(t *testing.T) {
		k := newKpBTF()
		val := k.structure("val", 16, at("l", k.lock(), 0), at("p", k.ptr(tag), 8))
		got := kpCreate(t, k, array(16), val)
		check(t, "kptr after a spin lock", got, maps.Spec{ValueSize: 16, HasSpinLock: true, SpinLockOff: 0, Kptrs: []maps.KptrField{{Offset: 8, Tag: tag}}})
	})
	t.Run("timer", func(t *testing.T) {
		k := newKpBTF()
		val := k.structure("val", 24, at("t", k.timer(), 0), at("p", k.ptr(tag), 16))
		got := kpCreate(t, k, array(24), val)
		check(t, "kptr after a timer", got, maps.Spec{ValueSize: 24, HasTimer: true, TimerOff: 0, Kptrs: []maps.KptrField{{Offset: 16, Tag: tag}}})
	})
	t.Run("not a struct", func(t *testing.T) {
		k := newKpBTF()
		val := k.structure("val", 16, at("a", k.u64, 0), at("p", k.ptrTo(tag, k.u64), 8))
		// Observed on 6.1 to 7.3: the kernel creates the map. The loader
		// skips the member, and so does maps.New by never being told of it.
		t.Logf("kernel %v: a kptr tag on a pointer to a u64: map taken = %v", kv, kpCreate(t, k, array(16), val))
	})
	t.Run("nested", func(t *testing.T) {
		k := newKpBTF()
		inner := k.structure("inner", 8, at("p", k.ptr(tag), 0))
		val := k.structure("val", 16, at("a", k.u64, 0), at("in", inner, 8))
		got := kpCreate(t, k, array(16), val)
		// The loader finds the slot of a nested struct; the kernel may not.
		t.Logf("kernel %v: a kptr in a nested struct is taken = %v (the loader finds it)", kv, got)
		if !got {
			t.Logf("DIVERGENCE: %v refuses a kptr in a nested struct that the loader finds", kv)
		}
	})
	t.Run("field limit", func(t *testing.T) {
		for _, n := range []uint32{8, 10, 11, 12, 16} {
			k := newKpBTF()
			ms := make([]kpMember, n)
			for i := range ms {
				ms[i] = at("p"+string(rune('a'+i)), k.ptr(tag), 8*uint32(i))
			}
			val := k.structure("val", 8*n, ms...)
			got, skip := kpTry(t, k, array(8*n), val)
			t.Logf("kernel %v: %d kptrs in one value: taken = %v %s (maps.New has no limit)", kv, n, got, skip)
		}
	})
}

// kpTaskAddr is the address of the current task in the interpreter's model.
const kpTaskAddr = 0xffff888000300000

// kpKfuncs are the kfuncs that the programs call, in the order of the externs
// that the interpreter gets.
var kpKfuncs = []string{"bpf_task_acquire", "bpf_task_release", "bpf_task_from_pid"}

// kpSlot is the offset of the kptr in the value of TestOracleKptrStore.
const kpSlot = 8

// kpRoutine emits a routine of a program: every path ends in EXIT, and the
// labels start with pfx. call emits the call of a kfunc, which takes its
// argument in r1 and leaves the result in r0.
type kpRoutine func(a *ebpf.Assembler, pfx string, call func(string) ebpf.Instruction)

// kpLookup emits the lookup of key 0 in map 0 into r6, and returns 100 when
// the key is missing.
func kpLookup(a *ebpf.Assembler, pfx string) {
	a.Emit(
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
	)
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"found")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 100), ebpf.Exit())
	a.Label(pfx + "found")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0))
}

// kpStash acquires the current task, exchanges it into the slot and releases
// what the slot held. It returns 0 when the slot was empty, 1 when it was not.
func kpStash(a *ebpf.Assembler, pfx string, call func(string) ebpf.Instruction) {
	kpLookup(a, pfx)
	a.Emit(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_acquire"))
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"have")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 101), ebpf.Exit())
	a.Label(pfx + "have")
	a.Emit(
		ebpf.Mov64Reg(ebpf.R2, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.Add64Imm(ebpf.R1, kpSlot),
		ebpf.CallImm(ebpf.HelperKptrXchg),
	)
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"old")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label(pfx + "old")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_release"), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
}

// kpTake exchanges NULL into the slot. It returns 0 when the slot was empty;
// otherwise it releases what it got and returns 1. kpTakePut exchanges what
// it got into the slot again instead, and returns 1 when that exchange gave
// NULL and 3 when it did not.
func kpTake(a *ebpf.Assembler, pfx string, call func(string) ebpf.Instruction) {
	kpLookup(a, pfx)
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, kpSlot), ebpf.Mov64Imm(ebpf.R2, 0), ebpf.CallImm(ebpf.HelperKptrXchg))
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"got")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label(pfx + "got")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_release"), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
}

func kpTakePut(a *ebpf.Assembler, pfx string, call func(string) ebpf.Instruction) {
	kpLookup(a, pfx)
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, kpSlot), ebpf.Mov64Imm(ebpf.R2, 0), ebpf.CallImm(ebpf.HelperKptrXchg))
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"got")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label(pfx + "got")
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R0), ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, kpSlot), ebpf.CallImm(ebpf.HelperKptrXchg))
	a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"second")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
	a.Label(pfx + "second")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_release"), ebpf.Mov64Imm(ebpf.R0, 3), ebpf.Exit())
}

// kpFromPID returns the routine that calls bpf_task_from_pid(pid), releases
// the task and returns 1, or returns 0 for NULL.
func kpFromPID(pid int32) kpRoutine {
	return func(a *ebpf.Assembler, pfx string, call func(string) ebpf.Instruction) {
		a.Emit(ebpf.Mov64Imm(ebpf.R1, pid), call("bpf_task_from_pid"))
		a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), pfx+"got")
		a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
		a.Label(pfx + "got")
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), call("bpf_task_release"), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
	}
}

// kpRoutines are the routines, by name and in selector order.
type kpRoutines []struct {
	name string
	fn   kpRoutine
}

// kernelProgram folds the routines into one program: r9 is the first word of
// the context, the selector, and routine i runs when it is i.
func (rs kpRoutines) kernelProgram(call func(string) ebpf.Instruction) []ebpf.Instruction {
	var a ebpf.Assembler
	a.Emit(ebpf.LdxW(ebpf.R9, ebpf.R1, 0))
	for i, r := range rs {
		next := "next" + string(rune('a'+i))
		a.Jump(ebpf.JneImm(ebpf.R9, int32(i), 0), next) //nolint:gosec // small
		r.fn(&a, string(rune('a'+i))+"_", call)
		a.Label(next)
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 99), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	return insns
}

// vm returns the interpreter's program of routine i.
func (rs kpRoutines) vm(t *testing.T, i int, kv bpf.KernelVersion, m maps.Map) *ebpf.VM {
	t.Helper()
	externs := make([]ebpf.Extern, len(kpKfuncs))
	idx := map[string]int32{}
	for j, name := range kpKfuncs {
		externs[j] = ebpf.Extern{Name: name, Kind: ebpf.ExternKfunc}
		idx[name] = int32(j) //nolint:gosec // small
	}
	var a ebpf.Assembler
	rs[i].fn(&a, "", func(name string) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: idx[name]}
	})
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	opts := []ebpf.Option{ebpf.WithExterns(externs), ebpf.WithKernel(kv)}
	if m != nil {
		opts = append(opts, ebpf.WithMaps(m))
	}
	vm, err := ebpf.New(insns, opts...)
	if err != nil {
		t.Fatalf("interpreter: %s: %v", rs[i].name, err)
	}
	return vm
}

// needSyscallProg skips unless sleepable syscall programs load, and returns
// the kfunc ids of vmlinux for the kfuncs the test calls.
func needKfuncs(t *testing.T, names ...string) map[string]int32 {
	t.Helper()
	kv := needKptr(t)
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 14}) {
		t.Skip("syscall programs need Linux 5.14")
	}
	vmlinux := kernelBTF(t)
	ids := map[string]int32{}
	for _, name := range names {
		f := vmlinux.Func(name)
		if f == nil {
			t.Skipf("the kernel's BTF has no kfunc %s", name)
		}
		ids[name] = int32(f.ID) //nolint:gosec // a BTF id
	}
	return ids
}

// kpLoad loads the folded program as a sleepable syscall program, with the
// map of spec when it has one, and skips when the kernel refuses it.
func kpLoad(t *testing.T, rs kpRoutines, ids map[string]int32, spec *MapSpec, blob *kpBTF) *Program {
	t.Helper()
	call := func(name string) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: ids[name]}
	}
	ps := ProgramSpec{Type: ProgSyscall, Flags: bpfFSleepable, Instructions: rs.kernelProgram(call)}
	if spec != nil {
		ps.BTF, ps.Maps = blob.b.bytes(), []MapSpec{*spec}
	}
	p, res, err := LoadProgram(ps)
	if err != nil {
		var me *MapError
		if errors.As(err, &me) {
			t.Skipf("the kernel cannot create the map: %v", me.Errno)
		}
		t.Fatal(err)
	}
	if spec != nil && res.BTF != BTFUsed {
		t.Skipf("the kernel refuses the BTF blob (%v)", res.BTFErrno)
	}
	if p == nil {
		t.Skipf("the kernel does not load the program (%v): %s", res.Errno, res.Log)
	}
	if spec != nil && len(res.MapBTFDropped) != 0 {
		_ = p.Close()
		t.Skip("the kernel did not take the kptr value for this map type")
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// kpRun test-runs routine sel in the kernel.
func kpRun(t *testing.T, p *Program, sel uint32) uint32 {
	t.Helper()
	ret, err := p.TestRunWith(TestRunOptions{Ctx: binary.NativeEndian.AppendUint32(make([]byte, 0, 8), sel)})
	if err != nil {
		t.Fatalf("BPF_PROG_TEST_RUN: %v", err)
	}
	return ret
}

// TestOracleKptrStore follows the current task through a map value, step by
// step in the kernel and in the interpreter, on an array, a hash and an LRU
// hash. The routines return what the exchanges gave: NULL or a reference. A
// user-space lookup must show the slot zeroed; a user-space update and a
// delete must release what the slot held, which the next exchange shows as
// NULL. The array update that the kernel does through bpf_obj_free_fields is
// the unverified part: if it keeps the reference, step "update" says so.
func TestOracleKptrStore(t *testing.T) {
	ids := needKfuncs(t, "bpf_task_acquire", "bpf_task_release")
	rs := kpRoutines{{"stash", kpStash}, {"take", kpTake}, {"takeput", kpTakePut}}
	const (
		stash = iota
		take
		takePut
	)
	types := []struct {
		name string
		spec MapSpec
	}{
		{"array", MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 24, MaxEntries: 2}},
		{"hash", MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 24, MaxEntries: 4}},
		{"lru hash", MapSpec{Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 24, MaxEntries: 4}},
	}
	for _, mt := range types {
		t.Run(mt.name, func(t *testing.T) {
			kv, _ := RunningKernel()
			tag := kpReferencedTag(t, kv)
			k := newKpBTF()
			val := k.structure("val", 24, at("a", k.u64, 0), at("p", k.ptr(tag), kpSlot), at("b", k.u64, 16))
			spec := mt.spec
			spec.Name, spec.BTFKey, spec.BTFValue = "kptr", k.u32, val
			kp := kpLoad(t, rs, ids, &spec, k)
			krn := &kmap{fd: kp.maps[0], keySize: spec.KeySize, valueSize: spec.ValueSize}
			ours, err := maps.New(maps.Spec{Type: spec.Type, KeySize: spec.KeySize, ValueSize: spec.ValueSize, MaxEntries: spec.MaxEntries, CPUs: 1,
				Kptrs: []maps.KptrField{{Offset: kpSlot, Tag: tag, Name: "task_struct"}}})
			if err != nil {
				t.Fatalf("maps.New: %v", err)
			}
			task := &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid()), Addr: kpTaskAddr} //nolint:gosec // a pid
			env := &ctx.Env{Task: task}
			vms := make([]*ebpf.VM, len(rs))
			for i := range rs {
				vms[i] = rs.vm(t, i, kv, ours)
			}
			key := make([]byte, 4)
			value := func(a, slot, b uint64) []byte {
				v := binary.NativeEndian.AppendUint64(nil, a)
				v = binary.NativeEndian.AppendUint64(v, slot)
				return binary.NativeEndian.AppendUint64(v, b)
			}
			update := func(label string, v []byte, flags uint64) {
				t.Helper()
				kerr := krn.update(key, v, flags)
				oerr := maps.Errno(ours.Update(key, v, flags))
				if int(kerr) != int(oerr) {
					t.Errorf("%s: update: kernel %v, ours %v", label, kerr, syscallErrno(oerr))
				}
			}
			run := func(label string, sel int, want uint32, wantRefs int64) {
				t.Helper()
				kret := kpRun(t, kp, uint32(sel)) //nolint:gosec // small
				oret, err := vms[sel].RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
				if err != nil {
					t.Fatalf("%s: interpreter: %v", label, err)
				}
				t.Logf("%s: %s returns %d in the kernel, %d here", label, rs[sel].name, kret, uint32(oret))
				switch {
				case kret == uint32(oret):
				case kv.AtLeast(bpf.KernelVersion{Major: 7, Minor: 1}) && strings.HasPrefix(label, "take after"):
					// Observed on 7.1 to 7.3: an array update, a hash
					// update with BPF_EXIST and a delete leave the
					// reference in the map. 6.12 to 7.0 release it, as
					// the interpreter does.
					t.Logf("DIVERGENCE %s: %v keeps the reference that the interpreter releases", label, kv)
				default:
					t.Errorf("%s: %s returns %d in the kernel, %d in the interpreter", label, rs[sel].name, kret, uint32(oret))
				}
				if uint32(oret) != want {
					t.Errorf("%s: the interpreter returns %d, want %d", label, uint32(oret), want)
				}
				if got := task.Refs(); got != wantRefs {
					t.Errorf("%s: the task has %d references in the interpreter, want %d", label, got, wantRefs)
				}
			}
			// drain waits for the kernel to release the reference of a
			// replaced or deleted element, which Linux 7.1 and later may
			// do after an RCU grace period. takePut does not consume what
			// it finds, so polling it is safe; the wait is logged.
			drain := func(label string) {
				t.Helper()
				if !kv.AtLeast(bpf.KernelVersion{Major: 7, Minor: 1}) {
					return
				}
				start := time.Now()
				for {
					if kpRun(t, kp, takePut) == 0 {
						t.Logf("%s: the kernel's slot was empty %v after the step", label, time.Since(start))
						return
					}
					if time.Since(start) > 2*time.Second {
						t.Logf("DIVERGENCE %s: the kernel still holds the reference after 2s", label)
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			state := func(label string) {
				t.Helper()
				kv, errno := krn.lookup(key, int(spec.ValueSize))
				if errno != 0 {
					t.Fatalf("%s: kernel lookup: %v", label, errno)
				}
				ov, err := maps.LookupElem(ours, key, 0)
				if err != nil {
					t.Fatalf("%s: lookup: %v", label, err)
				}
				t.Logf("%s: user-space lookup: kernel %x, ours %x", label, kv, ov)
				if !bytes.Equal(kv, ov) {
					t.Errorf("%s: user-space lookup: kernel %x, ours %x", label, kv, ov)
				}
				if !bytes.Equal(kv[kpSlot:kpSlot+8], make([]byte, 8)) {
					t.Errorf("%s: the kernel shows the slot %x to user space, want zeroes", label, kv[kpSlot:kpSlot+8])
				}
			}
			if spec.Type != maps.TypeArray {
				update("create", value(0x11, 0, 0x22), maps.UpdateNoExist)
			}
			run("stash", stash, 0, 1)
			state("after stash")
			run("stash again", stash, 1, 1)
			run("take and put back", takePut, 1, 1)
			run("take", take, 1, 0)
			run("take from the empty slot", take, 0, 0)

			run("stash before the update", stash, 0, 1)
			update("update", value(0xaa, 0xdead, 0xbb), maps.UpdateAny)
			state("after update")
			drain("after the update")
			run("take after the update", take, 0, 0)

			run("stash before the exist update", stash, 0, 1)
			update("exist update", value(0xcc, 0, 0xdd), maps.UpdateExist)
			drain("after the exist update")
			run("take after the exist update", take, 0, 0)

			run("stash before the delete", stash, 0, 1)
			kerr, oerr := krn.delete(key), maps.Errno(ours.Delete(key))
			t.Logf("delete: kernel %v, ours %v", kerr, syscallErrno(oerr))
			if int(kerr) != int(oerr) {
				t.Errorf("delete: kernel %v, ours %v", kerr, syscallErrno(oerr))
			}
			if spec.Type != maps.TypeArray {
				update("create again", value(0x33, 0, 0x44), maps.UpdateNoExist)
				drain("after the delete")
				run("take after the delete", take, 0, 0)
			} else {
				run("take after the refused delete", take, 1, 0)
			}
		})
	}
}

// TestOracleTaskFromPID calls bpf_task_from_pid for the test process, for a
// pid that does not exist and for 0 and -1, in the kernel and in the
// interpreter, which has the test process as its current task.
func TestOracleTaskFromPID(t *testing.T) {
	ids := needKfuncs(t, "bpf_task_from_pid", "bpf_task_release")
	pid := int32(os.Getpid()) //nolint:gosec // a pid
	rs := kpRoutines{
		{"own pid", kpFromPID(pid)},
		{"unknown pid", kpFromPID(0x3ffffff0)},
		{"pid 0", kpFromPID(0)},
		{"pid -1", kpFromPID(-1)},
	}
	kp := kpLoad(t, rs, ids, nil, nil)
	kv, _ := RunningKernel()
	task := &ctx.Task{PID: uint32(pid), TGID: uint32(pid), Addr: kpTaskAddr}
	env := &ctx.Env{Task: task}
	want := []uint32{1, 0, 0, 0}
	for i, r := range rs {
		vm := rs.vm(t, i, kv, nil)
		kret := kpRun(t, kp, uint32(i)) //nolint:gosec // small
		oret, err := vm.RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
		if err != nil {
			t.Fatalf("%s: interpreter: %v", r.name, err)
		}
		t.Logf("%s: kernel %d, ours %d", r.name, kret, uint32(oret))
		if kret != uint32(oret) || kret != want[i] {
			t.Errorf("%s: kernel %d, interpreter %d, want %d", r.name, kret, uint32(oret), want[i])
		}
		if task.Refs() != 0 {
			t.Errorf("%s: the task has %d references after the run", r.name, task.Refs())
		}
	}
}

// syscallErrno names the errno that maps.Errno returned.
func syscallErrno(e int) error { return syscall.Errno(e) }
