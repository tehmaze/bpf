package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// newVerified creates a VM for insns through ebpf.New, which passes maps
// without names or BTF, and returns the rejection and the reason why the
// program is unverified.
func newVerified(insns []ebpf.Instruction, m ...maps.Map) (rejected, unverified error) {
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSchedCLS), ebpf.WithMaps(m...), ebpf.WithVerifier(New()))
	if err != nil {
		return err, nil
	}
	return nil, vm.Unverified()
}

// lookupZero looks up key 0 of map 0 and leaves by the label out when there
// is no value.
func lookupZero(a *ebpf.Assembler) {
	a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(1))
	a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
}

// TestCheckerDynptrOverData joins a path that holds data in a stack slot
// with one that holds a dynptr there. The read after the join is refused
// for the dynptr, whichever path the walk takes first.
func TestCheckerDynptrOverData(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		first, second, valid bool
	}{
		{"on neither path", false, false, true},
		{"on the first path", true, false, false},
		{"on the second path", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				lookupZero(a)
				a.Emit(ebpf.Mov64Reg(r6, r0), ebpf.CallImm(7))
				for _, off := range []int16{-24, -20, -16, -12} {
					a.Emit(ebpf.StxW(r10, r0, off))
				}
				dynptr := func() {
					a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0),
						ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -24), ebpf.CallImm(197))
				}
				a.Jump(ebpf.JeqImm(r0, 0, 0), "second")
				if tc.first {
					dynptr()
				}
				a.Jump(ebpf.JA(0), "join")
				a.Label("second")
				if tc.second {
					dynptr()
				}
				a.Label("join")
				a.Emit(ebpf.LdxW(r0, r10, -24))
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			rejected, unverified := newVerified(insns, maps.NewArray(16, 1))
			if unverified != nil {
				t.Fatalf("not verified: %v", unverified)
			}
			if (rejected == nil) != tc.valid {
				t.Errorf("rejected: %v, want valid %v", rejected, tc.valid)
			}
		})
	}
}

// TestCheckerMapFields checks that the special fields of a map value reach
// the verifier through ebpf.New: the lock as itself, and a field that it does
// not know as a program that is not verified.
func TestCheckerMapFields(t *testing.T) {
	ofMaps := func(inner maps.Spec) maps.Map {
		inner.Type, inner.KeySize, inner.ValueSize, inner.MaxEntries = maps.TypeHash, 4, 32, 1
		m, err := maps.NewArrayOfMaps(inner, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	store := func(off int16, inner bool) []ebpf.Instruction {
		return build(t, func(a *ebpf.Assembler) {
			lookupZero(a)
			if inner {
				a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(1))
				a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			}
			a.Emit(ebpf.StDW(r0, off, 1))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		})
	}
	unused := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	kptr := []maps.KptrField{{Tag: "kptr", Name: "task_struct"}}
	newMap := func(typ maps.Type, flags uint32) maps.Map {
		m, err := maps.New(maps.Spec{Type: typ, KeySize: 4, ValueSize: 32, MaxEntries: 1, Flags: flags, Kptrs: kptr})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		name                 string
		m                    maps.Map
		insns                []ebpf.Instruction
		rejected, unverified bool
	}{
		{name: "plain value", m: maps.NewArray(32, 1), insns: store(0, false)},
		{name: "store over the lock", m: maps.NewArray(32, 1, maps.WithSpinLock(0)), insns: store(0, false), rejected: true},
		{name: "store beside the lock", m: maps.NewArray(32, 1, maps.WithSpinLock(0)), insns: store(8, false)},
		{name: "store over a timer", m: maps.NewArray(32, 1, maps.WithTimer(0)), insns: store(0, false), unverified: true},
		{name: "timer in a map not used", m: maps.NewArray(32, 1, maps.WithTimer(0)), insns: unused},
		{name: "store over the lock of an inner map", m: ofMaps(maps.Spec{HasSpinLock: true}), insns: store(0, true), rejected: true},
		{name: "store into a plain inner map", m: ofMaps(maps.Spec{}), insns: store(0, true)},
		{name: "store over the timer of an inner map", m: ofMaps(maps.Spec{HasTimer: true}), insns: store(0, true), unverified: true},
		{name: "store over a kptr", m: maps.NewArray(32, 1, maps.WithKptrs(maps.KptrField{Tag: "kptr", Name: "task_struct"})), insns: store(0, false), unverified: true},
		{name: "store over a kptr of a per-CPU map", m: newMap(maps.TypePerCPUArray, 0), insns: store(0, false), unverified: true},
		{name: "store beside a kptr of a per-CPU map", m: newMap(maps.TypePerCPUArray, 0), insns: store(8, false), unverified: true},
		{name: "store over a kptr of a hash map", m: newMap(maps.TypeHash, 0), insns: store(0, false), unverified: true},
		{name: "store over a kptr of a read-only map", m: newMap(maps.TypeArray, 1<<7), insns: store(0, false), rejected: true},
		{name: "store beside a kptr of a read-only map", m: newMap(maps.TypeArray, 1<<7), insns: store(8, false), rejected: true},
		{name: "store beside a kptr", m: maps.NewArray(32, 1, maps.WithKptrs(maps.KptrField{Tag: "kptr", Name: "task_struct"})), insns: store(8, false)},
		{name: "store half over a kptr", m: maps.NewArray(32, 1, maps.WithKptrs(maps.KptrField{Tag: "kptr", Name: "task_struct", Offset: 8})), insns: store(4, false), unverified: true},
		{name: "kptr in a map not used", m: maps.NewArray(32, 1, maps.WithKptrs(maps.KptrField{Tag: "kptr", Name: "task_struct"})), insns: unused},
		{name: "store over the kptr of an inner map", m: ofMaps(maps.Spec{Kptrs: []maps.KptrField{{Tag: "kptr", Name: "task_struct"}}}), insns: store(0, true), unverified: true},
		{name: "store beside the kptr of an inner map", m: ofMaps(maps.Spec{Kptrs: []maps.KptrField{{Tag: "kptr", Name: "task_struct"}}}), insns: store(8, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rejected, unverified := newVerified(tc.insns, tc.m)
			if (rejected != nil) != tc.rejected {
				t.Errorf("rejected: %v, want %v", rejected, tc.rejected)
			}
			if (unverified != nil) != tc.unverified || unverified != nil && !errors.Is(unverified, ErrNotImplemented) {
				t.Errorf("unverified: %v, want %v", unverified, tc.unverified)
			}
		})
	}
}

// TestCheckerSockAddr checks that a cgroup_sock_addr program is left
// unverified: its hook decides what it may return, and ebpf.New does not know
// the hook.
func TestCheckerSockAddr(t *testing.T) {
	for _, ret := range []int32{0, 1} {
		insns := []ebpf.Instruction{ebpf.Mov64Imm(r0, ret), ebpf.Exit()}
		vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeCgroupSockAddr), ebpf.WithVerifier(New()))
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(vm.Unverified(), ErrNotImplemented) {
			t.Errorf("returning %d: unverified: %v, want ErrNotImplemented", ret, vm.Unverified())
		}
	}
}

// TestCheckerKptrJoin joins a path over a map with a kptr and one over a map
// without, which differ in nothing but the field, and stores over the first
// word of the value after the join. The program is unverified, whichever map
// the first path takes.
func TestCheckerKptrJoin(t *testing.T) {
	withKptr := maps.NewArray(32, 1, maps.WithKptrs(maps.KptrField{Tag: "kptr", Name: "task_struct"}))
	for _, order := range []struct {
		name string
		m    []maps.Map
	}{
		{"kptr first", []maps.Map{withKptr, maps.NewArray(32, 1)}},
		{"kptr second", []maps.Map{maps.NewArray(32, 1), withKptr}},
	} {
		t.Run(order.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.JeqImm(r6, 0, 2), ebpf.LdMapFD(r1, 1))
				a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(1))
				a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
				a.Emit(ebpf.StDW(r0, 0, 1))
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			insns = append([]ebpf.Instruction{ebpf.LdxW(r6, r1, 0)}, insns...)
			rejected, unverified := newVerified(insns, order.m...)
			if rejected != nil {
				t.Fatalf("rejected: %v", rejected)
			}
			if unverified == nil || !errors.Is(unverified, ErrNotImplemented) {
				t.Errorf("unverified: %v, want a program that is not judged", unverified)
			}
		})
	}
}
