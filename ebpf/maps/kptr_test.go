package maps

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestKptrKind(t *testing.T) {
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	tests := []struct {
		tag  string
		ver  bpf.KernelVersion
		kind KptrKind
		ok   bool
	}{
		{"kptr", v(5, 19), KptrUnreferenced, true},
		{"kptr_ref", v(5, 19), KptrReferenced, true},
		{"kptr_untrusted", v(5, 19), 0, false},
		{"percpu_kptr", v(5, 19), 0, false},
		{"kptr", v(6, 1), KptrUnreferenced, true},
		{"kptr", bpf.KernelVersion{}, KptrReferenced, true},
		{"kptr_ref", bpf.KernelVersion{}, 0, false},
		{"kptr_untrusted", bpf.KernelVersion{}, KptrUnreferenced, true},
		{"percpu_kptr", bpf.KernelVersion{}, KptrPercpu, true},
		{"percpu_kptr", v(6, 6), 0, false},
		{"rcu", bpf.KernelVersion{}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.tag+"@"+tt.ver.String(), func(t *testing.T) {
			kind, ok := KptrField{Tag: tt.tag}.Kind(tt.ver)
			if kind != tt.kind || ok != tt.ok {
				t.Errorf("Kind = %v, %v; want %v, %v", kind, ok, tt.kind, tt.ok)
			}
		})
	}
}

func TestNewKptrs(t *testing.T) {
	slot := func(off uint32) KptrField { return KptrField{Offset: off, Tag: "kptr", Name: "task_struct"} }
	base := Spec{Type: TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 2}
	with := func(s Spec, ks ...KptrField) Spec { s.Kptrs = ks; return s }
	tests := []struct {
		name string
		spec Spec
		want error
	}{
		{"array", with(base, slot(8), slot(24)), nil},
		{"unsorted", with(base, slot(24), slot(8)), nil},
		{"hash", with(Spec{Type: TypeHash, KeySize: 4, ValueSize: 64, MaxEntries: 2}, slot(0)), nil},
		{"LRU hash", with(Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 64, MaxEntries: 2}, slot(0)), nil},
		{"per-CPU array", with(Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 64, MaxEntries: 2, CPUs: 2}, slot(0)), nil},
		{"per-CPU hash", with(Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 64, MaxEntries: 2, CPUs: 2}, slot(0)), nil},
		{"task storage", with(Spec{Type: TypeTaskStorage, KeySize: 4, ValueSize: 64, Flags: taskStorageNoPrealloc}, slot(0)), nil},
		{"unaligned", with(base, slot(12)), ErrInvalidSpec},
		{"outside the value", with(base, slot(64)), ErrInvalidSpec},
		{"partly outside", with(base, slot(60)), ErrInvalidSpec},
		{"same offset twice", with(base, slot(8), slot(8)), ErrInvalidSpec},
		{"lock overlap", with(Spec{Type: TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 2, HasSpinLock: true, SpinLockOff: 8}, slot(8)), ErrInvalidSpec},
		{"timer overlap", with(Spec{Type: TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 2, HasTimer: true, TimerOff: 16}, slot(24)), ErrInvalidSpec},
		{"next to the timer", with(Spec{Type: TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 2, HasTimer: true, TimerOff: 16}, slot(32)), nil},
		{"inode storage has no implementation", with(Spec{Type: TypeInodeStorage, KeySize: 4, ValueSize: 64, Flags: taskStorageNoPrealloc}, slot(0)), ErrUnsupportedType},
		{"cgroup local storage has no implementation", with(Spec{Type: TypeCgrpStorage, KeySize: 4, ValueSize: 64, Flags: taskStorageNoPrealloc}, slot(0)), ErrUnsupportedType},
		{"ring buffer", with(Spec{Type: TypeRingBuf, MaxEntries: 4096}, slot(0)), ErrNotSupported},
		{"LPM trie", with(Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 64, MaxEntries: 2, Flags: LPMNoPrealloc}, slot(0)), ErrNotSupported},
		{"cgroup storage", with(Spec{Type: TypeCgroupStorage, KeySize: CgroupStorageKeySize, ValueSize: 64}, slot(0)), ErrNotSupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.spec)
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Errorf("New error = %v, want %v", err, tt.want)
			}
		})
	}
}

// countRef is a reference that counts its releases.
type countRef struct{ n *int }

func (r countRef) Release() { *r.n++ }

func TestKptrRelease(t *testing.T) {
	slots := []KptrField{{Offset: 8, Tag: "kptr", Name: "task_struct"}, {Offset: 24, Tag: "kptr", Name: "task_struct"}}
	key := func(i uint32) []byte { return binary.LittleEndian.AppendUint32(nil, i) }
	spec := func(typ Type, max uint32) Spec {
		return Spec{Type: typ, KeySize: 4, ValueSize: 32, MaxEntries: max, Kptrs: slots, Kernel: bpf.KernelVersion{Major: 6, Minor: 12}}
	}
	for _, typ := range []Type{TypeArray, TypeHash, TypeLRUHash} {
		t.Run(typ.String(), func(t *testing.T) {
			m, err := New(spec(typ, 4))
			if err != nil {
				t.Fatal(err)
			}
			km, ok := m.(KptrMap)
			if !ok {
				t.Fatalf("%T is not a KptrMap", m)
			}
			zero := make([]byte, 32)
			if typ != TypeArray {
				if err := m.Update(key(1), zero, UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			released := 0
			v := m.Lookup(key(1))
			if v == nil {
				t.Fatal("no element")
			}
			if !km.KptrOwns(v) || km.KptrOwns(make([]byte, 32)) {
				t.Error("KptrOwns does not tell the element from other memory")
			}
			if _, ok := km.KptrSlot(v, 16); ok {
				t.Error("offset 16 is a slot")
			}
			if f, ok := km.KptrSlot(v, 24); !ok || f.Offset != 24 {
				t.Errorf("KptrSlot(24) = %+v, %v", f, ok)
			}
			if _, _, ok := km.KptrXchg(v, 16, 1, countRef{&released}); ok {
				t.Error("xchg at a non-slot succeeded")
			}
			old, oldRef, ok := km.KptrXchg(v, 8, 0x1000, countRef{&released})
			if !ok || old != 0 || oldRef != nil {
				t.Fatalf("first xchg = %#x, %v, %v", old, oldRef, ok)
			}
			if got := binary.LittleEndian.Uint64(v[8:]); got != 0x1000 {
				t.Errorf("slot holds %#x", got)
			}
			// A user-space lookup sees zeroes.
			c, err := LookupElem(m, key(1), 0)
			if err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint64(c[8:]) != 0 {
				t.Errorf("LookupElem shows the slot %x", c[8:16])
			}
			// An exchange hands the old reference back, unreleased.
			old, oldRef, _ = km.KptrXchg(v, 8, 0x2000, countRef{&released})
			if old != 0x1000 || oldRef == nil || released != 0 {
				t.Fatalf("second xchg = %#x, %v, releases %d", old, oldRef, released)
			}
			if _, _, ok := km.KptrXchg(v, 24, 0x3000, countRef{&released}); !ok {
				t.Fatal("xchg of the second slot failed")
			}
			// Updates keep the other bytes and release the references.
			upd := make([]byte, 32)
			upd[0] = 7
			binary.LittleEndian.PutUint64(upd[8:], 0xdead)
			if err := m.Update(key(1), upd, UpdateAny); err != nil {
				t.Fatal(err)
			}
			if released != 2 {
				t.Errorf("update released %d references, want 2", released)
			}
			v = m.Lookup(key(1))
			if typ == TypeArray && (v[0] != 7 || binary.LittleEndian.Uint64(v[8:]) != 0) {
				t.Errorf("array value after update: %x", v)
			}
			// Delete and Close release too.
			km.KptrXchg(v, 8, 0x4000, countRef{&released})
			if typ == TypeArray {
				km.Close()
			} else if err := m.Delete(key(1)); err != nil {
				t.Fatal(err)
			}
			if released != 3 {
				t.Errorf("delete or close released %d references in all, want 3", released)
			}
			km.Close()
			if released != 3 {
				t.Errorf("a second Close released again: %d", released)
			}
		})
	}
}

func TestKptrLRUEviction(t *testing.T) {
	m, err := New(Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 16, MaxEntries: 1, Kptrs: []KptrField{{Offset: 0, Tag: "kptr", Name: "task_struct"}}})
	if err != nil {
		t.Fatal(err)
	}
	km := m.(KptrMap)
	k := func(i uint32) []byte { return binary.LittleEndian.AppendUint32(nil, i) }
	if err := m.Update(k(1), make([]byte, 16), UpdateAny); err != nil {
		t.Fatal(err)
	}
	released := 0
	km.KptrXchg(m.Lookup(k(1)), 0, 0x1000, countRef{&released})
	if err := m.Update(k(2), make([]byte, 16), UpdateAny); err != nil {
		t.Fatal(err)
	}
	if released != 1 {
		t.Errorf("eviction released %d references, want 1", released)
	}
}

// TestKptrKeepOnUpdate checks which updates leave a stored reference in
// place: all of them release before 7.1, and from 7.1 (and by default) an
// array update and a hash or LRU update with UpdateExist keep it, while an
// update with UpdateAny and a delete still release.
func TestKptrKeepOnUpdate(t *testing.T) {
	slots := []KptrField{{Offset: 8, Tag: "kptr", Name: "task_struct"}}
	key := binary.LittleEndian.AppendUint32(nil, 1)
	kernels := []struct {
		name string
		v    bpf.KernelVersion
		keep bool
	}{
		{"7.0", bpf.KernelVersion{Major: 7, Minor: 0}, false},
		{"7.1", bpf.KernelVersion{Major: 7, Minor: 1}, true},
		{"default", bpf.KernelVersion{}, true},
	}
	for _, k := range kernels {
		for _, typ := range []Type{TypeArray, TypeHash, TypeLRUHash} {
			for _, flags := range []uint64{UpdateAny, UpdateExist} {
				name := k.name + "/" + typ.String() + "/any"
				keep := k.keep && typ == TypeArray
				if flags == UpdateExist {
					name = k.name + "/" + typ.String() + "/exist"
					keep = k.keep
				}
				t.Run(name, func(t *testing.T) {
					m, err := New(Spec{Type: typ, KeySize: 4, ValueSize: 16, MaxEntries: 2, Kptrs: slots, Kernel: k.v})
					if err != nil {
						t.Fatal(err)
					}
					km := m.(KptrMap)
					zero := make([]byte, 16)
					if typ != TypeArray {
						if err := m.Update(key, zero, UpdateAny); err != nil {
							t.Fatal(err)
						}
					}
					released := 0
					km.KptrXchg(m.Lookup(key), 8, 0x1000, countRef{&released})
					if err := m.Update(key, zero, flags); err != nil {
						t.Fatal(err)
					}
					if kept := released == 0; kept != keep {
						t.Errorf("update released %d references, kept = %v, want kept = %v", released, kept, keep)
					}
					if keep {
						old, ref, ok := km.KptrXchg(m.Lookup(key), 8, 0, nil)
						if !ok || old != 0x1000 || ref == nil {
							t.Errorf("slot after update: %#x, %v, %v", old, ref, ok)
						}
						ref.Release()
					}
					km.Close()
					if released != 1 {
						t.Errorf("%d releases in all, want 1", released)
					}
				})
			}
		}
	}
}
