package object

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// lockBTF returns the types of
//
//	struct bpf_spin_lock { u32 val; };
//	struct inner { u32 pad; struct bpf_spin_lock lock; };
//	struct plain { u32 a; u32 b; };
//
// and the ids of the types a test builds values from.
func lockBTF() (*btf.Spec, map[string]uint32) {
	ts := []btf.Type{{}}
	add := func(t btf.Type) uint32 {
		t.ID = uint32(len(ts))
		ts = append(ts, t)
		return t.ID
	}
	ids := map[string]uint32{}
	u32 := add(btf.Type{Kind: btf.KindInt, Name: "unsigned int", Size: 4, Bits: 32})
	lock := add(btf.Type{Kind: btf.KindStruct, Name: "bpf_spin_lock", Size: 4, Members: []btf.Member{{Name: "val", Type: u32}}})
	ids["lock"] = lock
	constLock := add(btf.Type{Kind: btf.KindConst, Ref: lock})
	inner := add(btf.Type{Kind: btf.KindStruct, Name: "inner", Size: 8, Members: []btf.Member{
		{Name: "pad", Type: u32}, {Name: "lock", Type: lock, Offset: 32},
	}})
	ids["plain"] = add(btf.Type{Kind: btf.KindStruct, Name: "plain", Size: 8, Members: []btf.Member{
		{Name: "a", Type: u32}, {Name: "b", Type: u32, Offset: 32},
	}})
	ids["top"] = add(btf.Type{Kind: btf.KindStruct, Name: "top", Size: 8, Members: []btf.Member{
		{Name: "lock", Type: lock}, {Name: "cnt", Type: u32, Offset: 32},
	}})
	ids["const"] = add(btf.Type{Kind: btf.KindStruct, Name: "viaconst", Size: 8, Members: []btf.Member{
		{Name: "cnt", Type: u32}, {Name: "lock", Type: constLock, Offset: 32},
	}})
	ids["nested"] = add(btf.Type{Kind: btf.KindStruct, Name: "nested", Size: 12, Members: []btf.Member{
		{Name: "head", Type: u32}, {Name: "in", Type: inner, Offset: 32},
	}})
	ids["two"] = add(btf.Type{Kind: btf.KindStruct, Name: "two", Size: 8, Members: []btf.Member{
		{Name: "l1", Type: lock}, {Name: "l2", Type: lock, Offset: 32},
	}})
	v := add(btf.Type{Kind: btf.KindVar, Name: "gl", Ref: lock})
	ids["datasec"] = add(btf.Type{Kind: btf.KindDatasec, Name: ".bss", Size: 16, Secs: []btf.SecInfo{{Type: v, Offset: 8, Size: 4}}})
	return &btf.Spec{Types: ts}, ids
}

func TestSpinLockOffset(t *testing.T) {
	b, ids := lockBTF()
	tests := []struct {
		name    string
		value   string
		off     uint32
		ok      bool
		wantErr bool
	}{
		{"no lock", "plain", 0, false, false},
		{"first member", "top", 0, true, false},
		{"behind a const", "const", 4, true, false},
		{"nested struct", "nested", 8, true, false},
		{"two locks", "two", 0, false, true},
		{"global data variable", "datasec", 8, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			off, ok, err := spinLockOffset(b, ids[tt.value])
			if (err != nil) != tt.wantErr || ok != tt.ok || off != tt.off {
				t.Errorf("spinLockOffset = %d, %v, %v; want %d, %v, error %v", off, ok, err, tt.off, tt.ok, tt.wantErr)
			}
		})
	}
}

func TestNewMapSpinLock(t *testing.T) {
	b, ids := lockBTF()
	spec := func(typ maps.Type, value string) *MapSpec {
		return &MapSpec{Name: "m", Type: typ, KeySize: 4, ValueSize: 8, MaxEntries: 1, Value: ids[value]}
	}
	t.Run("array", func(t *testing.T) {
		m, err := newMap(spec(maps.TypeArray, "const"), 1, b)
		if err != nil {
			t.Fatal(err)
		}
		// The program has locked the value; user space writes 1 into the
		// lock word and must not change it.
		v := m.Lookup(make([]byte, 4))
		v[4] = 1
		if err := m.Update(make([]byte, 4), []byte{7, 0, 0, 0, 0, 0, 0, 0}, maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		if v[0] != 7 || v[4] != 1 {
			t.Errorf("value after update = %v, want the counter written and the lock word kept", v)
		}
		got, err := maps.LookupElem(m, make([]byte, 4), maps.FlagLock)
		if err != nil || got[4] != 0 || got[0] != 7 {
			t.Errorf("LookupElem = %v, %v; want the lock word zeroed", got, err)
		}
	})
	t.Run("array without a lock", func(t *testing.T) {
		m, err := newMap(spec(maps.TypeArray, "plain"), 1, b)
		if err != nil {
			t.Fatal(err)
		}
		err = m.Update(make([]byte, 4), make([]byte, 8), maps.UpdateAny|maps.FlagLock)
		if !errors.Is(err, maps.ErrInvalidFlags) {
			t.Errorf("BPF_F_LOCK update: %v, want ErrInvalidFlags", err)
		}
	})
	t.Run("per-CPU array refuses a lock", func(t *testing.T) {
		_, err := newMap(spec(maps.TypePerCPUArray, "top"), 2, b)
		if !errors.Is(err, ErrUnsupportedMap) {
			t.Errorf("error %v, want ErrUnsupportedMap", err)
		}
	})
	t.Run("two locks", func(t *testing.T) {
		if _, err := newMap(spec(maps.TypeHash, "two"), 1, b); !errors.Is(err, ErrUnsupportedMap) {
			t.Errorf("error %v, want ErrUnsupportedMap", err)
		}
	})
	t.Run("no BTF", func(t *testing.T) {
		m, err := newMap(spec(maps.TypeHash, "top"), 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Update(make([]byte, 4), make([]byte, 8), maps.FlagLock); err == nil {
			t.Error("BPF_F_LOCK accepted without BTF")
		}
	})
}
