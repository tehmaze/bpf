package object

import (
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestKptrFieldsObject reads the kptr slots of the map values of kptr.c,
// which clang compiled from __kptr, __kptr_ref, __kptr_untrusted and
// __percpu_kptr, and checks that the maps created from them hold them.
func TestKptrFieldsObject(t *testing.T) {
	type slot struct {
		off  uint32
		tag  string
		name string
	}
	stash := []slot{
		{8, "kptr", "task_struct"},
		{16, "kptr_untrusted", "task_struct"},
		{32, "kptr", "task_struct"},
		{48, "kptr", "task_struct"},
	}
	want := map[string][]slot{
		"stash_map":  stash,
		"stash_hash": stash,
		"old_map":    {{0, "kptr_ref", "task_struct"}, {8, "kptr", "task_struct"}, {16, "percpu_kptr", "task_struct"}},
		".bss":       {{0, "kptr", "task_struct"}},
	}
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "kptr", endian)
		ms, err := c.NewMaps()
		if err != nil {
			t.Fatal(err)
		}
		byName := c.MapsByName(ms)
		for name, slots := range want {
			var spec *MapSpec
			for _, m := range c.Maps {
				if m.Name == name || (name == ".bss" && m.Internal && m.Name[len(m.Name)-4:] == ".bss") {
					spec = m
				}
			}
			if spec == nil {
				t.Errorf("no map %s", name)
				continue
			}
			got, err := kptrFields(c.BTF, spec.Value)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			var gs []slot
			for _, f := range got {
				gs = append(gs, slot{f.Offset, f.Tag, f.Name})
				if f.BTF != c.BTF || c.BTF.Types[f.Type].Name != f.Name {
					t.Errorf("%s: slot %d: type %d is not %s", name, f.Offset, f.Type, f.Name)
				}
			}
			if !slices.Equal(gs, slots) {
				t.Errorf("%s: slots %v, want %v", name, gs, slots)
			}
			km, ok := byName[spec.Name].(maps.KptrMap)
			if !ok {
				t.Errorf("%s: %T does not hold kptrs", name, byName[spec.Name])
			} else if len(km.Kptrs()) != len(slots) {
				t.Errorf("%s: map has %d kptrs, want %d", name, len(km.Kptrs()), len(slots))
			}
		}
	})
}

// TestKptrFieldsBTF checks the tag chains that the loader accepts and
// refuses, on hand-made BTF.
func TestKptrFieldsBTF(t *testing.T) {
	ts := []btf.Type{{}}
	add := func(ty btf.Type) uint32 {
		ty.ID = uint32(len(ts))
		ts = append(ts, ty)
		return ty.ID
	}
	u64 := add(btf.Type{Kind: btf.KindInt, Name: "unsigned long long", Size: 8, Bits: 64})
	task := add(btf.Type{Kind: btf.KindStruct, Name: "task_struct", Size: 8, Members: []btf.Member{{Name: "a", Type: u64}}})
	fwd := add(btf.Type{Kind: btf.KindFwd, Name: "file"})
	kptr := add(btf.Type{Kind: btf.KindTypeTag, Name: "kptr", Ref: task})
	userTag := add(btf.Type{Kind: btf.KindTypeTag, Name: "user", Ref: task})
	both := add(btf.Type{Kind: btf.KindTypeTag, Name: "kptr_untrusted", Ref: kptr})
	constTask := add(btf.Type{Kind: btf.KindConst, Ref: task})
	kptrConst := add(btf.Type{Kind: btf.KindTypeTag, Name: "kptr", Ref: constTask})
	fwdTag := add(btf.Type{Kind: btf.KindTypeTag, Name: "percpu_kptr", Ref: fwd})
	intTag := add(btf.Type{Kind: btf.KindTypeTag, Name: "kptr", Ref: u64})
	ptr := func(to uint32) uint32 { return add(btf.Type{Kind: btf.KindPtr, Ref: to}) }
	member := func(name string, typ uint32, off uint32) btf.Member {
		return btf.Member{Name: name, Type: typ, Offset: off * 8}
	}
	val := func(name string, ms ...btf.Member) uint32 {
		return add(btf.Type{Kind: btf.KindStruct, Name: name, Size: uint32(8 * len(ms)), Members: ms})
	}
	b := &btf.Spec{}
	tests := []struct {
		name    string
		value   uint32
		want    []maps.KptrField
		wantErr bool
	}{
		{"tag", val("v1", member("p", ptr(kptr), 0)), []maps.KptrField{{Offset: 0, Tag: "kptr", Type: task, Name: "task_struct"}}, false},
		{"other tag ignored", val("v2", member("p", ptr(userTag), 0)), nil, false},
		{"untagged", val("v3", member("p", ptr(task), 0)), nil, false},
		{"const before pointee", val("v4", member("p", ptr(kptrConst), 8)), []maps.KptrField{{Offset: 8, Tag: "kptr", Type: task, Name: "task_struct"}}, false},
		{"forward declaration", val("v5", member("n", u64, 0), member("p", ptr(fwdTag), 8)), nil, false},
		{"two kptr tags", val("v6", member("p", ptr(both), 0)), nil, false},
		{"not a struct", val("v7", member("p", ptr(intTag), 0)), nil, false},
	}
	b.Types = ts
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := kptrFields(b, tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error %v, want error %v", err, tt.wantErr)
			}
			for i := range got {
				if got[i].BTF != b {
					t.Errorf("slot %d has another BTF", i)
				}
				got[i].BTF = nil
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("kptrFields = %+v, want %+v", got, tt.want)
			}
		})
	}
}
