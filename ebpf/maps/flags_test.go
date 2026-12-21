package maps

import (
	"errors"
	"testing"
)

// TestMapFlags checks which types take the program access flags, as measured
// on Linux 5.4 to 7.3, and that a map reports the flags it was made with.
func TestMapFlags(t *testing.T) {
	inner := &Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	for _, tc := range []struct {
		spec Spec
		prog bool // takes the program access flags
		fd   bool // takes BPF_F_RDONLY and BPF_F_WRONLY
	}{
		{Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 8, MaxEntries: 4, Flags: LPMNoPrealloc}, true, true},
		{Spec{Type: TypeHashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: inner}, true, true},
		{Spec{Type: TypeCgroupStorage, KeySize: 16, ValueSize: 8}, true, true},
		{Spec{Type: TypePerCPUCgroupStorage, KeySize: 16, ValueSize: 8}, true, true},
		{Spec{Type: TypeQueue, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeStack, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeBloomFilter, ValueSize: 8, MaxEntries: 4}, true, true},
		{Spec{Type: TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: inner}, false, true},
		{Spec{Type: TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}, false, true},
		{Spec{Type: TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}, false, true},
		{Spec{Type: TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4}, false, true},
		{Spec{Type: TypeRingBuf, MaxEntries: 4096}, false, false},
	} {
		t.Run(tc.spec.Type.String(), func(t *testing.T) {
			for flags, ok := range map[uint32]bool{
				0:                               true,
				flagRdonly:                      tc.fd,
				flagWronly:                      tc.fd,
				flagRdonly | flagWronly:         false,
				FlagRdonlyProg:                  tc.prog,
				FlagWronlyProg:                  tc.prog,
				FlagRdonlyProg | FlagWronlyProg: false,
			} {
				s := tc.spec
				s.Flags |= flags
				m, err := New(s)
				if !ok {
					if !errors.Is(err, ErrInvalidSpec) {
						t.Errorf("flags %#x: %v, want ErrInvalidSpec", flags, err)
					}
					continue
				}
				if err != nil {
					t.Errorf("flags %#x: %v", flags, err)
					continue
				}
				if f, has := m.(flagger); !has || f.Flags() != s.Flags {
					t.Errorf("flags %#x: the map does not report %#x", flags, s.Flags)
				}
			}
		})
	}
}

// TestFieldsRefuseAccessFlags checks that a value with a field that only
// helpers may change does not go with the program access flags, as on Linux
// 6.6 to 7.3.
func TestFieldsRefuseAccessFlags(t *testing.T) {
	base := Spec{Type: TypeArray, KeySize: 4, ValueSize: 24, MaxEntries: 1}
	lock, timer, kptr := base, base, base
	lock.HasSpinLock = true
	timer.HasTimer, timer.TimerOff = true, 8
	kptr.Kptrs = []KptrField{{Offset: 8}}
	for name, s := range map[string]Spec{"spin lock": lock, "timer": timer, "kptr": kptr} {
		for flags, ok := range map[uint32]bool{0: true, flagRdonly: true, flagWronly: true, FlagRdonlyProg: false, FlagWronlyProg: false} {
			s.Flags = flags
			if _, err := New(s); (err == nil) != ok || !ok && !errors.Is(err, ErrInvalidSpec) {
				t.Errorf("%s, flags %#x: %v, want it accepted: %v", name, flags, err, ok)
			}
		}
	}
}

// TestInnerMapFlags checks that a map of maps refuses an inner map whose
// flags differ from the template, also for the types whose flags have no
// other effect here.
func TestInnerMapFlags(t *testing.T) {
	tmpl := Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: FlagRdonlyProg}
	outer, err := NewArrayOfMaps(tmpl, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	same, err := New(tmpl)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 4)
	if err := outer.Put(key, same, 0); err != nil {
		t.Errorf("the same flags: %v", err)
	}
	if err := outer.Put(key, NewArray(8, 1), 0); !errors.Is(err, ErrMapMismatch) {
		t.Errorf("no flags: %v, want ErrMapMismatch", err)
	}
}

// TestReportedKptrs checks that the maps which hold no kptr references still
// report the fields.
func TestReportedKptrs(t *testing.T) {
	f := KptrField{Offset: 8}
	for _, s := range []Spec{
		{Type: TypePerCPUHash, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		{Type: TypePerCPUArray, KeySize: 4, ValueSize: 16, MaxEntries: 1},
		{Type: TypeTaskStorage, KeySize: 4, ValueSize: 16, Flags: taskStorageNoPrealloc},
		{Type: TypeSkStorage, KeySize: 4, ValueSize: 16, Flags: skStorageNoPrealloc},
	} {
		s.Kptrs = []KptrField{f}
		m, err := New(s)
		if err != nil {
			t.Errorf("%v: %v", s.Type, err)
			continue
		}
		k, ok := m.(interface{ Kptrs() []KptrField })
		if !ok || len(k.Kptrs()) != 1 || k.Kptrs()[0].Offset != f.Offset {
			t.Errorf("%v does not report its kptr", s.Type)
		}
	}
}
