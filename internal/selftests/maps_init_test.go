package selftests

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf/internal/testelf"
)

func TestBuildMapsGlobalData(t *testing.T) {
	init := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	defs := []testelf.MapDef{
		{Name: ".rodata", Type: mapArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Internal: true, ReadOnly: true, Init: init},
		{Name: ".bss", Type: mapArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Internal: true},
		{Name: ".data", Type: mapArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Internal: true, Init: []byte{9}},
	}
	built, notes := BuildMaps(defs)
	if got := built[0].Lookup(make([]byte, 4)); !bytes.Equal(got, init) {
		t.Errorf(".rodata holds %x, want %x", got, init)
	}
	if got := built[1].Lookup(make([]byte, 4)); !bytes.Equal(got, make([]byte, 8)) {
		t.Errorf(".bss holds %x, want zeros", got)
	}
	if len(notes) != 1 || !bytes.Contains([]byte(notes[0]), []byte("does not fit")) {
		t.Errorf("notes %q, want one about the .data initial value that does not fit", notes)
	}
}
