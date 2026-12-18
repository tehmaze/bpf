//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
)

var (
	kern73  = bpf.KernelVersion{Major: 7, Minor: 3}
	kern510 = bpf.KernelVersion{Major: 5, Minor: 10}
)

// withDatasec appends to tinyBTF a variable "v" (type 5, an extern int), a
// variable "w" (type 6) and a DATASEC ".data" (type 7) that lists them in the
// wrong order with offsets 0, as the compiler writes it.
func withDatasec() []byte { return datasecBlob(false) }

// datasecBlob is the blob of withDatasec; withFunc adds the function "main"
// (type 3) as a third member of the section.
func datasecBlob(withFunc bool) []byte {
	le := binary.LittleEndian
	strs := []byte("\x00int\x00main\x00sub\x00v\x00w\x00.data\x00")
	var types []byte
	u32 := func(v ...uint32) {
		for _, x := range v {
			types = le.AppendUint32(types, x)
		}
	}
	u32(1, 1<<24, 4, 0x01000020) // 1: int
	u32(0, 13<<24, 1)            // 2: int (void)
	u32(5, 12<<24|1, 2)          // 3: main
	u32(10, 12<<24, 2)           // 4: sub
	u32(14, 14<<24, 1, 2)        // 5: VAR v, extern
	u32(16, 14<<24, 1, 1)        // 6: VAR w, global
	if withFunc {
		u32(18, 15<<24|3, 0)           // 7: DATASEC .data, size 0
		u32(5, 0, 4, 6, 0, 4, 3, 0, 0) // entries v, w and main
	} else {
		u32(18, 15<<24|2, 0)  // 7: DATASEC .data, size 0
		u32(5, 0, 4, 6, 0, 4) // entries v and w, both at 0
	}
	hdr := le.AppendUint16(nil, 0xeb9f)
	hdr = append(hdr, 1, 0)
	for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(strs))} {
		hdr = le.AppendUint32(hdr, v)
	}
	return append(append(hdr, types...), strs...)
}

func TestFixupBTF(t *testing.T) {
	blob := withDatasec()
	// "v" is at 8 and "w" at 0 in the object, so the section is 16 bytes.
	layout := func(name string) (uint32, map[string]uint32, bool) {
		if name == ".data" {
			return 16, map[string]uint32{"v": 8, "w": 0}, true
		}
		return 0, nil, false
	}
	blob, err := fixupBTF(blob, layout, kern73)
	if err != nil {
		t.Fatal(err)
	}
	types, index, err := btfTypes(blob)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	ds := index[6]
	if ds.name != ".data" || ds.kind != btfKindDatasec {
		t.Fatalf("type 7 = %+v", ds)
	}
	if size := le.Uint32(types[ds.pos+8:]); size != 16 {
		t.Errorf("section size = %d, want 16", size)
	}
	first, second := types[ds.pos+12:], types[ds.pos+24:]
	// Ordered by offset: w (type 6) at 0, then v (type 5) at 8.
	if le.Uint32(first) != 6 || le.Uint32(first[4:]) != 0 || le.Uint32(second) != 5 || le.Uint32(second[4:]) != 8 {
		t.Errorf("entries: %d@%d, %d@%d", le.Uint32(first), le.Uint32(first[4:]), le.Uint32(second), le.Uint32(second[4:]))
	}
	if v := index[4]; le.Uint32(types[v.pos+12:]) != btfLinkageGlobal {
		t.Error("the extern variable was not made global")
	}
}

func TestFixupBTFUnknownSection(t *testing.T) {
	blob := withDatasec()
	blob, err := fixupBTF(blob, func(string) (uint32, map[string]uint32, bool) { return 0, nil, false }, kern73)
	if err != nil {
		t.Fatal(err)
	}
	types, index, _ := btfTypes(blob)
	if size := binary.LittleEndian.Uint32(types[index[6].pos+8:]); size == 0 {
		t.Error("an unknown section kept size 0")
	}
}

func TestFixupBTFBadBlob(t *testing.T) {
	if _, err := fixupBTF([]byte("nope"), nil, kern73); err == nil {
		t.Error("garbage was accepted")
	}
	b := tinyBTF()
	if _, err := fixupBTF(b[:len(b)-30], nil, kern73); err == nil {
		t.Error("a truncated blob was accepted")
	}
}

// A parameter without a name gets one; the blob grows by the string.
func TestFixupBTFNamesParams(t *testing.T) {
	le := binary.LittleEndian
	strs := []byte("\x00int\x00")
	var types []byte
	u32 := func(v ...uint32) {
		for _, x := range v {
			types = le.AppendUint32(types, x)
		}
	}
	u32(1, 1<<24, 4, 0x01000020) // 1: int
	u32(0, 13<<24|1, 1, 0, 1)    // 2: int (int), the parameter has no name
	hdr := le.AppendUint16(nil, 0xeb9f)
	hdr = append(hdr, 1, 0)
	for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(strs))} {
		hdr = le.AppendUint32(hdr, v)
	}
	blob := append(append(hdr, types...), strs...)
	out, err := fixupBTF(blob, func(string) (uint32, map[string]uint32, bool) { return 0, nil, false }, kern73)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(blob)+4 || le.Uint32(out[20:]) != uint32(len(strs))+4 {
		t.Errorf("blob %d -> %d bytes, string section %d", len(blob), len(out), le.Uint32(out[20:]))
	}
	tys, index, err := btfTypes(out)
	if err != nil {
		t.Fatal(err)
	}
	if name := le.Uint32(tys[index[1].pos+12:]); name != uint32(len(strs)) {
		t.Errorf("parameter name offset = %d, want %d", name, len(strs))
	}
}

// The kernel takes variables in a data section, not functions: they go, the
// type ids stay, and the strings still follow the types.
func TestFixupBTFDropsFuncMembers(t *testing.T) {
	le := binary.LittleEndian
	in := datasecBlob(true)
	out, err := fixupBTF(slices.Clone(in), func(string) (uint32, map[string]uint32, bool) { return 0, nil, false }, kern73)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in)-12 {
		t.Errorf("blob %d -> %d bytes, want 12 less", len(in), len(out))
	}
	types, index, err := btfTypes(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 7 {
		t.Fatalf("%d types, want 7", len(index))
	}
	if ds := index[6]; ds.name != ".data" || ds.vlen != 2 {
		t.Errorf("type 7 = %+v, want .data with 2 members", ds)
	}
	if size := le.Uint32(types[index[6].pos+8:]); size != 12 {
		t.Errorf("section size = %d, want 12 (ints at 0 and 8)", size)
	}
}

// A kernel before 5.17 has no decl tags: they become one-byte ints named like
// the tag, with a name the kernel accepts.
func TestFixupBTFNoTags(t *testing.T) {
	le := binary.LittleEndian
	strs := []byte("\x00int\x00comment:0:x=1\x00")
	var types []byte
	u32 := func(v ...uint32) {
		for _, x := range v {
			types = le.AppendUint32(types, x)
		}
	}
	u32(1, 1<<24, 4, 0x01000020)  // 1: int
	u32(5, 17<<24, 1, 0xffffffff) // 2: DECL_TAG "comment:0:x=1" on type 1
	u32(0, 18<<24, 1)             // 3: TYPE_TAG on type 1
	hdr := le.AppendUint16(nil, 0xeb9f)
	hdr = append(hdr, 1, 0)
	for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(strs))} {
		hdr = le.AppendUint32(hdr, v)
	}
	blob := append(append(hdr, types...), strs...)
	out, err := fixupBTF(blob, func(string) (uint32, map[string]uint32, bool) { return 0, nil, false }, kern510)
	if err != nil {
		t.Fatal(err)
	}
	ts, index, err := btfTypes(out)
	if err != nil {
		t.Fatal(err)
	}
	if index[1].kind != btfKindInt || le.Uint32(ts[index[1].pos+8:]) != 1 {
		t.Errorf("decl tag = %+v, want an int of size 1", index[1])
	}
	if index[1].name != "comment_0_x_1" {
		t.Errorf("name = %q, want comment_0_x_1", index[1].name)
	}
	if index[2].kind != btfKindConst || index[2].name != "" {
		t.Errorf("type tag = %+v, want an unnamed const", index[2])
	}
}
