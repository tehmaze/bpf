package ciliumdiff

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// Type ids of the spec that testSpec builds, a stand-in for the types of an
// object that a map's key or value would use.
const (
	tU8 = iota + 1
	tU16
	tU32
	tS16
	tMAC  // u8[6]
	tHalf // struct { u16 port; u8 mac[6]; }
	tAddr // union { u32 v4; u8 b[16]; struct { u32 p1, p2, p3, p4; }; }
	tOuter
	tEnum
	tAlias // typedef u32
	tQuad  // struct { u32 p1, p2, p3, p4; }
	tPair  // array of tHalf, 2 elements
)

func testSpec() *btf.Spec {
	ts := make([]btf.Type, tPair+1)
	ts[tU8] = btf.Type{ID: tU8, Kind: btf.KindInt, Name: "u8", Size: 1}
	ts[tU16] = btf.Type{ID: tU16, Kind: btf.KindInt, Name: "u16", Size: 2}
	ts[tU32] = btf.Type{ID: tU32, Kind: btf.KindInt, Name: "u32", Size: 4}
	ts[tS16] = btf.Type{ID: tS16, Kind: btf.KindInt, Name: "s16", Size: 2, Encoding: 1}
	ts[tMAC] = btf.Type{ID: tMAC, Kind: btf.KindArray, Ref: tU8, IndexType: tU32, Nelems: 6}
	ts[tHalf] = btf.Type{ID: tHalf, Kind: btf.KindStruct, Name: "half", Size: 8, Members: []btf.Member{
		{Name: "port", Type: tU16, Offset: 0},
		{Name: "mac", Type: tMAC, Offset: 16},
	}}
	ts[tQuad] = btf.Type{ID: tQuad, Kind: btf.KindStruct, Size: 16, Members: []btf.Member{
		{Name: "p1", Type: tU32, Offset: 0}, {Name: "p2", Type: tU32, Offset: 32},
		{Name: "p3", Type: tU32, Offset: 64}, {Name: "p4", Type: tU32, Offset: 96},
	}}
	ts[tAddr] = btf.Type{ID: tAddr, Kind: btf.KindUnion, Name: "addr", Size: 16, Members: []btf.Member{
		{Name: "", Type: tQuad, Offset: 0},
	}}
	ts[tEnum] = btf.Type{ID: tEnum, Kind: btf.KindEnum, Name: "color", Size: 4, Enums: []btf.Enumerator{{Name: "RED", Value: 1}, {Name: "BLUE", Value: 7}}}
	ts[tAlias] = btf.Type{ID: tAlias, Kind: btf.KindTypedef, Name: "be32", Ref: tU32}
	ts[tPair] = btf.Type{ID: tPair, Kind: btf.KindArray, Ref: tHalf, IndexType: tU32, Nelems: 2}
	// outer: id@0 (4), pair@4 (16), addr@20 (16), off@36 (2), flag:3@304,
	// level:5@307, color@40 (4), alias@44 (4); 48 bytes.
	ts = append(ts, btf.Type{ID: uint32(len(ts)), Kind: btf.KindStruct, Name: "outer", Size: 48, KindFlag: true, Members: []btf.Member{
		{Name: "id", Type: tU32, Offset: 0},
		{Name: "pair", Type: tPair, Offset: 32},
		{Name: "addr", Type: tAddr, Offset: 160},
		{Name: "off", Type: tS16, Offset: 288},
		{Name: "flag", Type: tU8, Offset: 304, BitfieldSize: 3},
		{Name: "level", Type: tU8, Offset: 307, BitfieldSize: 5},
		{Name: "color", Type: tEnum, Offset: 320},
		{Name: "alias", Type: tAlias, Offset: 352},
	}})
	return &btf.Spec{Types: ts}
}

func outerID(b *btf.Spec) uint32 { return uint32(len(b.Types) - 1) }

func TestEncodeLayout(t *testing.T) {
	b := testSpec()
	f := NewFields(b)
	got, err := f.Encode(outerID(b),
		Set("id", 0x01020304),
		Set("pair[1].port", BE16(8080)),
		Set("pair[1].mac", net.HardwareAddr{1, 2, 3, 4, 5, 6}),
		Set("addr.p2", uint32(9)),
		Set("addr", netip.MustParseAddr("10.0.1.10")),
		Set("off", -2),
		Set("flag", 5),
		Set("level", 17),
		Set("color", "BLUE"),
		Set("alias", BE32(0x0a000102)),
	)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 48)
	copy(want, []byte{4, 3, 2, 1})
	copy(want[4+8:], []byte{0x1f, 0x90, 1, 2, 3, 4, 5, 6})
	copy(want[20:], []byte{10, 0, 1, 10}) // the address replaced p1; p2 was set before it, to 9
	want[24] = 9
	want[36], want[37] = 0xfe, 0xff
	want[38] = 5 | 17<<3
	want[40] = 7
	copy(want[44:], []byte{10, 0, 1, 2})
	if string(got) != string(want) {
		t.Errorf("layout\n got %x\nwant %x", got, want)
	}
}

func TestEncodeErrors(t *testing.T) {
	b := testSpec()
	f := NewFields(b)
	id := outerID(b)
	for _, tc := range []struct {
		name string
		a    Assign
	}{
		{"unknown field", Set("nope", 1)},
		{"unknown nested field", Set("pair[0].nope", 1)},
		{"member of a scalar", Set("id.x", 1)},
		{"index out of range", Set("pair[2].port", 1)},
		{"index into a scalar", Set("id[0]", 1)},
		{"unterminated index", Set("pair[0", 1)},
		{"u16 overflow", Set("pair[0].port", 70000)},
		{"negative into unsigned", Set("id", -1)},
		{"s16 overflow", Set("off", 40000)},
		{"s16 underflow", Set("off", -40000)},
		{"bitfield overflow", Set("flag", 8)},
		{"unknown enumerator", Set("color", "GREEN")},
		{"string into an int", Set("id", "x")},
		{"network order of the wrong width", Set("id", BE16(1))},
		{"bytes too long", Set("pair[0].mac", []byte{1, 2, 3, 4, 5, 6, 7})},
		{"scalar into a struct", Set("pair[0]", 1)},
		{"bytes into an int", Set("id", []byte{1})},
		{"float", Set("id", 1.5)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.Encode(id, tc.a); !errors.Is(err, ErrField) {
				t.Errorf("Encode(%v) = %v, want ErrField", tc.a, err)
			}
		})
	}
}

func TestEncodeLimits(t *testing.T) {
	b := testSpec()
	f := NewFields(b)
	id := outerID(b)
	for _, a := range []Assign{
		Set("pair[0].port", 65535), Set("id", uint64(1<<32-1)), Set("off", -32768), Set("off", 32767),
		Set("flag", 7), Set("level", 31), Set("addr", netip.MustParseAddr("2001:db8::1")),
	} {
		if _, err := f.Encode(id, a); err != nil {
			t.Errorf("Encode(%v): %v", a, err)
		}
	}
}

func TestLeavesRoundTrip(t *testing.T) {
	b := testSpec()
	f := NewFields(b)
	id := outerID(b)
	in := []Assign{
		Set("id", 77), Set("pair[0].port", 80), Set("pair[1].mac", []byte{9, 8, 7, 6, 5, 4}),
		Set("addr.p3", 3), Set("off", -5), Set("flag", 6), Set("level", 30), Set("color", "RED"),
	}
	buf, err := f.Encode(id, in...)
	if err != nil {
		t.Fatal(err)
	}
	leaves, err := f.Leaves(id, buf)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Leaf{}
	for _, l := range leaves {
		got[l.Path] = l
	}
	for path, want := range map[string]uint64{
		"id": 77, "pair[0].port": 80, "addr.p3": 3, "off": uint64(0xfffffffffffffffb), "flag": 6, "level": 30, "color": 1,
	} {
		if l, ok := got[path]; !ok || l.Value != want {
			t.Errorf("leaf %s = %+v (present %v), want %#x", path, l, ok, want)
		}
	}
	if l := got["pair[1].mac"]; string(l.Bytes) != "\t\x08\x07\x06\x05\x04" {
		t.Errorf("pair[1].mac = %x", l.Bytes)
	}
	if l := got["off"]; !l.Signed {
		t.Error("off should be signed")
	}
	if _, err := f.Leaves(id, buf[:10]); !errors.Is(err, ErrField) {
		t.Errorf("short value: %v", err)
	}
}
