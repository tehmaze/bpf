package btf

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// m is a struct member for the CO-RE test builders: name, type and bit offset.
type m struct {
	name string
	typ  uint32
	off  uint32
}

// bf is a bitfield member: name, type, bit offset and width.
type bf struct {
	name        string
	typ         uint32
	off, bitsiz uint32
}

func (b *builder) sint(name string, size uint32) uint32 {
	return b.add(KindInt, name, false, 0, size, 1<<24|size*8)
}

// strct adds a struct (or union) of members; every member is an m or a bf, and
// a bf makes the type use the kind flag.
func (b *builder) strct(kind Kind, name string, size uint32, members ...any) uint32 {
	var extra []uint32
	flag := false
	for _, mem := range members {
		switch v := mem.(type) {
		case m:
			extra = append(extra, b.str(v.name), v.typ, v.off)
		case bf:
			flag = true
			extra = append(extra, b.str(v.name), v.typ, v.bitsiz<<24|v.off)
		}
	}
	return b.add(kind, name, flag, uint32(len(members)), size, extra...)
}

// enum64 adds an ENUM64 of name/value pairs.
func (b *builder) enum64(name string, signed bool, vals ...any) uint32 {
	var extra []uint32
	for i := 0; i < len(vals); i += 2 {
		v := vals[i+1].(uint64)
		extra = append(extra, b.str(vals[i].(string)), uint32(v), uint32(v>>32))
	}
	return b.add(KindEnum64, name, signed, uint32(len(vals)/2), 8, extra...)
}

// senum adds a signed ENUM of name/value pairs.
func (b *builder) senum(name string, vals ...any) uint32 {
	var extra []uint32
	for i := 0; i < len(vals); i += 2 {
		extra = append(extra, b.str(vals[i].(string)), uint32(int32(vals[i+1].(int))))
	}
	return b.add(KindEnum, name, true, uint32(len(vals)/2), 4, extra...)
}

func (b *builder) fwd(name string) uint32 { return b.add(KindFwd, name, false, 0, 0) }

func relocate(t *testing.T, kind COREKind, local, target *Spec, id uint32, access string) COREFixup {
	t.Helper()
	fx, err := CORERelocate(CORERelo{TypeID: id, Access: access, Kind: kind}, local, target)
	if err != nil {
		t.Fatalf("%v %s: %v", kind, access, err)
	}
	return fx
}

// fieldCase is one field relocation and the values it must give.
type fieldCase struct {
	access string
	kind   COREKind
	local  uint64
	target uint64
}

// TestCOREFieldPointers checks that a pointer member matches a pointer member
// whatever their pointees: a forward declaration in the object against the
// kernel's struct, as in a Tetragon object built against a header that only
// declares struct file, a pointer to another type, or an array of such
// pointers.
func TestCOREFieldPointers(t *testing.T) {
	lb := newBuilder()
	lInt := lb.sint("int", 4)
	lFile := lb.ptr(lb.fwd("file"))
	lOther := lb.ptr(lInt)
	lArgs := lb.array(lb.ptr(lb.fwd("page")), lInt, 2)
	lBprm := lb.strct(KindStruct, "linux_binprm", 32, m{"file", lFile, 0}, m{"cred", lOther, 64}, m{"pages", lArgs, 128})
	local := lb.spec(t)

	tb := newBuilder()
	tInt := tb.sint("int", 4)
	tFile := tb.ptr(tb.strct(KindStruct, "file", 8, m{"f_mode", tInt, 0}))
	tCred := tb.ptr(tb.strct(KindStruct, "cred", 4, m{"usage", tInt, 0}))
	tPages := tb.array(tb.ptr(tb.strct(KindStruct, "page", 8, m{"flags", tInt, 0})), tInt, 4)
	tb.strct(KindStruct, "linux_binprm", 64, m{"pad", tInt, 0}, m{"file", tFile, 64}, m{"cred", tCred, 128}, m{"pages", tPages, 192})
	target := tb.spec(t)

	for _, tc := range []fieldCase{
		{"0:0", COREFieldByteOffset, 0, 8},
		{"0:1", COREFieldByteOffset, 8, 16},
		{"0:1", COREFieldExists, 1, 1},
		// pages[1]: an array of pointers to a forward declaration against an
		// array of pointers to the struct.
		{"0:2:1", COREFieldByteOffset, 24, 32},
	} {
		fx := relocate(t, tc.kind, local, target, lBprm, tc.access)
		if fx.Poison || fx.Local != tc.local || fx.Target != tc.target {
			t.Errorf("%v %s: local %d target %d poison %v (%s), want %d and %d", tc.kind, tc.access, fx.Local, fx.Target, fx.Poison, fx.Reason, tc.local, tc.target)
		}
	}
}

// TestCOREFields relocates members of a struct that moved, grew a prefix,
// gained an anonymous wrapper and changed an array's shape.
func TestCOREFields(t *testing.T) {
	lb := newBuilder()
	lInt, lU8 := lb.sint("int", 4), lb.int("unsigned char", 1)
	lArr := lb.array(lU8, lInt, 8)
	lInner := lb.strct(KindStruct, "", 8, m{"x", lInt, 0}, m{"y", lInt, 32})
	lPtr := lb.ptr(lInt)
	lFoo := lb.strct(KindStruct, "foo", 32,
		m{"a", lInt, 0}, m{"b", lU8, 32}, m{"arr", lArr, 40}, m{"", lInner, 128}, m{"p", lPtr, 192})
	local := lb.spec(t)

	tb := newBuilder()
	tInt, tLong, tU8 := tb.sint("int", 4), tb.sint("long", 8), tb.int("unsigned char", 1)
	tArr := tb.array(tU8, tInt, 16)
	tPtr := tb.ptr(tInt)
	tInner := tb.strct(KindStruct, "", 16, m{"pad", tInt, 0}, m{"x", tLong, 64})
	tFoo := tb.strct(KindStruct, "foo", 64,
		m{"hdr", tLong, 0}, m{"a", tInt, 64}, m{"b", tU8, 96}, m{"arr", tArr, 104},
		m{"", tInner, 256}, m{"p", tPtr, 448})
	_ = tFoo
	target := tb.spec(t)

	for _, tc := range []fieldCase{
		{"0:0", COREFieldByteOffset, 0, 8},
		{"0:0", COREFieldByteSize, 4, 4},
		{"0:0", COREFieldSigned, 1, 1},
		{"0:0", COREFieldExists, 1, 1},
		{"0:1", COREFieldByteOffset, 4, 12},
		{"0:1", COREFieldSigned, 0, 0},
		// arr[3]: the array grew from 8 to 16 elements; the element offset is
		// 13 + 3 in the target.
		{"0:2:3", COREFieldByteOffset, 8, 16},
		{"0:2", COREFieldByteSize, 8, 16},
		// x sits in an anonymous struct on both sides, at other offsets, and
		// became a long in the target.
		{"0:3:0", COREFieldByteOffset, 16, 40},
		{"0:3:0", COREFieldByteSize, 4, 8},
		{"0:3:1", COREFieldExists, 1, 0},
		{"0:4", COREFieldByteOffset, 24, 56},
	} {
		t.Run(tc.kind.String()+"/"+tc.access, func(t *testing.T) {
			fx := relocate(t, tc.kind, local, target, lFoo, tc.access)
			if fx.Poison || fx.Local != tc.local || fx.Target != tc.target {
				t.Errorf("local %d target %d poison %v (%s), want %d and %d", fx.Local, fx.Target, fx.Poison, fx.Reason, tc.local, tc.target)
			}
			if fx.Kind != tc.kind {
				t.Errorf("kind %v", fx.Kind)
			}
		})
	}

	// A member that is gone poisons the relocations that need it.
	for _, k := range []COREKind{COREFieldByteOffset, COREFieldByteSize, COREFieldSigned, COREFieldLShiftU64} {
		fx := relocate(t, k, local, target, lFoo, "0:3:1")
		if !fx.Poison || fx.Target != 0 || fx.Reason == "" {
			t.Errorf("%v: %+v, want poison with a reason", k, fx)
		}
		if err := fx.Err(); !errors.Is(err, ErrCOREUnresolved) {
			t.Errorf("%v: Err() = %v", k, err)
		}
	}
	if err := (COREFixup{}).Err(); err != nil {
		t.Errorf("Err of a plain fixup = %v", err)
	}
}

// TestCOREResize checks which changes of a field's width a load can follow.
func TestCOREResize(t *testing.T) {
	lb := newBuilder()
	lU32, lS32 := lb.int("u32", 4), lb.sint("s32", 4)
	lP := lb.ptr(lU32)
	lS := lb.strct(KindStruct, "s", 16, m{"u", lU32, 0}, m{"s", lS32, 32}, m{"p", lP, 64})
	local := lb.spec(t)

	tb := newBuilder()
	tU64, tS64 := tb.int("u64", 8), tb.sint("s64", 8)
	tU32 := tb.int("u32", 4)
	tP := tb.ptr(tU32)
	tb.strct(KindStruct, "s", 24, m{"u", tU64, 0}, m{"s", tS64, 64}, m{"p", tP, 128})
	target := tb.spec(t)

	for _, tc := range []struct {
		access string
		sizes  [2]uint32
		safe   bool
	}{
		{"0:0", [2]uint32{4, 8}, true},  // unsigned widened
		{"0:1", [2]uint32{4, 8}, false}, // signed widened: sign extension is not zero extension
		{"0:2", [2]uint32{8, 8}, true},  // pointers keep their size
	} {
		fx := relocate(t, COREFieldByteOffset, local, target, lS, tc.access)
		if fx.LocalSize != tc.sizes[0] || fx.TargetSize != tc.sizes[1] || fx.ResizeSafe != tc.safe {
			t.Errorf("%s: sizes %d/%d safe %v, want %v safe %v", tc.access, fx.LocalSize, fx.TargetSize, fx.ResizeSafe, tc.sizes, tc.safe)
		}
	}
}

// TestCOREFlavours resolves a local type named with a flavour suffix against
// the plain name, and the other way around is not a match.
func TestCOREFlavours(t *testing.T) {
	for name, want := range map[string]string{
		"task_struct":        "task_struct",
		"task_struct___old":  "task_struct",
		"task_struct___":     "task_struct___",
		"___x":               "___x",
		"a___b___c":          "a___b",
		"my___type___v2_new": "my___type",
		"":                   "",
	} {
		if got := essentialName(name); got != want {
			t.Errorf("essentialName(%q) = %q, want %q", name, got, want)
		}
	}

	lb := newBuilder()
	lInt := lb.int("int", 4)
	lOld := lb.strct(KindStruct, "thing___v1", 4, m{"old_name", lInt, 0})
	lNew := lb.strct(KindStruct, "thing___v2", 8, m{"new_name", lInt, 32})
	lEnum := lb.enum("mode___a", "MODE_X___a")
	local := lb.spec(t)

	tb := newBuilder()
	tInt := tb.int("int", 4)
	tb.strct(KindStruct, "thing", 12, m{"new_name", tInt, 64})
	tb.enum("mode", "MODE_X")
	target := tb.spec(t)

	// Both flavours name the plain type; each finds its own field, and one
	// that the target lacks is poisoned.
	if fx := relocate(t, COREFieldByteOffset, local, target, lNew, "0:0"); fx.Poison || fx.Target != 8 {
		t.Errorf("new_name: %+v", fx)
	}
	if fx := relocate(t, COREFieldByteOffset, local, target, lOld, "0:0"); !fx.Poison {
		t.Errorf("old_name: %+v, want poison", fx)
	}
	if fx := relocate(t, COREEnumvalExists, local, target, lEnum, "0"); fx.Poison || fx.Target != 1 {
		t.Errorf("flavoured enumerator: %+v", fx)
	}
	if fx := relocate(t, CORETypeExists, local, target, lOld, "0"); fx.Target != 1 {
		t.Errorf("flavoured type exists: %+v", fx)
	}
}

func TestCOREAmbiguity(t *testing.T) {
	lb := newBuilder()
	lInt := lb.int("int", 4)
	lS := lb.strct(KindStruct, "dup", 8, m{"v", lInt, 32})
	local := lb.spec(t)

	// Two targets of one name that put the field at different offsets.
	tb := newBuilder()
	tInt := tb.int("int", 4)
	tb.strct(KindStruct, "dup", 8, m{"v", tInt, 32})
	tb.strct(KindStruct, "dup", 16, m{"v", tInt, 64})
	target := tb.spec(t)
	if _, err := CORERelocate(CORERelo{TypeID: lS, Access: "0:0", Kind: COREFieldByteOffset}, local, target); !errors.Is(err, ErrCOREAmbiguous) {
		t.Errorf("byte_off: %v, want ErrCOREAmbiguous", err)
	}
	// They agree on existence.
	if fx := relocate(t, COREFieldExists, local, target, lS, "0:0"); fx.Target != 1 {
		t.Errorf("field_exists: %+v", fx)
	}
	// Different sizes: different type_size.
	if _, err := CORERelocate(CORERelo{TypeID: lS, Access: "0", Kind: CORETypeSize}, local, target); !errors.Is(err, ErrCOREAmbiguous) {
		t.Errorf("type_size: %v, want ErrCOREAmbiguous", err)
	}

	// A candidate without the field does not count; the other decides.
	tb = newBuilder()
	tInt = tb.int("int", 4)
	tb.strct(KindStruct, "dup", 8, m{"other", tInt, 0})
	tb.strct(KindStruct, "dup", 16, m{"v", tInt, 64})
	target = tb.spec(t)
	if fx := relocate(t, COREFieldByteOffset, local, target, lS, "0:0"); fx.Target != 8 {
		t.Errorf("one matching candidate: %+v", fx)
	}

	// The same struct twice, as an old pahole wrote kernel BTF: fields agree,
	// but the type ID has two answers, which is ambiguous as for loaders.
	tb = newBuilder()
	tInt = tb.int("int", 4)
	tb.strct(KindStruct, "dup", 8, m{"v", tInt, 32})
	tb.strct(KindStruct, "dup", 8, m{"v", tInt, 32})
	target = tb.spec(t)
	if _, err := CORERelocate(CORERelo{TypeID: lS, Access: "0", Kind: CORETypeIDTarget}, local, target); !errors.Is(err, ErrCOREAmbiguous) {
		t.Errorf("duplicate struct type id: %v, want ErrCOREAmbiguous", err)
	}
	if fx := relocate(t, COREFieldByteOffset, local, target, lS, "0:0"); fx.Target != 4 {
		t.Errorf("duplicate struct field: %+v", fx)
	}
}

// TestCORETypes covers the type relocations.
func TestCORETypes(t *testing.T) {
	lb := newBuilder()
	lInt, lChar := lb.int("int", 4), lb.int("char", 1)
	lStr := lb.strct(KindStruct, "s", 8, m{"a", lInt, 0}, m{"c", lChar, 32})
	lTd := lb.ref(KindTypedef, "s_t", lStr)
	lPtr := lb.ptr(lStr)
	lProtoPtr := lb.ptr(lb.proto(lInt, [2]any{"x", lInt}))
	lFwd := lb.fwd("opaque")
	lEnum := lb.enum("e", "A", "B")
	lMissing := lb.strct(KindStruct, "gone", 4, m{"a", lInt, 0})
	lWrongKind := lb.strct(KindUnion, "s", 8, m{"a", lInt, 0})
	_ = lPtr
	_ = lProtoPtr
	_ = lFwd
	local := lb.spec(t)

	tb := newBuilder()
	tInt, tChar, tLong := tb.int("int", 4), tb.int("char", 1), tb.sint("long", 8)
	tStr := tb.strct(KindStruct, "s", 24, m{"a", tLong, 0}, m{"extra", tInt, 64}, m{"c", tChar, 96})
	tTd := tb.ref(KindTypedef, "s_t", tStr)
	tb.enum("e", "A", "B", "C")
	tb.strct(KindStruct, "s2", 4, m{"a", tInt, 0})
	target := tb.spec(t)

	check := func(kind COREKind, id uint32, wantLocal, wantTarget uint64, wantID uint32) {
		t.Helper()
		fx := relocate(t, kind, local, target, id, "0")
		if fx.Poison || fx.Local != wantLocal || fx.Target != wantTarget || fx.TargetID != wantID {
			t.Errorf("%v of %d: %+v, want local %d target %d id %d", kind, id, fx, wantLocal, wantTarget, wantID)
		}
	}
	check(CORETypeExists, lStr, 1, 1, tStr)
	check(CORETypeSize, lStr, 8, 24, tStr)
	check(CORETypeIDLocal, lStr, uint64(lStr), uint64(lStr), 0)
	check(CORETypeIDTarget, lStr, uint64(lStr), uint64(tStr), tStr)
	// A typedef is its own type, sized as what it names.
	check(CORETypeExists, lTd, 1, 1, tTd)
	check(CORETypeSize, lTd, 8, 24, tTd)
	check(CORETypeIDTarget, lTd, uint64(lTd), uint64(tTd), tTd)
	// type_matches: the target struct has every member of the local one, with
	// compatible types, so it matches although it is larger.
	check(CORETypeMatches, lStr, 1, 1, tStr)

	// Missing types: existence is 0, the rest is poisoned.
	if fx := relocate(t, CORETypeExists, local, target, lMissing, "0"); fx.Poison || fx.Target != 0 || fx.Local != 1 {
		t.Errorf("type_exists of a missing type: %+v", fx)
	}
	if fx := relocate(t, CORETypeMatches, local, target, lMissing, "0"); fx.Poison || fx.Target != 0 {
		t.Errorf("type_matches of a missing type: %+v", fx)
	}
	for _, k := range []COREKind{CORETypeSize, CORETypeIDTarget} {
		if fx := relocate(t, k, local, target, lMissing, "0"); !fx.Poison {
			t.Errorf("%v of a missing type: %+v", k, fx)
		}
	}
	// Another kind of the same name is not a candidate.
	if fx := relocate(t, CORETypeExists, local, target, lWrongKind, "0"); fx.Target != 0 {
		t.Errorf("union s vs struct s: %+v", fx)
	}
	// Enums match whatever their number of enumerators, but not when the
	// target lacks one the local type has.
	if fx := relocate(t, CORETypeMatches, local, target, lEnum, "0"); fx.Target != 1 {
		t.Errorf("enum matches: %+v", fx)
	}
	// type_matches fails when a member type differs in kind or is missing.
	tb = newBuilder()
	tInt = tb.int("int", 4)
	tb.strct(KindStruct, "s", 8, m{"a", tb.ptr(tInt), 0}, m{"c", tInt, 64})
	tb.enum("e", "A")
	target = tb.spec(t)
	if fx := relocate(t, CORETypeMatches, local, target, lStr, "0"); fx.Target != 0 || fx.Poison {
		t.Errorf("type_matches with a pointer for an int: %+v", fx)
	}
	if fx := relocate(t, CORETypeExists, local, target, lStr, "0"); fx.Target != 1 {
		t.Errorf("type_exists is name and kind only at the top: %+v", fx)
	}
	if fx := relocate(t, CORETypeMatches, local, target, lEnum, "0"); fx.Target != 0 {
		t.Errorf("enum missing an enumerator matches: %+v", fx)
	}
}

// TestCORETypeCompat checks the compatibility of members of different shapes
// during field relocation.
func TestCORETypeCompat(t *testing.T) {
	lb := newBuilder()
	lInt, lChar := lb.int("int", 4), lb.int("char", 1)
	lPtrStruct := lb.fwd("node")
	lNode := lb.strct(KindStruct, "node", 16, m{"next", lb.ptr(lPtrStruct), 0}, m{"name", lb.array(lChar, lInt, 4), 64})
	lVoid := lb.ptr(0)
	lHolder := lb.strct(KindStruct, "holder", 16, m{"v", lVoid, 0}, m{"fn", lb.ptr(lb.proto(lInt, [2]any{"a", lInt})), 64})
	local := lb.spec(t)

	tb := newBuilder()
	tInt, tChar := tb.int("int", 4), tb.int("char", 1)
	tNode := tb.strct(KindStruct, "node", 16, m{"next", 0, 0}, m{"name", tb.array(tChar, tInt, 8), 64})
	_ = tNode
	tb.strct(KindStruct, "holder", 16, m{"v", tb.ptr(tInt), 0}, m{"fn", tb.ptr(tb.proto(tInt, [2]any{"a", tInt}, [2]any{"b", tInt})), 64})
	target := tb.spec(t)

	// "next" is a pointer to a struct locally and an int-typed hole in the
	// target (type 0 is void): not compatible, so the field is "missing".
	if fx := relocate(t, COREFieldByteOffset, local, target, lNode, "0:0"); !fx.Poison {
		t.Errorf("next: %+v, want poison", fx)
	}
	// name[8] vs name[4]: arrays are compatible by element.
	if fx := relocate(t, COREFieldByteSize, local, target, lNode, "0:1"); fx.Poison || fx.Local != 4 || fx.Target != 8 {
		t.Errorf("name: %+v", fx)
	}
	// void * vs int *: a pointer member matches any pointer member.
	if fx := relocate(t, COREFieldByteOffset, local, target, lHolder, "0:0"); fx.Poison || fx.Target != 0 {
		t.Errorf("v: %+v, want offset 0", fx)
	}
	// Function pointers with different parameter counts are pointers too.
	if fx := relocate(t, COREFieldExists, local, target, lHolder, "0:1"); fx.Target != 1 || fx.Poison {
		t.Errorf("fn: %+v, want 1", fx)
	}
}

// TestCOREBitfields checks the offset, size and shifts of bitfields, the
// widening of the load for a field that straddles its type's alignment, and
// the shifts on a big endian target.
func TestCOREBitfields(t *testing.T) {
	mk := func(order binary.ByteOrder) (*Spec, uint32) {
		b := newBuilder()
		u32, u8 := b.int("u32", 4), b.int("u8", 1)
		s := b.strct(KindStruct, "bits", 12,
			m{"pre", u32, 0},
			bf{"f1", u32, 32, 3},
			bf{"f2", u32, 35, 5},
			bf{"f3", u32, 40, 20},
			bf{"straddle", u8, 64 + 4, 8},
			bf{"top", u32, 95, 1})
		spec := b.spec(t)
		spec.Order = order
		return spec, s
	}
	for _, tc := range []struct {
		access string
		// byte offset, byte size, lshift, rshift on a little endian target, then
		// lshift on a big endian one.
		off, sz, lshLE, rsh, lshBE uint64
	}{
		{"0:1", 4, 4, 61, 61, 32},
		{"0:2", 4, 4, 56, 59, 35},
		{"0:3", 4, 4, 36, 44, 40},
		// u8 at bit 68, 8 wide: needs bits 68..76, so the load widens to
		// 2 bytes at byte 8.
		{"0:4", 8, 2, 52, 56, 52},
		{"0:5", 8, 4, 32, 63, 63},
	} {
		le, id := mk(binary.LittleEndian)
		be, _ := mk(binary.BigEndian)
		for _, sub := range []struct {
			name  string
			kind  COREKind
			local uint64
		}{
			{"off", COREFieldByteOffset, tc.off},
			{"sz", COREFieldByteSize, tc.sz},
			{"lshift", COREFieldLShiftU64, tc.lshLE},
			{"rshift", COREFieldRShiftU64, tc.rsh},
		} {
			fx := relocate(t, sub.kind, le, le, id, tc.access)
			if fx.Local != sub.local || fx.Target != sub.local || !fx.Bitfield {
				t.Errorf("%s %s: %+v, want %d and Bitfield", tc.access, sub.name, fx, sub.local)
			}
		}
		// A little endian object against a big endian kernel: the target's
		// shifts differ, the rest does not.
		fx := relocate(t, COREFieldLShiftU64, le, be, id, tc.access)
		if fx.Local != tc.lshLE || fx.Target != tc.lshBE {
			t.Errorf("%s lshift LE->BE: %+v, want %d and %d", tc.access, fx, tc.lshLE, tc.lshBE)
		}
	}
}

// TestCORESigned checks the signedness of integers and enums, including a
// typedef and a bitfield.
func TestCORESigned(t *testing.T) {
	b := newBuilder()
	s32, u32 := b.sint("int", 4), b.int("unsigned", 4)
	td := b.ref(KindTypedef, "s32", s32)
	se := b.senum("se", "NEG", -1)
	ue := b.enum("ue", "ZERO")
	e64 := b.enum64("e64", true, "BIG", uint64(1)<<40)
	s := b.strct(KindStruct, "sg", 40,
		m{"i", s32, 0}, m{"u", u32, 32}, m{"t", td, 64}, m{"se", se, 96}, m{"ue", ue, 128}, m{"e64", e64, 192},
		bf{"sbf", s32, 256, 3})
	spec := b.spec(t)
	for i, want := range []uint64{1, 0, 1, 1, 0, 1, 1} {
		fx := relocate(t, COREFieldSigned, spec, spec, s, "0:"+string(rune('0'+i)))
		if fx.Target != want || fx.Local != want {
			t.Errorf("member %d: signed %+v, want %d", i, fx, want)
		}
	}
}

func TestCOREEnums(t *testing.T) {
	lb := newBuilder()
	lE := lb.senum("kind", "K_NEG", -5, "K_ONE", 1, "K_GONE", 9)
	lWide := lb.enum64("wide", false, "W_BIG", uint64(1)<<40, "W_X", uint64(3))
	local := lb.spec(t)

	// The target has kind as an ENUM with other values, and wide as an ENUM
	// (the compiler picked a 32-bit enum): kinds ENUM and ENUM64 are
	// interchangeable.
	tb := newBuilder()
	tE := tb.senum("kind", "K_ONE", 100, "K_NEG", -7)
	tWide := tb.enum("wide", "W_X")
	tb.enum64("wide", false, "W_BIG", uint64(1)<<41)
	target := tb.spec(t)

	for _, tc := range []struct {
		id     uint32
		access string
		kind   COREKind
		local  uint64
		target uint64
		poison bool
		tid    uint32
	}{
		{lE, "0", COREEnumvalValue, uint64(1<<64 - 5), uint64(1<<64 - 7), false, tE},
		{lE, "1", COREEnumvalValue, 1, 100, false, tE},
		{lE, "1", COREEnumvalExists, 1, 1, false, tE},
		{lE, "2", COREEnumvalExists, 1, 0, false, 0},
		{lE, "2", COREEnumvalValue, 9, 0, true, 0},
		{lWide, "1", COREEnumvalValue, 3, 0, false, tWide},
	} {
		fx := relocate(t, tc.kind, local, target, tc.id, tc.access)
		if fx.Local != tc.local || fx.Target != tc.target || fx.Poison != tc.poison || fx.TargetID != tc.tid {
			t.Errorf("%v %s: %+v, want local %#x target %#x poison %v id %d", tc.kind, tc.access, fx, tc.local, tc.target, tc.poison, tc.tid)
		}
	}
	// Two candidates with the enumerator and different values disagree.
	fx, err := CORERelocate(CORERelo{TypeID: lWide, Access: "0", Kind: COREEnumvalValue}, local, target)
	if err != nil {
		t.Fatal(err)
	}
	if fx.Target != uint64(1)<<41 {
		t.Errorf("ENUM64 value: %+v, want %#x", fx, uint64(1)<<41)
	}
}

// TestCORETypeIDLocal needs no target.
func TestCORETypeIDLocal(t *testing.T) {
	b := newBuilder()
	b.int("int", 4)
	s := b.strct(KindStruct, "s", 4, m{"a", 1, 0})
	spec := b.spec(t)
	fx, err := CORERelocate(CORERelo{TypeID: s, Access: "0", Kind: CORETypeIDLocal}, spec, nil)
	if err != nil || fx.Target != uint64(s) || fx.Poison {
		t.Errorf("%+v, %v", fx, err)
	}
	if _, err := CORERelocate(CORERelo{TypeID: s, Access: "0", Kind: CORETypeExists}, spec, nil); !errors.Is(err, ErrCOREInvalid) {
		t.Errorf("type_exists without a target: %v", err)
	}
}

func TestCOREInvalid(t *testing.T) {
	b := newBuilder()
	i := b.int("int", 4)
	arr := b.array(i, i, 3)
	s := b.strct(KindStruct, "s", 16, m{"a", i, 0}, m{"arr", arr, 32})
	e := b.enum("e", "A")
	spec := b.spec(t)
	for _, tc := range []struct {
		name string
		r    CORERelo
	}{
		{"empty access", CORERelo{TypeID: s, Access: "", Kind: COREFieldByteOffset}},
		{"not a number", CORERelo{TypeID: s, Access: "0:x", Kind: COREFieldByteOffset}},
		{"member out of range", CORERelo{TypeID: s, Access: "0:5", Kind: COREFieldByteOffset}},
		{"array out of range", CORERelo{TypeID: s, Access: "0:1:3", Kind: COREFieldByteOffset}},
		{"index into int", CORERelo{TypeID: s, Access: "0:0:0", Kind: COREFieldByteOffset}},
		{"no field", CORERelo{TypeID: s, Access: "0", Kind: COREFieldByteOffset}},
		{"root is an int", CORERelo{TypeID: i, Access: "0:0", Kind: COREFieldByteOffset}},
		{"unknown kind", CORERelo{TypeID: s, Access: "0", Kind: 99}},
		{"missing type", CORERelo{TypeID: 77, Access: "0", Kind: CORETypeSize}},
		{"void", CORERelo{TypeID: 0, Access: "0", Kind: CORETypeSize}},
		{"type access", CORERelo{TypeID: s, Access: "0:1", Kind: CORETypeSize}},
		{"enum index", CORERelo{TypeID: e, Access: "3", Kind: COREEnumvalValue}},
		{"enum of a struct", CORERelo{TypeID: s, Access: "0", Kind: COREEnumvalValue}},
		{"shift of an array", CORERelo{TypeID: s, Access: "0:1", Kind: COREFieldLShiftU64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CORERelocate(tc.r, spec, spec)
			if !errors.Is(err, ErrCOREInvalid) && !errors.Is(err, ErrMalformed) {
				t.Errorf("err = %v", err)
			}
		})
	}
	if _, err := CORERelocate(CORERelo{TypeID: s, Access: "0:0", Kind: COREFieldExists}, nil, spec); err == nil {
		t.Error("nil local BTF accepted")
	}
}

func TestCOREKindNames(t *testing.T) {
	names := make([]string, 0, 14)
	for k := COREFieldByteOffset; k <= CORETypeMatches; k++ {
		names = append(names, k.String())
	}
	if len(names) != 13 || slices.Contains(names, "unknown") || COREKind(40).String() != "unknown" {
		t.Errorf("names %v", names)
	}
}
