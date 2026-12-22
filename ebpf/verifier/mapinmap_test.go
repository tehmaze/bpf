package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// outerMap is a map of maps of the given type, with an inner array of 8 byte
// values and the flags of its template.
func outerMap(t maps.Type, innerFlags uint32) MapSpec {
	return MapSpec{Name: "outer", Type: t, KeySize: 4, ValueSize: 4, MaxEntries: 1,
		Inner: &MapSpec{Name: "inner", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 8, Flags: innerFlags}}
}

// innerLookup looks up key 0 in map 0, checks the result for null and looks
// up innerKey in the map it found. The inner lookup result is in R0. tail
// follows it.
func innerProg(innerKey int32, tail ...ebpf.Instruction) []ebpf.Instruction {
	return append(ins(
		ebpf.StW(r10, -4, 0), ebpf.StW(r10, -8, innerKey),
		ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup), // 0 to 6
		ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), // 7 to 9
		ebpf.Mov64Reg(r1, r0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.CallImm(hMapLookup), // 10 to 13
	), tail...)
}

func TestMapOfMaps(t *testing.T) {
	read := ins(ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.LdxDW(r0, r0, 0), ebpf.Exit())
	bare := ins(ebpf.LdxDW(r0, r0, 0), ebpf.Exit())
	cases := []gotoxCase{
		{name: "inner lookup and read of the value", insns: innerProg(0, read...), tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}, kernel: "6.12"},
		{name: "hash of maps", insns: innerProg(0, read...), tables: []MapSpec{outerMap(maps.TypeHashOfMaps, 0)}, kernel: "6.12"},
		{name: "on every release", insns: innerProg(0, read...), tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}, kernel: "4.19"},
		{name: "on the latest release", insns: innerProg(0, read...), tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}},
		{name: "inner value read without a null check", insns: innerProg(4, bare...), tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			kernel: "6.12", want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "inner value of any size read without a null check on 6.18", insns: innerProg(4, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000)}, kernel: "6.18",
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "inner value of any size read without a null check on 6.19", insns: innerProg(4, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000)}, kernel: "6.19", want: "not implemented"},
		{name: "inner value of any size read without a null check on 7.0", insns: innerProg(4, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000)}, kernel: "7.0", want: "not implemented"},
		{name: "inner value of any size read without a null check on 7.1", insns: innerProg(4, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000)}, kernel: "7.1",
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "inner value of any size read without a null check on 5.10", insns: innerProg(4, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000)}, kernel: "5.10",
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "inner value of a fixed size at a constant key on 6.18", insns: innerProg(0, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}, kernel: "6.18"},
		{name: "inner value of a fixed size at a constant key on 6.12", insns: innerProg(0, bare...),
			tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}, kernel: "6.12",
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "inner map used before its null check", kernel: "6.12", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.Mov64Reg(r1, r0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			want: "R1 type=map_value_or_null expected=map_ptr", kind: KindHelper},
		{name: "arithmetic on the inner map", kernel: "6.12", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r1, r0), ebpf.Add64Imm(r1, 8), ebpf.CallImm(hMapLookup),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			want: "R1 pointer arithmetic on map_ptr prohibited", kind: KindPointerArith},
		{name: "write through the inner map on 6.12", kernel: "6.12", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r1, 4), ebpf.StxDW(r0, r1, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()),
			want: "only read from bpf_array is supported", kind: KindMemAccess},
		{name: "write through the inner map on 5.4", kernel: "5.4", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r1, 4), ebpf.StxDW(r0, r1, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()),
			want: "R0 invalid mem access 'map_ptr'", kind: KindMemAccess},
		{name: "read through the inner map is left open", kernel: "6.12", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.LdxW(r1, r0, 0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()),
			want: "not implemented"},
		{name: "update of the outer map is left open", kernel: "6.12", tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.StW(r10, -8, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
				ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hMapUpdate), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			want: "not implemented"},
		{name: "outer map without a template", kernel: "6.12", tables: []MapSpec{{Name: "outer", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
			insns: innerProg(0, read...), want: "not implemented"},
		{name: "inner map that is a map of maps is left open", kernel: "6.12", tables: []MapSpec{{Name: "outer", Type: maps.TypeArrayOfMaps,
			KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: &MapSpec{Name: "nested", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1,
				Inner: &MapSpec{Name: "inner", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}}}},
			insns: innerProg(0, read...), want: "not implemented"},
		{name: "lookup result as helper memory is left open", kernel: "6.12", typ: progs.TypeSchedCLS, tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)},
			insns: ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
				ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0),
				ebpf.CallImm(hCsumDiff), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			want: "not implemented"},
	}
	runGotoxCases(t, cases)
}

// TestMapPointerNeverNull checks the branch of a null check of a map pointer
// that the kernel stops to take from Linux 6.6.
func TestMapPointerNeverNull(t *testing.T) {
	// The comparison leaves the write to R10 behind it unreachable.
	direct := ins(ebpf.Mov64Imm(r0, 0), ebpf.LdMapFD(r1, 0), ebpf.JneImm(r1, 0, 1), ebpf.Mov64Imm(r10, 0x2a), ebpf.Exit())
	viaLookup := ins(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup),
		ebpf.JeqImm(r0, 0, 2), ebpf.JneImm(r0, 0, 1), ebpf.Mov64Imm(r10, 0x2a), ebpf.Exit())
	mixed := ins(ebpf.CallImm(hKtime), ebpf.JneImm(r0, 0, 3), ebpf.LdMapFD(r1, 0), ebpf.JA(1), ebpf.Mov64Imm(r1, 5),
		ebpf.JneImm(r1, 0, 1), ebpf.Mov64Imm(r10, 0x2a), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	maps0 := []MapSpec{outerMap(maps.TypeArrayOfMaps, 0)}
	runGotoxCases(t, []gotoxCase{
		{name: "on 6.1 both branches are walked", insns: direct, tables: maps0, kernel: "6.1", want: "write to r10"},
		{name: "on 6.6 one branch is walked", insns: direct, tables: maps0, kernel: "6.6"},
		{name: "on 7.3 one branch is walked", insns: direct, tables: maps0, kernel: "7.3"},
		{name: "unprivileged on 6.1", insns: direct, tables: maps0, kernel: "6.1", opts: []Option{WithUnprivileged()}, want: "not implemented"},
		{name: "after the null check of a lookup on 6.1", insns: viaLookup, tables: maps0, kernel: "6.1", want: "write to r10"},
		{name: "after the null check of a lookup on 6.6", insns: viaLookup, tables: maps0, kernel: "6.6"},
		{name: "the pointer in one path and a scalar in the other", insns: mixed, tables: maps0, kernel: "6.6", want: "not implemented"},
	})
}

// TestMapOfMapsRuns runs an accepted lookup through a map of maps in the VM.
func TestMapOfMapsRuns(t *testing.T) {
	tmpl := maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 8}
	outer, err := maps.NewArrayOfMaps(tmpl, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	insns := innerProg(0, ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 1), ebpf.Exit(), ebpf.LdxDW(r0, r0, 0), ebpf.Exit())
	p := &Program{Instructions: insns, Type: progs.TypeSocketFilter, GPL: true, Maps: []MapSpec{mapSpecOf(outer)}}
	if _, err := Verify(p); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithMaps(outer), ebpf.WithProgramType(progs.TypeSocketFilter))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(make([]byte, 64)); err != nil || got != 0 {
		t.Fatalf("empty slot: %d, %v; want 0", got, err)
	}
	inner := maps.NewArray(8, 8)
	if err := inner.Update(make([]byte, 4), []byte{7, 0, 0, 0, 0, 0, 0, 0}, maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := outer.Set(make([]byte, 4), inner); err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(make([]byte, 64)); err != nil || got != 7 {
		t.Fatalf("filled slot: %d, %v; want 7", got, err)
	}
}

// TestMapPointerKinds checks that a pointer to an inner map and a pointer to
// a map the program names are told apart where two paths meet: from Linux
// 6.18 a lookup of a constant key in a top-level array finds a value, and in
// an inner array it does so only when the arrays all have the same size.
func TestMapPointerKinds(t *testing.T) {
	top := MapSpec{Name: "inner", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 8}
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -8, 0), ebpf.CallImm(hKtime))
		a.Jump(ebpf.JneImm(r0, 0, 0), "inner")
		a.Emit(ebpf.LdMapFD(r6, 1))
		a.Jump(ebpf.JA(0), "join")
		a.Label("inner")
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.CallImm(hMapLookup))
		a.Jump(ebpf.JneImm(r0, 0, 0), "found")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("found")
		a.Emit(ebpf.Mov64Reg(r6, r0))
		a.Label("join")
		a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.CallImm(hMapLookup), ebpf.LdxDW(r0, r0, 0), ebpf.Exit())
	})
	runGotoxCases(t, []gotoxCase{
		{name: "top-level and inner arrays meet on 6.18", kernel: "6.18", insns: insns, tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0), top}},
		{name: "top-level array and inner array of any size meet on 6.18", kernel: "6.18", insns: insns, tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0x1000), top},
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
		{name: "top-level and inner arrays meet on 6.12", kernel: "6.12", insns: insns, tables: []MapSpec{outerMap(maps.TypeArrayOfMaps, 0), top},
			want: "R0 invalid mem access 'map_value_or_null'", kind: KindMemAccess},
	})
}

// TestMalformedInstructionInCallback checks that code only a function address
// leads to counts as reachable when the walk did not take it.
func TestMalformedInstructionInCallback(t *testing.T) {
	insns := ins(ebpf.LdFunc(r1, 3), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r10, 1), ebpf.Exit())
	runGotoxCases(t, []gotoxCase{
		{name: "malformed instruction in a function that nothing calls", kernel: "6.6", insns: insns, tables: nil, want: "not implemented"},
	})
}

// TestMapsOfOneShapeAreDistinct joins two paths that hold different outer
// maps of the same shape and without a name. Their inner maps differ in the
// value size, so the path with the small value must be walked as well, in
// whichever order the walk takes them.
func TestMapsOfOneShapeAreDistinct(t *testing.T) {
	outer := func(valueSize uint32) MapSpec {
		return MapSpec{Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1,
			Inner: &MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: valueSize, MaxEntries: 1}}
	}
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 0), ebpf.CallImm(7), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "second")
		a.Emit(ebpf.LdMapFD(r1, 0))
		a.Jump(ebpf.JA(0), "join")
		a.Label("second")
		a.Emit(ebpf.LdMapFD(r1, 1))
		a.Label("join")
		a.Emit(ebpf.CallImm(1))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(1))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r1, r0, 32))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for _, tc := range []struct {
		first, second uint32
		ok            bool
	}{{64, 64, true}, {64, 8, false}, {8, 64, false}} {
		p := &Program{Instructions: insns, Type: progs.TypeSocketFilter, GPL: true, Maps: []MapSpec{outer(tc.first), outer(tc.second)}}
		_, err := Verify(p)
		var e *Error
		switch {
		case tc.ok && err != nil:
			t.Errorf("inner values of %d and %d bytes: rejected: %v", tc.first, tc.second, err)
		case !tc.ok && (!errors.As(err, &e) || e.Kind != KindMemAccess):
			t.Errorf("inner values of %d and %d bytes: got %v, want a memory access error", tc.first, tc.second, err)
		}
	}
}
