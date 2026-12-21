package testelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

const btfDir = "testdata/btf"

var (
	endians = []string{"bpfel", "bpfeb"}
	names   = []string{"basic", "errors", "globals", "mapmap", "jumptab"}
)

func fixture(name, endian string) string { return filepath.Join(btfDir, name+"."+endian) }

func mustLoad(t testing.TB, name, endian string) *Object {
	t.Helper()
	obj, err := Load(fixture(name, endian) + ".o")
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func readGolden(t testing.TB, name, endian, kind string) []string {
	t.Helper()
	b, err := os.ReadFile(fixture(name, endian) + "." + kind + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// eachFixture runs fn for every committed object, little and big endian.
func eachFixture(t *testing.T, fn func(t *testing.T, name, endian string)) {
	t.Helper()
	for _, name := range names {
		for _, endian := range endians {
			t.Run(name+"."+endian, func(t *testing.T) { fn(t, name, endian) })
		}
	}
}

var (
	btfHeader = regexp.MustCompile(`^\[(\d+)\] (\S+) '(.*)'(.*)$`)
	btfAttr   = regexp.MustCompile(`(\w+)=([^\s,]+)`)
	btfMember = regexp.MustCompile(`^\t'(.*)' type_id=(\d+)(?: bits_offset=(\d+))?$`)
	btfSec    = regexp.MustCompile(`^\ttype_id=(\d+) offset=(\d+) size=(\d+)`)
)

// TestBTFMatchesBpftool compares every parsed type with the line bpftool
// prints for it, in both byte orders.
func TestBTFMatchesBpftool(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		lines := readGolden(t, name, endian, "btf")

		wantOrder := binary.ByteOrder(binary.LittleEndian)
		if endian == "bpfeb" {
			wantOrder = binary.BigEndian
		}
		if obj.BTF.Order != wantOrder {
			t.Errorf("byte order %v, want %v", obj.BTF.Order, wantOrder)
		}

		var cur *Type
		member, sec := 0, 0
		count := 0
		for _, line := range lines {
			if m := btfHeader.FindStringSubmatch(line); m != nil {
				count++
				id, _ := strconv.Atoi(m[1])
				cur = obj.BTF.Type(uint32(id))
				member, sec = 0, 0
				if cur == nil {
					t.Fatalf("type %d missing", id)
				}
				if cur.Kind.String() != m[2] {
					t.Errorf("[%d] kind %v, want %s", id, cur.Kind, m[2])
				}
				want := m[3]
				if want == "(anon)" {
					want = ""
				}
				if cur.Name != want {
					t.Errorf("[%d] name %q, want %q", id, cur.Name, want)
				}
				checkAttrs(t, cur, m[4])
				continue
			}
			if cur == nil {
				t.Fatalf("unexpected line %q", line)
			}
			switch cur.Kind {
			case KindStruct, KindUnion:
				m := btfMember.FindStringSubmatch(line)
				if m == nil || member >= len(cur.Members) {
					t.Fatalf("[%d] member line %q", cur.ID, line)
				}
				got := cur.Members[member]
				member++
				ty, _ := strconv.Atoi(m[2])
				off, _ := strconv.Atoi(m[3])
				if got.Name != m[1] || got.Type != uint32(ty) || got.Offset != uint32(off) {
					t.Errorf("[%d] member %+v, want %q type %d offset %d", cur.ID, got, m[1], ty, off)
				}
			case KindFuncProto:
				m := btfMember.FindStringSubmatch(line)
				if m == nil || member >= len(cur.Params) {
					t.Fatalf("[%d] param line %q", cur.ID, line)
				}
				got := cur.Params[member]
				member++
				ty, _ := strconv.Atoi(m[2])
				if m[1] == "(anon)" {
					m[1] = ""
				}
				if got.Name != m[1] || got.Type != uint32(ty) {
					t.Errorf("[%d] param %+v, want %q type %d", cur.ID, got, m[1], ty)
				}
			case KindDatasec:
				m := btfSec.FindStringSubmatch(line)
				if m == nil || sec >= len(cur.Secs) {
					t.Fatalf("[%d] datasec line %q", cur.ID, line)
				}
				got := cur.Secs[sec]
				sec++
				var w [3]uint32
				for i := range w {
					v, _ := strconv.Atoi(m[i+1])
					w[i] = uint32(v)
				}
				if got != (SecInfo{Type: w[0], Offset: w[1], Size: w[2]}) {
					t.Errorf("[%d] datasec entry %+v, want %v", cur.ID, got, w)
				}
			default:
				t.Fatalf("[%d] unexpected line %q", cur.ID, line)
			}
		}
		if count != len(obj.BTF.Types)-1 {
			t.Errorf("bpftool lists %d types, parsed %d", count, len(obj.BTF.Types)-1)
		}
	})
}

// checkAttrs compares the key=value pairs of a bpftool header line.
func checkAttrs(t *testing.T, ty *Type, rest string) {
	t.Helper()
	linkage := map[string]uint32{"static": LinkageStatic, "global": LinkageGlobal, "extern": LinkageExtern}
	for _, m := range btfAttr.FindAllStringSubmatch(rest, -1) {
		k, v := m[1], m[2]
		n, numErr := strconv.ParseInt(v, 10, 64)
		var got any
		var want any = n
		switch k {
		case "type_id", "ret_type_id":
			got = int64(ty.Ref)
		case "index_type_id":
			got = int64(ty.IndexType)
		case "nr_elems":
			got = int64(ty.Nelems)
		case "size":
			got = int64(ty.Size)
		case "vlen":
			got = int64(ty.Vlen)
		case "component_idx":
			got = int64(ty.CompIdx)
		case "bits_offset":
			got = int64(ty.Offset)
		case "nr_bits":
			got = int64(ty.Bits)
		case "linkage":
			got, want = ty.Linkage, linkage[v]
		case "encoding":
			enc := map[string]uint32{"(none)": 0, "SIGNED": 1, "CHAR": 2, "BOOL": 4}
			got, want = ty.Encoding, enc[v]
		default:
			t.Errorf("[%d] bpftool attribute %s=%s is not covered", ty.ID, k, v)
			continue
		}
		if k != "linkage" && k != "encoding" && numErr != nil {
			t.Errorf("[%d] attribute %s=%s is not a number", ty.ID, k, v)
			continue
		}
		if got != want {
			t.Errorf("[%d] %v %q: %s = %v, want %v", ty.ID, ty.Kind, ty.Name, k, got, want)
		}
	}
}

func TestMaps(t *testing.T) {
	const (
		array, hash, progArray  = 2, 1, 3
		arrayOfMaps, hashOfMaps = 12, 13
		noPrealloc              = 1
	)
	want := map[string][]MapDef{
		"basic": {
			{Name: "arr", Type: array, KeySize: 4, ValueSize: 8, MaxEntries: 4},
			{Name: "hash_typed", Type: hash, KeySize: 4, ValueSize: 16, MaxEntries: 16, Flags: noPrealloc},
			{Name: "hash_sized", Type: hash, KeySize: 12, ValueSize: 24, MaxEntries: 8},
			{Name: "by_mac", Type: hash, KeySize: 6, ValueSize: 16, MaxEntries: 3},
			{Name: "progs", Type: progArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		},
		"errors": {
			{Name: "slot", Type: array, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		},
		"globals": nil,
		"jumptab": nil,
		"mapmap": {
			{Name: "inner_a", Type: array, KeySize: 4, ValueSize: 8, MaxEntries: 2},
			{Name: "inner_b", Type: array, KeySize: 4, ValueSize: 8, MaxEntries: 2},
			{Name: "outer_static", Type: hashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4,
				Inner: &MapDef{Type: array, KeySize: 4, ValueSize: 8, MaxEntries: 2},
				Slots: []MapSlot{{Index: 0, Func: "inner_a"}, {Index: 3, Func: "inner_b"}}},
			{Name: "outer_dyn", Type: arrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2,
				Inner: &MapDef{Type: hash, KeySize: 4, ValueSize: 2, MaxEntries: 8}},
			{Name: "progs", Type: progArray, KeySize: 4, ValueSize: 4, MaxEntries: 4,
				Slots: []MapSlot{{Index: 1, Func: "prog_a"}, {Index: 2, Func: "prog_b"}}},
		},
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		var got []MapDef
		obj := mustLoad(t, name, endian)
		for _, m := range obj.Maps {
			if m.Internal || m.Owner != "" { // BTF maps only
				continue
			}
			// Slots name their target, whatever its index and kind: a
			// program by Func, an inner map by its name in Func too.
			m.Slots = slices.Clone(m.Slots)
			for i, sl := range m.Slots {
				if (sl.Map >= 0) == (sl.Func != "") {
					t.Errorf("%s slot %d: Map %d and Func %q name both or neither", m.Name, sl.Index, sl.Map, sl.Func)
				}
				if sl.Map >= 0 {
					m.Slots[i] = MapSlot{Index: sl.Index, Func: obj.Maps[sl.Map].Name}
				} else {
					m.Slots[i].Map = 0
				}
			}
			// Value names a type of the value's size; which ID it has
			// depends on the compiler.
			valueTyped(t, obj, &m)
			got = append(got, m)
		}
		// The order is the linker's; the definitions are the source's.
		slices.SortFunc(got, func(a, b MapDef) int { return strings.Compare(a.Name, b.Name) })
		w := slices.Clone(want[name])
		slices.SortFunc(w, func(a, b MapDef) int { return strings.Compare(a.Name, b.Name) })
		if !reflect.DeepEqual(got, w) {
			t.Errorf("maps:\n got %+v\nwant %+v", got, w)
		}
	})
}

// memLine matches a sub-64-bit load or store.
var memLine = regexp.MustCompile(`\*\(u(8|16|32) \*\)`)

// memRegs spells the data register of narrow loads and stores as rN. Newer
// LLVMs print it as wN under alu32 (-mcpu=v3); the 19.1 of the pinned image
// does not. The instruction is the same.
func memRegs(s string) string {
	if !memLine.MatchString(s) {
		return s
	}
	return regexp.MustCompile(`\bw(\d+)\b`).ReplaceAllString(s, "r$1")
}

// objdumpFunc is one function of the golden llvm-objdump listing: its section,
// instruction text and the relocation lines that follow instructions. the golden llvm-objdump listing into per-function
// instruction text and the relocation lines that follow instructions.
type objdumpFunc struct {
	section string
	slot0   int
	text    []string
	relocs  map[int][2]string // instruction index -> {type, symbol}
}

var (
	odSection = regexp.MustCompile(`^Disassembly of section (.*):$`)
	odLabel   = regexp.MustCompile(`^[0-9a-f]{16} <(.*)>:$`)
	odInsn    = regexp.MustCompile(`^\s+(\d+):\t(.*)$`)
	odReloc   = regexp.MustCompile(`^\t\t[0-9a-f]{16}:  (R_BPF_\w+)\t(.*)$`)
	odTarget  = regexp.MustCompile(`\s*<[^<>]*>$`)
	odSpaces  = regexp.MustCompile(`\s+`)
)

// readObjdump splits the listing at the labels in funcs.
func readObjdump(t *testing.T, lines []string, funcs map[string]bool) map[string]*objdumpFunc {
	t.Helper()
	out := map[string]*objdumpFunc{}
	var section string
	var cur *objdumpFunc
	for _, line := range lines {
		if m := odSection.FindStringSubmatch(line); m != nil {
			section, cur = m[1], nil
			continue
		}
		if m := odLabel.FindStringSubmatch(line); m != nil {
			if funcs[m[1]] {
				cur = &objdumpFunc{section: section, slot0: -1, relocs: map[int][2]string{}}
				out[m[1]] = cur
			}
			continue
		}
		if cur == nil {
			continue
		}
		if m := odInsn.FindStringSubmatch(line); m != nil {
			slot, _ := strconv.Atoi(m[1])
			if cur.slot0 < 0 {
				cur.slot0 = slot
			}
			txt := odSpaces.ReplaceAllString(odTarget.ReplaceAllString(m[2], ""), " ")
			cur.text = append(cur.text, strings.TrimSpace(txt))
		} else if m := odReloc.FindStringSubmatch(line); m != nil {
			cur.relocs[len(cur.text)-1] = [2]string{m[1], m[2]}
		}
	}
	return out
}

// btfFuncs lists the FUNC names bpftool reports that are defined here.
func btfFuncs(lines []string) map[string]bool {
	out := map[string]bool{}
	for _, l := range lines {
		if m := btfHeader.FindStringSubmatch(l); m != nil && m[2] == "FUNC" && !strings.Contains(m[4], "linkage=extern") {
			out[m[3]] = true
		}
	}
	return out
}

func TestFuncsMatchObjdump(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		want := readObjdump(t, readGolden(t, name, endian, "objdump"), btfFuncs(readGolden(t, name, endian, "btf")))
		if len(obj.Funcs) != len(want) {
			t.Errorf("%d functions, objdump has %d", len(obj.Funcs), len(want))
		}
		for _, f := range obj.Funcs {
			w := want[f.Name]
			if w == nil {
				t.Errorf("function %q is not in the objdump", f.Name)
				continue
			}
			if f.Section != w.section {
				t.Errorf("%s: section %q, objdump says %q", f.Name, f.Section, w.section)
			}
			if len(f.Raw) != len(w.text) {
				t.Errorf("%s: %d instructions, objdump lists %d", f.Name, len(f.Raw), len(w.text))
				continue
			}
			for i, ins := range f.Raw {
				if w.text[i] == "" {
					// llvm-objdump prints gotox as <unknown>: opcode
					// BPF_JMP|BPF_JA|BPF_X with no other field set.
					if ins.Op != 0x0d || ins.Dst != 0 || ins.Src != 0 || ins.Off != 0 || ins.Imm != 0 {
						t.Errorf("%s insn %d: %v, objdump has no text for it", f.Name, i, ins)
					}
					continue
				}
				if got := memRegs(ins.String()); got != memRegs(w.text[i]) {
					t.Errorf("%s insn %d: %q, objdump says %q", f.Name, i, got, w.text[i])
				}
			}
		}
	})
}

// TestRelocationsMatchObjdump checks that every relocation the objdump lists
// has taken effect in the linked program.
func TestRelocationsMatchObjdump(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		want := readObjdump(t, readGolden(t, name, endian, "objdump"), btfFuncs(readGolden(t, name, endian, "btf")))
		mapByName := map[string]int{}
		for i, m := range obj.Maps {
			mapByName[m.Name] = i
		}
		checked := 0
		for _, f := range obj.Funcs {
			if f.Err != nil {
				continue
			}
			slotAt := make([]int, len(f.Insns)+1)
			for i, ins := range f.Insns {
				slotAt[i+1] = slotAt[i] + ins.Slots()
			}
			for i, r := range want[f.Name].relocs {
				typ, sym := r[0], r[1]
				ins := f.Insns[i]
				switch typ {
				case "R_BPF_64_64":
					mi, ok := mapByName[sym]
					if !ok || obj.Maps[mi].Internal {
						continue // global data and jump tables: see data_test.go
					}
					if ins.Op != ebpf.OpLdImm64 || ins.Src != ebpf.PseudoMapFD || int(ins.Imm) != mi {
						t.Errorf("%s insn %d: %v, want a load of map %q (index %d)", f.Name, i, ins, sym, mi)
					}
					if !slices.Contains(f.Maps, mi) {
						t.Errorf("%s: Maps %v lacks %q", f.Name, f.Maps, sym)
					}
				case "R_BPF_64_32":
					callee := obj.Func(sym)
					if callee == nil {
						continue // .text section symbol: covered by TestLinkedSubprograms
					}
					target := slotAt[i] + int(ins.Imm) + 1
					j := slices.Index(slotAt, target)
					if j < 0 || j >= len(f.Insns) || f.Insns[j].String() != callee.Raw[0].String() || !slices.Contains(f.Subprogs, sym) {
						t.Errorf("%s insn %d: call does not land on the appended copy of %s", f.Name, i, sym)
					}
				}
				checked++
			}
		}
		if checked == 0 && name != "globals" && name != "jumptab" {
			t.Error("no relocation was checked")
		}
	})
}

func TestFuncMetadata(t *testing.T) {
	type meta struct {
		section string
		linkage uint32
		tags    []string
	}
	want := map[string]meta{
		"sock_const": {"socket", LinkageGlobal, []string{"comment:test_description=constant", "comment:test_expect_success", "comment:test_retval=42"}},
		"xdp_hash_miss": {"xdp", LinkageGlobal, []string{
			"comment:test_description=hash lookup miss", "comment:test_expect_failure", "comment:test_expect_msg=expected failure message"}},
		"tc_by_mac": {"tc", LinkageGlobal, []string{"comment:test_expect_success", "comment:test_retval=0"}},
		"sub_inner": {".text", LinkageStatic, nil},
		"mix":       {".text", LinkageStatic, nil},
		"c_mix":     {"socket", LinkageGlobal, []string{"comment:test_description=compiled C with a subprogram", "comment:test_expect_success", "comment:test_retval=55"}},
	}
	eachFixture(t, func(t *testing.T, _, endian string) {
		obj := mustLoad(t, "basic", endian)
		for name, w := range want {
			f := obj.Func(name)
			if f == nil {
				t.Errorf("function %q missing", name)
				continue
			}
			tags := slices.Clone(f.Tags)
			slices.Sort(tags)
			if f.Section != w.section || f.Linkage != w.linkage || !slices.Equal(tags, w.tags) {
				t.Errorf("%s: section %q linkage %d tags %q, want %+v", name, f.Section, f.Linkage, tags, w)
			}
			if f.IsSubprogram() != (w.section == ".text") {
				t.Errorf("%s: IsSubprogram = %v", name, f.IsSubprogram())
			}
		}
	})
}

func TestLinkedSubprograms(t *testing.T) {
	// Callees in discovery order, and the linked length: the function's own
	// body plus one copy of each callee.
	want := map[string][]string{
		"sock_const":  nil,
		"sock_sub":    {"sub_double"},
		"sock_nested": {"sub_outer", "sub_inner"},
		"sock_shared": {"sub_inner", "sub_outer"},
		"c_mix":       {"mix"},
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "basic" {
			t.Skip()
		}
		obj := mustLoad(t, name, endian)
		for fn, subs := range want {
			f := obj.Func(fn)
			if f.Err != nil {
				t.Errorf("%s: %v", fn, f.Err)
				continue
			}
			if !slices.Equal(f.Subprogs, subs) {
				t.Errorf("%s: subprograms %v, want %v", fn, f.Subprogs, subs)
			}
			n := len(f.Raw)
			for _, s := range subs {
				n += len(obj.Func(s).Raw)
			}
			if len(f.Insns) != n {
				t.Errorf("%s: %d instructions, want %d (each callee once)", fn, len(f.Insns), n)
			}
		}
	})
}

func TestPerFunctionErrors(t *testing.T) {
	sentinels := []error{ErrCORE, ErrKfunc, ErrKsym, ErrGlobalData, ErrUnsupportedReloc, ErrUnsupportedMap}
	want := map[string]error{
		"ok_const":      nil,
		"ok_sub":        nil,
		"ok_map":        nil,
		"plain_sub":     nil,
		"core_user":     ErrCORE,
		"kfunc_user":    ErrKfunc,
		"ksym_user":     ErrKsym,
		"kconfig_user":  ErrGlobalData, // an extern: its value is not in the object
		"bss_user":      nil,
		"rodata_user":   nil,
		"bump":          nil,
		"via_data_sub":  nil,
		"callback_user": nil, // the address of a function is a PseudoFunc load
		"callback":      nil,
		"jt_bad":        ErrUnsupportedReloc,
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "errors" {
			t.Skip()
		}
		obj := mustLoad(t, name, endian) // a bad function does not fail the object
		if len(obj.Funcs) != len(want) {
			t.Errorf("%d functions, want %d", len(obj.Funcs), len(want))
		}
		for fn, w := range want {
			f := obj.Func(fn)
			if f == nil {
				t.Errorf("function %q missing", fn)
				continue
			}
			if w == nil {
				if f.Err != nil || f.Insns == nil {
					t.Errorf("%s: err %v, insns %d; want a loadable function", fn, f.Err, len(f.Insns))
				}
				continue
			}
			if f.Insns != nil {
				t.Errorf("%s: has instructions despite its error", fn)
			}
			for _, s := range sentinels {
				if got := errors.Is(f.Err, s); got != errors.Is(w, s) {
					t.Errorf("%s: errors.Is(%v) = %v; error is %v", fn, s, got, f.Err)
				}
			}
		}
	})
}

func TestCoreRelos(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		if name != "errors" {
			if len(obj.CoreRelos) != 0 {
				t.Errorf("%s has CO-RE relocations: %+v", name, obj.CoreRelos)
			}
			return
		}
		// The objdump annotates the record: "CO-RE <byte_off> [23] struct task_like::tgid (0:1)".
		var access string
		for _, l := range readGolden(t, name, endian, "objdump") {
			if i := strings.Index(l, "CO-RE "); i >= 0 {
				access = l[strings.LastIndex(l, "(")+1 : len(l)-1]
			}
		}
		if len(obj.CoreRelos) != 1 || obj.CoreRelos[0].Access != access || obj.CoreRelos[0].Section != "socket" {
			t.Errorf("CO-RE records %+v, want one with access %q in socket", obj.CoreRelos, access)
		}
	})
}

// TestEndiannessAgree checks that the big- and little-endian builds of one
// source load to the same instructions.
func TestEndiannessAgree(t *testing.T) {
	for _, name := range names {
		le, be := mustLoad(t, name, "bpfel"), mustLoad(t, name, "bpfeb")
		if len(le.Funcs) != len(be.Funcs) {
			t.Fatalf("%s: %d vs %d functions", name, len(le.Funcs), len(be.Funcs))
		}
		for i, f := range le.Funcs {
			g := be.Funcs[i]
			if f.Name != g.Name || !reflect.DeepEqual(f.Insns, g.Insns) || !reflect.DeepEqual(f.Tags, g.Tags) {
				t.Errorf("%s.%s differs between byte orders", name, f.Name)
			}
		}
		// The initial values of global data are in the byte order of the
		// object; everything else must agree.
		strip := func(ms []MapDef) []MapDef {
			out := slices.Clone(ms)
			for i := range out {
				out[i].Init = nil
			}
			return out
		}
		if !reflect.DeepEqual(strip(le.Maps), strip(be.Maps)) {
			t.Errorf("%s: maps differ between byte orders", name)
		}
	}
}

func TestMalformedBTF(t *testing.T) {
	good := btfSection(t, "basic", "bpfel")
	cases := map[string][]byte{
		"empty":        nil,
		"short":        good[:10],
		"bad magic":    append([]byte{0, 0}, good[2:]...),
		"truncated":    good[:len(good)/2],
		"huge hdr_len": withU32(good, 4, 1<<31),
	}
	for name, data := range cases {
		if _, err := ParseBTF(data); !errors.Is(err, ErrMalformedBTF) {
			t.Errorf("%s: err = %v, want ErrMalformedBTF", name, err)
		}
	}
}

func withU32(b []byte, off int, v uint32) []byte {
	c := slices.Clone(b)
	binary.LittleEndian.PutUint32(c[off:], v)
	return c
}

func btfSection(t testing.TB, name, endian string) []byte {
	t.Helper()
	f, err := elf.Open(fixture(name, endian) + ".o")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	s := f.Section(".BTF")
	if s == nil {
		t.Fatal("no .BTF")
	}
	b, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzParseBTF checks that arbitrary bytes never panic the BTF readers and
// that what parses can be walked.
func FuzzParseBTF(f *testing.F) {
	for _, name := range names {
		for _, endian := range endians {
			f.Add(btfSection(f, name, endian))
			if o, err := elf.Open(fixture(name, endian) + ".o"); err == nil {
				if s := o.Section(".BTF.ext"); s != nil {
					if b, err := s.Data(); err == nil {
						f.Add(b)
					}
				}
				_ = o.Close()
			}
		}
	}
	f.Add([]byte{0x9f, 0xeb, 1, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := ParseBTF(data)
		if err != nil {
			// The same bytes as .BTF.ext must not panic either.
			_, _ = ParseBTFExt(data, &BTF{Order: binary.LittleEndian})
			return
		}
		for id := range b.Types {
			ty := b.Type(uint32(id))
			_ = ty.String()
			_, _ = b.Sizeof(uint32(id))
			_ = b.Strip(uint32(id))
			_ = b.DeclTags(uint32(id))
		}
		_ = b.Func("x")
		_ = b.Datasec(".maps")
		_, _ = ParseCoreRelos(data, b)
		_, _ = ParseBTFExt(data, b)
		if len(b.Types) > len(data)/4+1 {
			t.Errorf("%d types from %d bytes", len(b.Types), len(data))
		}
	})
}

// FuzzLoad checks that a damaged object never panics the loader: the fixtures
// are the seeds, and anything that loads must hold together.
func FuzzLoad(f *testing.F) {
	for _, name := range names {
		for _, endian := range endians {
			b, err := os.ReadFile(fixture(name, endian) + ".o")
			if err != nil {
				f.Fatal(err)
			}
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ef, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return
		}
		obj, err := load(ef)
		if err != nil {
			return
		}
		for _, fn := range obj.Funcs {
			if fn.Err == nil && len(fn.Insns) < len(fn.Raw) {
				t.Fatalf("%s: %d instructions linked from %d", fn.Name, len(fn.Insns), len(fn.Raw))
			}
			for _, mi := range fn.Maps {
				if mi < 0 || mi >= len(obj.Maps) {
					t.Fatalf("%s: map index %d of %d", fn.Name, mi, len(obj.Maps))
				}
			}
		}
	})
}

// valueTyped checks that the Value of m and of its inner map, when set,
// names a type of ValueSize bytes, and clears it.
func valueTyped(t *testing.T, obj *Object, m *MapDef) {
	t.Helper()
	if m.Value != 0 {
		if n, err := obj.BTF.Sizeof(m.Value); err != nil || n != m.ValueSize {
			t.Errorf("%s: value type %d has size %d (%v), want %d", m.Name, m.Value, n, err, m.ValueSize)
		}
		m.Value = 0
	}
	if m.Inner != nil {
		in := *m.Inner
		valueTyped(t, obj, &in)
		m.Inner = &in
	}
}
