package object

import (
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
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// btfDir holds the clang objects, with the goldens that bpftool and
// llvm-objdump print for them. The directory belongs to internal/testelf.
const btfDir = "../../internal/testelf/testdata/btf"

var (
	endians = []string{"bpfel", "bpfeb"}
	names   = []string{"basic", "errors", "globals", "mapmap", "jumptab"}
)

func fixture(name, endian string) string { return filepath.Join(btfDir, name+"."+endian) }

func mustLoad(t testing.TB, name, endian string) *Collection {
	t.Helper()
	c, err := LoadFile(fixture(name, endian) + ".o")
	if err != nil {
		t.Fatal(err)
	}
	return c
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

var btfHeader = regexp.MustCompile(`^\[(\d+)\] (\S+) '(.*)'(.*)$`)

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

// objdumpFunc is one function of the golden llvm-objdump listing: its
// section, instruction text and the relocation lines that follow
// instructions.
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

// btfFuncIDs returns the type ID of each FUNC bpftool lists.
func btfFuncIDs(lines []string) map[string]uint32 {
	out := map[string]uint32{}
	for _, l := range lines {
		if m := btfHeader.FindStringSubmatch(l); m != nil && m[2] == "FUNC" {
			id, _ := strconv.Atoi(m[1])
			out[m[3]] = uint32(id)
		}
	}
	return out
}

// objdumpOf reads the golden listing of a fixture.
func objdumpOf(t *testing.T, name, endian string) map[string]*objdumpFunc {
	t.Helper()
	return readObjdump(t, readGolden(t, name, endian, "objdump"), btfFuncs(readGolden(t, name, endian, "btf")))
}

// declTags returns the DECL_TAG strings of the function in the object's BTF,
// such as "comment:test_retval=42".
func declTags(c *Collection, fn string) []string {
	if c.BTF == nil {
		return nil
	}
	f := c.BTF.Func(fn)
	if f == nil {
		return nil
	}
	return c.BTF.DeclTags(f.ID)
}

func slotsOf(insns []ebpf.Instruction) int {
	n := 0
	for _, i := range insns {
		n += i.Slots()
	}
	return n
}

// slotIndex returns the index of the instruction that starts at slot, or -1.
func slotIndex(insns []ebpf.Instruction, slot int) int {
	s := 0
	for i, ins := range insns {
		if s == slot {
			return i
		}
		s += ins.Slots()
	}
	return -1
}

func TestMaps(t *testing.T) {
	const (
		array, hash, progArray  = maps.TypeArray, maps.TypeHash, maps.TypeProgArray
		arrayOfMaps, hashOfMaps = maps.TypeArrayOfMaps, maps.TypeHashOfMaps
		noPrealloc              = 1
	)
	want := map[string][]MapSpec{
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
				Inner: &MapSpec{Type: array, KeySize: 4, ValueSize: 8, MaxEntries: 2},
				Slots: []MapSlot{{Index: 0, Program: "inner_a"}, {Index: 3, Program: "inner_b"}}},
			{Name: "outer_dyn", Type: arrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2,
				Inner: &MapSpec{Type: hash, KeySize: 4, ValueSize: 2, MaxEntries: 8}},
			{Name: "progs", Type: progArray, KeySize: 4, ValueSize: 4, MaxEntries: 4,
				Slots: []MapSlot{{Index: 1, Program: "prog_a"}, {Index: 2, Program: "prog_b"}}},
		},
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		var got []MapSpec
		c := mustLoad(t, name, endian)
		for _, m := range c.Maps {
			if m.Internal || m.Owner != "" { // BTF maps only
				continue
			}
			if m.Err != nil {
				t.Errorf("map %s: %v", m.Name, m.Err)
			}
			// __type(key, ...) and __type(value, ...) give BTF types;
			// key_size and value_size do not.
			if typed := m.Name == "hash_typed" || m.Name == "arr"; typed && (m.Key == 0 || m.Value == 0) {
				t.Errorf("map %s: key type %d, value type %d", m.Name, m.Key, m.Value)
			}
			if m.Name == "hash_sized" && (m.Key != 0 || m.Value != 0) {
				t.Errorf("map %s: key type %d, value type %d, want none", m.Name, m.Key, m.Value)
			}
			cp := *m
			// The BTF IDs of key and value depend on the object.
			cp.Key, cp.Value = 0, 0
			if cp.Inner != nil {
				in := *cp.Inner
				in.Key, in.Value = 0, 0
				cp.Inner = &in
			}
			// Slots name their target, whatever its index and kind: a
			// program or an inner map, by name, in Program.
			cp.Slots = slices.Clone(cp.Slots)
			for i, sl := range cp.Slots {
				if (sl.Map >= 0) == (sl.Program != "") {
					t.Errorf("%s slot %d: Map %d and Program %q name both or neither", m.Name, sl.Index, sl.Map, sl.Program)
				}
				if sl.Map >= 0 {
					cp.Slots[i] = MapSlot{Index: sl.Index, Program: c.Maps[sl.Map].Name}
				} else {
					cp.Slots[i].Map = 0
				}
			}
			got = append(got, cp)
		}
		// The order is the linker's; the definitions are the source's.
		slices.SortFunc(got, func(a, b MapSpec) int { return strings.Compare(a.Name, b.Name) })
		w := slices.Clone(want[name])
		slices.SortFunc(w, func(a, b MapSpec) int { return strings.Compare(a.Name, b.Name) })
		if !reflect.DeepEqual(got, w) {
			t.Errorf("maps:\n got %+v\nwant %+v", got, w)
		}
	})
}

func TestFuncsMatchObjdump(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		want := objdumpOf(t, name, endian)
		n := 0
		for fn, w := range want {
			if w.section != ".text" {
				n++
				if c.Program(fn) == nil {
					t.Errorf("program %q of the objdump is missing", fn)
				}
			} else if c.Program(fn) != nil {
				t.Errorf("%q is a subprogram in .text, not a program", fn)
			}
		}
		if len(c.Programs) != n {
			t.Errorf("%d programs, objdump has %d outside .text", len(c.Programs), n)
		}
		for _, p := range c.Programs {
			w := want[p.Name]
			if w == nil {
				t.Errorf("program %q is not in the objdump", p.Name)
				continue
			}
			if p.Section != w.section {
				t.Errorf("%s: section %q, objdump says %q", p.Name, p.Section, w.section)
			}
			if len(p.Raw) != len(w.text) {
				t.Errorf("%s: %d instructions, objdump lists %d", p.Name, len(p.Raw), len(w.text))
				continue
			}
			for i, ins := range p.Raw {
				if w.text[i] == "" {
					// llvm-objdump prints gotox as <unknown>: opcode
					// BPF_JMP|BPF_JA|BPF_X with no other field set.
					if ins.Op != 0x0d || ins.Dst != 0 || ins.Src != 0 || ins.Off != 0 || ins.Imm != 0 {
						t.Errorf("%s insn %d: %v, objdump has no text for it", p.Name, i, ins)
					}
					continue
				}
				if got := memRegs(ins.String()); got != memRegs(w.text[i]) {
					t.Errorf("%s insn %d: %q, objdump says %q", p.Name, i, got, w.text[i])
				}
			}
		}
	})
}

// TestRelocationsMatchObjdump checks that every relocation the objdump lists
// has taken effect in the linked program.
func TestRelocationsMatchObjdump(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		want := objdumpOf(t, name, endian)
		mapByName := map[string]int{}
		for i, m := range c.Maps {
			mapByName[m.Name] = i
		}
		checked := 0
		for _, p := range c.Programs {
			if p.Err != nil {
				continue
			}
			slotAt := make([]int, len(p.Instructions)+1)
			for i, ins := range p.Instructions {
				slotAt[i+1] = slotAt[i] + ins.Slots()
			}
			for i, r := range want[p.Name].relocs {
				typ, sym := r[0], r[1]
				ins := p.Instructions[i]
				switch typ {
				case "R_BPF_64_64":
					mi, ok := mapByName[sym]
					if !ok || c.Maps[mi].Internal {
						continue // global data and jump tables: see data_test.go
					}
					if ins.Op != ebpf.OpLdImm64 || ins.Src != ebpf.PseudoMapFD || int(ins.Imm) != mi {
						t.Errorf("%s insn %d: %v, want a load of map %q (index %d)", p.Name, i, ins, sym, mi)
					}
					if !slices.Contains(p.Maps, mi) {
						t.Errorf("%s: Maps %v lacks %q", p.Name, p.Maps, sym)
					}
				case "R_BPF_64_32":
					callee := want[sym]
					if callee == nil {
						continue // .text section symbol: covered by TestLinkedSubprograms
					}
					// The call lands on the start of the appended copy,
					// which has a func_info record for the callee.
					target := slotAt[i] + int(ins.Imm) + 1
					j := slices.Index(slotAt, target)
					rec := btf.FuncInfo{InsnOff: uint32(target), TypeID: c.BTF.Func(sym).ID}
					if j < 0 || j >= len(p.Instructions) || !slices.Contains(p.FuncInfo, rec) || !slices.Contains(p.Subprograms, sym) {
						t.Errorf("%s insn %d: call does not land on the appended copy of %s", p.Name, i, sym)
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

func TestProgramMetadata(t *testing.T) {
	type meta struct {
		section string
		typ     progs.Type
		attach  progs.AttachType
		linkage uint32
		tags    []string
	}
	want := map[string]meta{
		"sock_const": {"socket", progs.TypeSocketFilter, 0, btf.LinkageGlobal, []string{"comment:test_description=constant", "comment:test_expect_success", "comment:test_retval=42"}},
		"xdp_hash_miss": {"xdp", progs.TypeXDP, progs.AttachXDP, btf.LinkageGlobal, []string{
			"comment:test_description=hash lookup miss", "comment:test_expect_failure", "comment:test_expect_msg=expected failure message"}},
		"tc_by_mac": {"tc", progs.TypeSchedCLS, 0, btf.LinkageGlobal, []string{"comment:test_expect_success", "comment:test_retval=0"}},
		"c_mix":     {"socket", progs.TypeSocketFilter, 0, btf.LinkageGlobal, []string{"comment:test_description=compiled C with a subprogram", "comment:test_expect_success", "comment:test_retval=55"}},
	}
	eachFixture(t, func(t *testing.T, _, endian string) {
		c := mustLoad(t, "basic", endian)
		if c.License != "GPL" || c.KernelVersion != 0 {
			t.Errorf("license %q version %d, want GPL and 0", c.License, c.KernelVersion)
		}
		wantOrder := binary.ByteOrder(binary.LittleEndian)
		if endian == "bpfeb" {
			wantOrder = binary.BigEndian
		}
		if c.ByteOrder != wantOrder || c.BTF == nil || c.BTF.Order != wantOrder {
			t.Errorf("byte order %v, BTF %v; want %v", c.ByteOrder, c.BTF, wantOrder)
		}
		for name, w := range want {
			p := c.Program(name)
			if p == nil {
				t.Errorf("program %q missing", name)
				continue
			}
			tags := slices.Clone(declTags(c, name))
			slices.Sort(tags)
			if p.Section != w.section || p.Type != w.typ || p.AttachType != w.attach || p.AttachTo != "" || p.Sleepable || !slices.Equal(tags, w.tags) {
				t.Errorf("%s: %+v, tags %q, want %+v", name, p, tags, w)
			}
			if f := c.BTF.Func(name); f == nil || f.Linkage != w.linkage {
				t.Errorf("%s: BTF func %v, want linkage %d", name, f, w.linkage)
			}
		}
		for _, sub := range []string{"sub_inner", "mix"} {
			if c.Program(sub) != nil {
				t.Errorf("%s is in .text and must not be a program", sub)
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
		c := mustLoad(t, name, endian)
		od := objdumpOf(t, name, endian)
		for fn, subs := range want {
			p := c.Program(fn)
			if p.Err != nil {
				t.Errorf("%s: %v", fn, p.Err)
				continue
			}
			if !slices.Equal(p.Subprograms, subs) {
				t.Errorf("%s: subprograms %v, want %v", fn, p.Subprograms, subs)
			}
			n := len(p.Raw)
			for _, s := range subs {
				n += len(od[s].text)
			}
			if len(p.Instructions) != n {
				t.Errorf("%s: %d instructions, want %d (each callee once)", fn, len(p.Instructions), n)
			}
		}
	})
}

func TestPerProgramErrors(t *testing.T) {
	sentinels := []error{ErrCORE, ErrKfunc, ErrKsym, ErrKconfig, ErrUnresolvedFunc, ErrUnsupportedReloc, ErrUnsupportedMap, ErrUnknownSection}
	want := map[string]error{
		"ok_const":      nil,
		"ok_sub":        nil,
		"ok_map":        nil,
		"core_user":     ErrCORE,
		"kfunc_user":    nil, // an extern: recorded for the VM to bind
		"ksym_user":     nil,
		"kconfig_user":  ErrKconfig, // an extern: its value is not in the object
		"bss_user":      nil,
		"rodata_user":   nil,
		"via_data_sub":  nil,
		"callback_user": nil, // the address of a function is a PseudoFunc load
		"jt_bad":        ErrUnsupportedReloc,
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "errors" {
			t.Skip()
		}
		c := mustLoad(t, name, endian) // a bad program does not fail the object
		od := objdumpOf(t, name, endian)
		for fn, w := range od {
			if w.section == ".text" {
				if c.Program(fn) != nil {
					t.Errorf("%s: a .text function is a program", fn)
				}
				continue
			}
			if _, ok := want[fn]; !ok {
				t.Errorf("program %q is not in the table", fn)
			}
		}
		for fn, w := range want {
			p := c.Program(fn)
			if p == nil {
				t.Errorf("program %q missing", fn)
				continue
			}
			if w == nil {
				if p.Err != nil || p.Instructions == nil {
					t.Errorf("%s: err %v, insns %d; want a runnable program", fn, p.Err, len(p.Instructions))
				}
				continue
			}
			if p.Instructions != nil {
				t.Errorf("%s: has instructions despite its error", fn)
			}
			for _, s := range sentinels {
				if got := errors.Is(p.Err, s); got != errors.Is(w, s) {
					t.Errorf("%s: errors.Is(%v) = %v; error is %v", fn, s, got, p.Err)
				}
			}
		}
	})
}

// TestCORERecords checks the CO-RE records a program keeps for the later
// resolution against a target BTF: one, in the program that uses the field,
// at the instruction the objdump annotates.
func TestCORERecords(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		if name != "errors" {
			for _, p := range c.Programs {
				if len(p.core) != 0 || errors.Is(p.Err, ErrCORE) {
					t.Errorf("%s.%s has CO-RE records: %+v", name, p.Name, p.core)
				}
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
		for _, p := range c.Programs {
			if p.Name != "core_user" {
				if len(p.core) != 0 {
					t.Errorf("%s: unexpected CO-RE records %+v", p.Name, p.core)
				}
				continue
			}
			if len(p.core) != 1 || p.core[0].Relo.Access != access || p.core[0].Relo.Section != "socket" {
				t.Fatalf("CO-RE records %+v, want one with access %q in socket", p.core, access)
			}
			if p.linked == nil || p.Instructions != nil || !errors.Is(p.Err, ErrCORE) {
				t.Errorf("linked %d, instructions %d, err %v", len(p.linked), len(p.Instructions), p.Err)
			}
			at := slotIndex(p.linked, p.core[0].Slot)
			if at < 0 || at >= len(p.linked) {
				t.Fatalf("record at slot %d is not an instruction of the program", p.core[0].Slot)
			}
			// The record names a memory access of the program.
			if op := p.linked[at].Op; op&7 != 1 && op&7 != 3 && op&7 != 7 {
				t.Errorf("record at an instruction of class %d: %v", op&7, p.linked[at])
			}
		}
	})
}

// TestEndiannessAgree checks that the big- and little-endian builds of one
// source load to the same instructions.
func TestEndiannessAgree(t *testing.T) {
	for _, name := range names {
		le, be := mustLoad(t, name, "bpfel"), mustLoad(t, name, "bpfeb")
		if len(le.Programs) != len(be.Programs) {
			t.Fatalf("%s: %d vs %d programs", name, len(le.Programs), len(be.Programs))
		}
		for i, p := range le.Programs {
			q := be.Programs[i]
			if p.Name != q.Name || !reflect.DeepEqual(p.Instructions, q.Instructions) || p.Type != q.Type || p.AttachType != q.AttachType {
				t.Errorf("%s.%s differs between byte orders", name, p.Name)
			}
		}
		// The initial values of global data are in the byte order of the
		// object; everything else must agree.
		strip := func(ms []*MapSpec) []MapSpec {
			var out []MapSpec
			for _, m := range ms {
				cp := *m
				cp.Init = nil
				out = append(out, cp)
			}
			return out
		}
		if !reflect.DeepEqual(strip(le.Maps), strip(be.Maps)) {
			t.Errorf("%s: maps differ between byte orders", name)
		}
	}
}
