package testelf

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// makeMaps creates a map of this module for each definition. Global data maps
// are arrays holding the section's initial bytes. Map types that the module
// has no implementation of are stood in for by an array, which only matters to
// programs that use them.
func makeMaps(t *testing.T, defs []MapDef) []maps.Map {
	t.Helper()
	ms := make([]maps.Map, len(defs))
	for i, d := range defs {
		switch {
		case d.Internal:
			a := maps.NewArray(d.ValueSize, 1)
			if err := a.Update(make([]byte, 4), d.Init, maps.UpdateAny); err != nil {
				t.Fatalf("map %s: %v", d.Name, err)
			}
			ms[i] = a
		case maps.Type(d.Type) == maps.TypeArray:
			ms[i] = maps.NewArray(d.ValueSize, d.MaxEntries)
		case maps.Type(d.Type) == maps.TypeHash:
			ms[i] = maps.NewHash(d.KeySize, d.ValueSize, d.MaxEntries)
		case maps.Type(d.Type) == maps.TypeProgArray:
			ms[i] = maps.NewProgArray(d.MaxEntries)
		default:
			ms[i] = maps.NewArray(max(d.ValueSize, 4), 1)
		}
	}
	return ms
}

// runnable reports why a function cannot run on the VM of this module, or "".
func runnable(obj *Object, f *Func, endian string) string {
	for _, mi := range f.Maps {
		switch {
		case len(obj.Maps[mi].JumpTable) > 0:
			return "the VM has no gotox"
		case obj.Maps[mi].Internal && endian == "bpfeb":
			return "the data of a big-endian object is big endian and the VM guest is little endian"
		}
	}
	return ""
}

// TestLinkedProgramsRun runs every loadable function that declares a
// test_retval and compares the result with the value the C source declares.
// Program arrays are filled from their initializers, so the tail call in
// mapmap.c reaches prog_b.
func TestLinkedProgramsRun(t *testing.T) {
	ran := map[string]int{}
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		for _, f := range obj.Funcs {
			var want uint64
			found := false
			for _, tag := range f.Tags {
				if v, ok := strings.CutPrefix(tag, "comment:test_retval="); ok {
					n, err := strconv.ParseUint(v, 0, 64)
					if err != nil {
						t.Fatalf("%s: tag %q: %v", f.Name, tag, err)
					}
					want, found = n, true
				}
			}
			if !found {
				continue
			}
			t.Run(f.Name, func(t *testing.T) {
				if f.Err != nil {
					t.Fatalf("does not load: %v", f.Err)
				}
				if why := runnable(obj, f, endian); why != "" {
					t.Skip(why)
				}
				ms := makeMaps(t, obj.Maps)
				for i, d := range obj.Maps {
					pa, ok := ms[i].(*maps.ProgArray)
					if !ok {
						continue
					}
					for _, sl := range d.Slots {
						target := obj.Func(sl.Func)
						if target == nil || target.Err != nil {
							t.Fatalf("map %s slot %d: program %q does not load", d.Name, sl.Index, sl.Func)
						}
						vm, err := ebpf.New(target.Insns, ebpf.WithMaps(ms...))
						if err != nil {
							t.Fatal(err)
						}
						if err := pa.Set(sl.Index, vm); err != nil {
							t.Fatal(err)
						}
					}
				}
				vm, err := ebpf.New(f.Insns, ebpf.WithMaps(ms...))
				if err != nil {
					t.Fatal(err)
				}
				got, err := vm.Run(make([]byte, 64))
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("returned %d, want %d", got, want)
				}
				ran[name+"."+endian]++
			})
		}
	})
	want := map[string]int{
		"basic.bpfel": 8, "basic.bpfeb": 8, "errors.bpfel": 2, "errors.bpfeb": 2,
		"globals.bpfel": 5, "mapmap.bpfel": 3, "mapmap.bpfeb": 3,
	}
	for k, n := range want {
		if ran[k] != n {
			t.Errorf("%s: %d programs ran, want %d", k, ran[k], n)
		}
	}
}

// The golden layout of the globals object: llvm-objdump -h -t -s.
type layout struct {
	size    map[string]uint64 // section name -> size
	syms    map[string]symbol // symbol name -> definition
	content map[string][]byte // section name -> bytes
}

type symbol struct {
	value   uint64
	section string
}

var (
	layoutSec   = regexp.MustCompile(`^\s*\d+ (\S+)\s+([0-9a-f]{8}) `)
	layoutSym   = regexp.MustCompile(`^([0-9a-f]{16}) [lg ]\s+\w? ?\w?\s*(\S+)\t[0-9a-f]{16} (\S+)$`)
	layoutHead  = regexp.MustCompile(`^Contents of section (\S+):$`)
	layoutBytes = regexp.MustCompile(`^ [0-9a-f]{4} ((?:[0-9a-f]{1,8} ?)+) `)
)

func readLayout(t *testing.T, name, endian string) layout {
	t.Helper()
	l := layout{size: map[string]uint64{}, syms: map[string]symbol{}, content: map[string][]byte{}}
	var cur string
	inSyms := false
	for _, line := range readGolden(t, name, endian, "layout") {
		switch {
		case line == "SYMBOL TABLE:":
			inSyms = true
		case layoutHead.MatchString(line):
			cur = layoutHead.FindStringSubmatch(line)[1]
			inSyms = false
		case cur != "":
			m := layoutBytes.FindStringSubmatch(line)
			if m == nil {
				t.Fatalf("layout line %q", line)
			}
			b, err := hex.DecodeString(strings.ReplaceAll(m[1], " ", ""))
			if err != nil {
				t.Fatal(err)
			}
			l.content[cur] = append(l.content[cur], b...)
		case inSyms:
			if m := layoutSym.FindStringSubmatch(line); m != nil {
				v, _ := strconv.ParseUint(m[1], 16, 64)
				l.syms[m[3]] = symbol{value: v, section: m[2]}
			}
		default:
			if m := layoutSec.FindStringSubmatch(line); m != nil {
				n, _ := strconv.ParseUint(m[2], 16, 64)
				l.size[m[1]] = n
			}
		}
	}
	if len(l.size) == 0 || len(l.syms) == 0 || len(l.content) == 0 {
		t.Fatalf("layout of %s.%s not understood: %d sections, %d symbols, %d dumps", name, endian, len(l.size), len(l.syms), len(l.content))
	}
	return l
}

// TestGlobalDataMaps checks that every non-empty data section became one
// array map of one entry, sized and initialised like the section.
func TestGlobalDataMaps(t *testing.T) {
	wantNames := []string{".data", ".rodata", ".data.extra", ".rodata.extra", ".bss", ".bss.extra", ".rodata.str1.1"}
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "globals" {
			t.Skip()
		}
		obj := mustLoad(t, name, endian)
		lay := readLayout(t, name, endian)
		var got []string
		for _, m := range obj.Maps {
			if !m.Internal {
				t.Errorf("map %s: unexpected non-internal map", m.Name)
				continue
			}
			got = append(got, m.Name)
			if m.Type != 2 || m.KeySize != 4 || m.MaxEntries != 1 || uint64(m.ValueSize) != lay.size[m.Name] {
				t.Errorf("%s: %+v, want an array of 1 entry, key 4, value %d", m.Name, m, lay.size[m.Name])
			}
			ro := strings.HasPrefix(m.Name, ".rodata")
			if m.ReadOnly != ro || (m.Flags&0x80 != 0) != ro {
				t.Errorf("%s: ReadOnly=%v flags=%#x, want read-only %v", m.Name, m.ReadOnly, m.Flags, ro)
			}
			want, ok := lay.content[m.Name]
			if strings.HasPrefix(m.Name, ".bss") {
				want, ok = make([]byte, lay.size[m.Name]), true
			}
			if !ok || !slices.Equal(m.Init, want) {
				t.Errorf("%s: Init = %x, want %x", m.Name, m.Init, want)
			}
		}
		slices.Sort(got)
		slices.Sort(wantNames)
		if !slices.Equal(got, wantNames) {
			t.Errorf("global data maps %v, want %v", got, wantNames)
		}
	})
}

// TestGlobalDataRelocations checks, for each relocation the objdump lists
// against a symbol of a data section, that the load names the map of that
// section and the offset of the symbol, plus the addend that was in the
// instruction.
func TestGlobalDataRelocations(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "globals" {
			t.Skip()
		}
		obj := mustLoad(t, name, endian)
		lay := readLayout(t, name, endian)
		want := readObjdump(t, readGolden(t, name, endian, "objdump"), btfFuncs(readGolden(t, name, endian, "btf")))
		checked := map[string]int{}
		for _, f := range obj.Funcs {
			if f.Err != nil {
				t.Errorf("%s: %v", f.Name, f.Err)
				continue
			}
			for i, r := range want[f.Name].relocs {
				sym, ok := lay.syms[r[1]]
				if _, data := dataSection(sym.section); r[0] != "R_BPF_64_64" || !ok || !data {
					continue
				}
				ins := f.Insns[i]
				mi := int(ins.Imm)
				addend := uint64(uint32(f.Raw[i].Imm))
				if ins.Op != ebpf.OpLdImm64 || ins.Src != ebpf.PseudoMapValue || mi >= len(obj.Maps) || obj.Maps[mi].Name != sym.section {
					t.Errorf("%s insn %d: %v, want a PseudoMapValue load of the map of %s", f.Name, i, ins, sym.section)
					continue
				}
				if off := ins.Imm64 >> 32; off != sym.value+addend {
					t.Errorf("%s insn %d (%s): value offset %d, want %d", f.Name, i, r[1], off, sym.value+addend)
				}
				if !slices.Contains(f.Maps, mi) {
					t.Errorf("%s: Maps %v lacks the map of %s", f.Name, f.Maps, r[1])
				}
				checked[sym.section]++
			}
		}
		for _, sec := range []string{".data", ".rodata", ".bss", ".data.extra", ".rodata.extra", ".bss.extra", ".rodata.str1.1"} {
			if checked[sec] == 0 {
				t.Errorf("no relocation against %s was checked", sec)
			}
		}
	})
}

// TestJumpTables checks the maps made for jump tables: one per function that
// loads a table, with the entries at the instructions that follow the labels
// the objdump lists, in the linked program.
func TestJumpTables(t *testing.T) {
	// For each program: the table's labels, in order, and the function that
	// holds them.
	want := map[string][]string{
		"jt_main":     {"jt_main_l0", "jt_main_l1"},
		"jt_call_sub": {"jt_sub_l0", "jt_sub_l1", "jt_sub_l2"},
	}
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "jumptab" {
			t.Skip()
		}
		obj := mustLoad(t, name, endian)
		insnAfter := labelInstructions(t, readGolden(t, name, endian, "objdump"))
		for fn, labels := range want {
			f := obj.Func(fn)
			if f == nil || f.Err != nil {
				t.Fatalf("%s: %v", fn, f)
			}
			var jt []int
			for _, mi := range f.Maps {
				if len(obj.Maps[mi].JumpTable) > 0 {
					jt = append(jt, mi)
				}
			}
			if len(jt) != 1 {
				t.Fatalf("%s: %d jump table maps, want 1", fn, len(jt))
			}
			m := obj.Maps[jt[0]]
			if m.Type != 34 || m.KeySize != 4 || m.ValueSize != 16 || int(m.MaxEntries) != len(labels) || !m.ReadOnly || m.Owner != fn {
				t.Errorf("%s: map %+v", fn, m)
			}
			for i, l := range labels {
				slot := int(m.JumpTable[i])
				at := slotIndex(f.Insns, slot)
				if at < 0 || f.Insns[at].String() != insnAfter[l] {
					t.Errorf("%s: entry %d is slot %d, which does not hold the instruction after %s (%q)", fn, i, slot, l, insnAfter[l])
				}
			}
			// The load uses the map, and the gotox itself is unchanged.
			loads := 0
			for _, ins := range f.Insns {
				if ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoMapValue && int(ins.Imm) == jt[0] {
					loads++
				}
			}
			if loads != 1 {
				t.Errorf("%s: %d loads of the jump table map, want 1", fn, loads)
			}
			if !slices.ContainsFunc(f.Insns, func(i ebpf.Instruction) bool { return i.Op == 0x0d }) {
				t.Errorf("%s: no gotox (opcode 0x0d) in the program", fn)
			}
		}
	})
}

// labelInstructions maps each label of an objdump listing to the text of the
// instruction that follows it.
func labelInstructions(t *testing.T, lines []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var pending string
	for _, line := range lines {
		if m := odLabel.FindStringSubmatch(line); m != nil {
			pending = m[1]
			continue
		}
		if m := odInsn.FindStringSubmatch(line); m != nil && pending != "" {
			out[pending] = strings.TrimSpace(odSpaces.ReplaceAllString(odTarget.ReplaceAllString(m[2], ""), " "))
			pending = ""
		}
	}
	return out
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

// TestFuncInfo checks that each linked program carries a func_info record for
// itself at slot 0 and one for each appended subprogram, where its copy
// starts, with the FUNC type bpftool lists for that function.
func TestFuncInfo(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		ids := btfFuncIDs(readGolden(t, name, endian, "btf"))
		subprogs := 0
		for _, f := range obj.Funcs {
			if f.Err != nil {
				continue
			}
			if len(f.FuncInfo) != 1+len(f.Subprogs) {
				t.Errorf("%s: %d func_info records, want %d", f.Name, len(f.FuncInfo), 1+len(f.Subprogs))
				continue
			}
			if got, want := f.FuncInfo[0], (FuncInfo{InsnOff: 0, TypeID: ids[f.Name]}); got != want {
				t.Errorf("%s: first record %+v, want %+v", f.Name, got, want)
			}
			for i, sub := range f.Subprogs {
				subprogs++
				got := f.FuncInfo[i+1]
				at := slotIndex(f.Insns, int(got.InsnOff))
				if got.TypeID != ids[sub] || at < 1 || !slices.Contains(callTargets(f.Insns), int(got.InsnOff)) {
					t.Errorf("%s: record %+v for %s, want type %d at a slot that a call targets", f.Name, got, sub, ids[sub])
					continue
				}
				// Every copy is a function start: the instruction before it
				// is an exit or an unconditional jump.
				if prev := f.Insns[at-1]; prev.Op != ebpf.OpExit && prev.Op != ebpf.OpJA {
					t.Errorf("%s: copy of %s at slot %d follows %v", f.Name, sub, got.InsnOff, prev)
				}
			}
		}
		if name == "basic" && subprogs == 0 {
			t.Error("no appended subprogram was checked")
		}
	})
}

// TestLineInfo checks the line_info records against the C source they come
// from: each names the source file and a line whose text is the record's.
func TestLineInfo(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		src, err := os.ReadFile(btfDir + "/src/" + name + ".c")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(src), "\n")
		checked := 0
		for _, f := range obj.Funcs {
			if f.Err != nil {
				continue
			}
			slots := 0
			for _, ins := range f.Insns {
				slots += ins.Slots()
			}
			for _, li := range f.LineInfo {
				if int(li.InsnOff) >= slots {
					t.Errorf("%s: line record at slot %d, program has %d", f.Name, li.InsnOff, slots)
					continue
				}
				file, err1 := obj.BTF.StringAt(li.FileNameOff)
				text, err2 := obj.BTF.StringAt(li.LineOff)
				n := int(li.LineCol >> 10)
				if err1 != nil || err2 != nil || !strings.HasSuffix(file, name+".c") || n < 1 || n > len(lines) {
					t.Errorf("%s: record %+v: file %q line %d", f.Name, li, file, n)
					continue
				}
				if text != "" && strings.TrimSpace(lines[n-1]) != strings.TrimSpace(text) {
					t.Errorf("%s: record at slot %d says line %d is %q, the source has %q", f.Name, li.InsnOff, n, text, lines[n-1])
				}
				checked++
			}
			if len(f.LineInfo) == 0 {
				t.Errorf("%s: no line records", f.Name)
			}
		}
		if checked == 0 {
			t.Error("no line record was checked")
		}
	})
}

// TestRawBTF checks that RawBTF is the .BTF section byte for byte, and that
// the strings of func_info and line_info resolve in it.
func TestRawBTF(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		obj := mustLoad(t, name, endian)
		if want := btfSection(t, name, endian); !slices.Equal(obj.RawBTF, want) {
			t.Errorf("RawBTF is %d bytes, the section is %d", len(obj.RawBTF), len(want))
		}
		want := binary.ByteOrder(binary.LittleEndian)
		if endian == "bpfeb" {
			want = binary.BigEndian
		}
		if want.Uint16(obj.RawBTF) != 0xeB9F {
			t.Errorf("RawBTF does not start with the BTF magic in %v", want)
		}
	})
}

// callTargets returns the slots that the pseudo calls and function pointer
// loads of a program point at.
func callTargets(insns []ebpf.Instruction) []int {
	var out []int
	slot := 0
	for _, ins := range insns {
		if (ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo) || (ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc) {
			out = append(out, slot+int(ins.Imm)+1)
		}
		slot += ins.Slots()
	}
	return out
}

// TestFunctionPointers checks that the address of a function, as passed to a
// callback helper, is a PseudoFunc load of the appended copy.
func TestFunctionPointers(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "errors" {
			t.Skip()
		}
		f := mustLoad(t, name, endian).Func("callback_user")
		if f.Err != nil || !slices.Equal(f.Subprogs, []string{"callback"}) {
			t.Fatalf("callback_user: err %v, subprograms %v", f.Err, f.Subprogs)
		}
		targets := 0
		for _, ins := range f.Insns {
			if ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc {
				targets++
			}
		}
		if got := callTargets(f.Insns); targets != 1 || len(got) != 1 || uint32(got[0]) != f.FuncInfo[1].InsnOff {
			t.Errorf("targets %v, func_info %+v: want one PseudoFunc load of the callback copy", got, f.FuncInfo)
		}
	})
}
