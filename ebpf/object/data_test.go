package object

import (
	"encoding/hex"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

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
		c := mustLoad(t, name, endian)
		lay := readLayout(t, name, endian)
		var got []string
		for _, m := range c.Maps {
			if !m.Internal {
				t.Errorf("map %s: unexpected non-internal map", m.Name)
				continue
			}
			got = append(got, m.Name)
			if m.Type != maps.TypeArray || m.KeySize != 4 || m.MaxEntries != 1 || uint64(m.ValueSize) != lay.size[m.Name] {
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
			// The value is described by the section's DATASEC, as libbpf
			// creates the map. String literal sections have none.
			if m.Key != 0 {
				t.Errorf("%s: BTF key type %d, want 0", m.Name, m.Key)
			}
			if m.Value != 0 {
				if v := c.BTF.Types[m.Value]; v.Kind != btf.KindDatasec || v.Name != m.Name {
					t.Errorf("%s: BTF value type %d is %v %q", m.Name, m.Value, v.Kind, v.Name)
				}
			} else if !strings.HasPrefix(m.Name, ".rodata.str") {
				t.Errorf("%s: no BTF value type", m.Name)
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
		c := mustLoad(t, name, endian)
		lay := readLayout(t, name, endian)
		want := objdumpOf(t, name, endian)
		checked := map[string]int{}
		for _, p := range c.Programs {
			if p.Err != nil {
				t.Errorf("%s: %v", p.Name, p.Err)
				continue
			}
			for i, r := range want[p.Name].relocs {
				sym, ok := lay.syms[r[1]]
				if _, data := dataSection(sym.section); r[0] != "R_BPF_64_64" || !ok || !data {
					continue
				}
				ins := p.Instructions[i]
				mi := int(ins.Imm)
				addend := uint64(uint32(p.Raw[i].Imm))
				if ins.Op != ebpf.OpLdImm64 || ins.Src != ebpf.PseudoMapValue || mi >= len(c.Maps) || c.Maps[mi].Name != sym.section {
					t.Errorf("%s insn %d: %v, want a PseudoMapValue load of the map of %s", p.Name, i, ins, sym.section)
					continue
				}
				if off := ins.Imm64 >> 32; off != sym.value+addend {
					t.Errorf("%s insn %d (%s): value offset %d, want %d", p.Name, i, r[1], off, sym.value+addend)
				}
				if !slices.Contains(p.Maps, mi) {
					t.Errorf("%s: Maps %v lacks the map of %s", p.Name, p.Maps, r[1])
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

// TestJumpTables checks the maps made for jump tables: one per program that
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
		c := mustLoad(t, name, endian)
		insnAfter := labelInstructions(t, readGolden(t, name, endian, "objdump"))
		for fn, labels := range want {
			p := c.Program(fn)
			if p == nil || p.Err != nil {
				t.Fatalf("%s: %v", fn, p)
			}
			var jt []int
			for _, mi := range p.Maps {
				if len(c.Maps[mi].JumpTable) > 0 {
					jt = append(jt, mi)
				}
			}
			if len(jt) != 1 {
				t.Fatalf("%s: %d jump table maps, want 1", fn, len(jt))
			}
			m := c.Maps[jt[0]]
			if m.Type != maps.TypeInsnArray || m.KeySize != 4 || m.ValueSize != 16 || int(m.MaxEntries) != len(labels) || !m.ReadOnly || m.Owner != fn {
				t.Errorf("%s: map %+v", fn, m)
			}
			for i, l := range labels {
				slot := int(m.JumpTable[i])
				at := slotIndex(p.Instructions, slot)
				if at < 0 || p.Instructions[at].String() != insnAfter[l] {
					t.Errorf("%s: entry %d is slot %d, which does not hold the instruction after %s (%q)", fn, i, slot, l, insnAfter[l])
				}
			}
			// The load uses the map, and the gotox itself is unchanged.
			loads := 0
			for _, ins := range p.Instructions {
				if ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoMapValue && int(ins.Imm) == jt[0] {
					loads++
				}
			}
			if loads != 1 {
				t.Errorf("%s: %d loads of the jump table map, want 1", fn, loads)
			}
			if !slices.ContainsFunc(p.Instructions, func(i ebpf.Instruction) bool { return i.Op == 0x0d }) {
				t.Errorf("%s: no gotox (opcode 0x0d) in the program", fn)
			}
		}
		// The runtime table has the same entries.
		ms, err := c.NewMaps()
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range c.Maps {
			if len(m.JumpTable) == 0 {
				continue
			}
			ia, ok := ms[i].(*maps.InsnArray)
			if !ok || !slices.Equal(ia.Slots(), m.JumpTable) {
				t.Errorf("map %d: %T, want an InsnArray with %v", i, ms[i], m.JumpTable)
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

// TestFuncInfo checks that each linked program carries a func_info record for
// itself at slot 0 and one for each appended subprogram, where its copy
// starts, with the FUNC type bpftool lists for that function.
func TestFuncInfo(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		ids := btfFuncIDs(readGolden(t, name, endian, "btf"))
		subprogs := 0
		for _, p := range c.Programs {
			if p.Err != nil {
				continue
			}
			if len(p.FuncInfo) != 1+len(p.Subprograms) {
				t.Errorf("%s: %d func_info records, want %d", p.Name, len(p.FuncInfo), 1+len(p.Subprograms))
				continue
			}
			if got, want := p.FuncInfo[0], (btf.FuncInfo{InsnOff: 0, TypeID: ids[p.Name]}); got != want {
				t.Errorf("%s: first record %+v, want %+v", p.Name, got, want)
			}
			for i, sub := range p.Subprograms {
				subprogs++
				got := p.FuncInfo[i+1]
				at := slotIndex(p.Instructions, int(got.InsnOff))
				if got.TypeID != ids[sub] || at < 1 || !slices.Contains(callTargets(p.Instructions), int(got.InsnOff)) {
					t.Errorf("%s: record %+v for %s, want type %d at a slot that a call targets", p.Name, got, sub, ids[sub])
					continue
				}
				// Every copy is a function start: the instruction before it
				// is an exit or an unconditional jump.
				if prev := p.Instructions[at-1]; prev.Op != ebpf.OpExit && prev.Op != ebpf.OpJA {
					t.Errorf("%s: copy of %s at slot %d follows %v", p.Name, sub, got.InsnOff, prev)
				}
			}
		}
		if name == "basic" && subprogs == 0 {
			t.Error("no appended subprogram was checked")
		}
	})
}

// TestLines checks the line table against the C source it comes from: each
// entry names the source file and a line whose text is the entry's.
func TestLines(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		c := mustLoad(t, name, endian)
		src, err := os.ReadFile(btfDir + "/src/" + name + ".c")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(src), "\n")
		checked := 0
		for _, p := range c.Programs {
			if p.Err != nil {
				continue
			}
			if len(p.Lines) == 0 {
				t.Errorf("%s: no line records", p.Name)
			}
			n := slotsOf(p.Instructions)
			for i, li := range p.Lines {
				if li.Insn >= n || (i > 0 && li.Insn < p.Lines[i-1].Insn) {
					t.Errorf("%s: line record at slot %d, program has %d slots", p.Name, li.Insn, n)
					continue
				}
				if !strings.HasSuffix(li.File, name+".c") || li.Line < 1 || int(li.Line) > len(lines) {
					t.Errorf("%s: record %+v: file %q line %d", p.Name, li, li.File, li.Line)
					continue
				}
				if li.Source != "" && strings.TrimSpace(lines[li.Line-1]) != strings.TrimSpace(li.Source) {
					t.Errorf("%s: record at slot %d says line %d is %q, the source has %q", p.Name, li.Insn, li.Line, li.Source, lines[li.Line-1])
				}
				checked++
			}
			if first, ok := p.Lines.Lookup(0); !ok || first.Insn != 0 {
				t.Errorf("%s: no line for slot 0", p.Name)
			}
		}
		if checked == 0 {
			t.Error("no line record was checked")
		}
	})
}

// TestFunctionPointers checks that the address of a function, as passed to a
// callback helper, is a PseudoFunc load of the appended copy.
func TestFunctionPointers(t *testing.T) {
	eachFixture(t, func(t *testing.T, name, endian string) {
		if name != "errors" {
			t.Skip()
		}
		p := mustLoad(t, name, endian).Program("callback_user")
		if p.Err != nil || !slices.Equal(p.Subprograms, []string{"callback"}) {
			t.Fatalf("callback_user: err %v, subprograms %v", p.Err, p.Subprograms)
		}
		targets := 0
		for _, ins := range p.Instructions {
			if ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc {
				targets++
			}
		}
		if got := callTargets(p.Instructions); targets != 1 || len(got) != 1 || uint32(got[0]) != p.FuncInfo[1].InsnOff {
			t.Errorf("targets %v, func_info %+v: want one PseudoFunc load of the callback copy", got, p.FuncInfo)
		}
	})
}
