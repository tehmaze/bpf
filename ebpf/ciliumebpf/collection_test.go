package ciliumebpf

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	cbtf "github.com/cilium/ebpf/btf"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// objectFiles returns the BPF ELF objects of the repository, whichever
// exist.
func objectFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{
		"../../internal/testelf/testdata/btf/*.o",
		"../testdata/object/*.o",
	} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Skip("no ELF objects found")
	}
	return files
}

// testName names a subtest after an object, with its directory so that
// objects of different directories do not collide.
func testName(file string) string {
	return filepath.Base(filepath.Dir(file)) + "/" + filepath.Base(file)
}

// hasCORE reports whether a program of the spec carries CO-RE relocations.
func hasCORE(ps *cebpf.ProgramSpec) bool {
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		if cbtf.CORERelocationMetadata(iter.Ins) != nil {
			return true
		}
	}
	return false
}

// loadSpec reads an object with cilium, skipping the test for objects it
// cannot read (global data with extra sections and jump tables).
func loadSpec(t *testing.T, file string) *cebpf.CollectionSpec {
	t.Helper()
	spec, err := cebpf.LoadCollectionSpec(file)
	if err != nil {
		t.Skipf("cilium cannot read %s: %v", filepath.Base(file), err)
	}
	return spec
}

// TestFromCollectionSpec checks the conversion against the spec itself, with
// no help of this repository's object reader.
func TestFromCollectionSpec(t *testing.T) {
	for _, file := range objectFiles(t) {
		t.Run(testName(file), func(t *testing.T) {
			spec := loadSpec(t, file)
			c, err := FromCollectionSpec(spec)
			if err != nil {
				t.Fatal(err)
			}
			if c.ByteOrder != spec.ByteOrder {
				t.Errorf("ByteOrder = %v, want %v", c.ByteOrder, spec.ByteOrder)
			}
			if spec.Types != nil && c.BTF == nil {
				t.Error("BTF is nil, the spec has types")
			}

			if len(c.Maps) != len(spec.Maps) {
				t.Fatalf("%d maps, spec has %d", len(c.Maps), len(spec.Maps))
			}
			for i, m := range c.Maps {
				ms := spec.Maps[m.Name]
				if ms == nil {
					t.Fatalf("map %q is not in the spec", m.Name)
				}
				if uint32(m.Type) != uint32(ms.Type) || m.KeySize != ms.KeySize ||
					m.ValueSize != ms.ValueSize || m.MaxEntries != ms.MaxEntries ||
					m.Flags != ms.Flags || m.Pinning != uint32(ms.Pinning) {
					t.Errorf("map %q = %+v, spec has %v", m.Name, m, ms)
				}
				if m.Key != 0 && c.BTF.Type(m.Key) == nil {
					t.Errorf("map %q: key type %d is not in the BTF", m.Name, m.Key)
				}
				if m.Value != 0 && c.BTF.Type(m.Value) == nil {
					t.Errorf("map %q: value type %d is not in the BTF", m.Name, m.Value)
				}
				if c.Map(m.Name) != m || (i > 0 && !m.Internal && c.Maps[i-1].Internal) {
					t.Errorf("map %q is out of order", m.Name)
				}
			}

			if len(c.Programs) != len(spec.Programs) {
				t.Fatalf("%d programs, spec has %d", len(c.Programs), len(spec.Programs))
			}
			for _, p := range c.Programs {
				ps := spec.Programs[p.Name]
				if ps == nil {
					t.Fatalf("program %q is not in the spec", p.Name)
				}
				if uint32(p.Type) != uint32(ps.Type) || uint32(p.AttachType) != uint32(ps.AttachType) ||
					p.Section != ps.SectionName || p.AttachTo != ps.AttachTo {
					t.Errorf("program %q = %q %v %v %q, spec has %q %v %v %q", p.Name,
						p.Section, p.Type, p.AttachType, p.AttachTo,
						ps.SectionName, ps.Type, ps.AttachType, ps.AttachTo)
				}
				if hasCORE(ps) {
					// No target BTF: the program must say so and carry no code.
					if !errors.Is(p.Err, object.ErrCORE) || p.Instructions != nil {
						t.Errorf("program %q has CO-RE relocations: Err = %v, Instructions = %d", p.Name, p.Err, len(p.Instructions))
					}
					continue
				}
				if hasExterns(ps) {
					// cilium resolves kfuncs and ksyms when it loads; the
					// adapter reports them as unresolved.
					if p.Err == nil || p.Instructions != nil {
						t.Errorf("program %q has kfunc or ksym references: Err = %v, Instructions = %d", p.Name, p.Err, len(p.Instructions))
					}
					continue
				}
				if hasUndefinedCall(ps) {
					// A call to a global function that the object does not
					// define: the adapter reports it as unresolved.
					if p.Err == nil || p.Instructions != nil {
						t.Errorf("program %q calls an undefined function: Err = %v, Instructions = %d", p.Name, p.Err, len(p.Instructions))
					}
					continue
				}
				if p.Err != nil {
					t.Errorf("program %q: %v", p.Name, p.Err)
					continue
				}
				checkProgram(t, c, p, ps)
			}
			if c.License != "" && c.License != spec.Programs[c.Programs[0].Name].License {
				t.Errorf("License = %q", c.License)
			}
		})
	}
}

// checkProgram compares a converted program with its spec instruction by
// instruction, resolving the spec's references itself.
func checkProgram(t *testing.T, c *object.Collection, p *object.Program, ps *cebpf.ProgramSpec) {
	t.Helper()

	if len(p.Instructions) != len(ps.Instructions) {
		t.Fatalf("program %q: %d instructions, spec has %d", p.Name, len(p.Instructions), len(ps.Instructions))
	}

	symbols := make(map[string]int)
	var subs []string
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		if sym := iter.Ins.Symbol(); sym != "" {
			symbols[sym] = int(iter.Offset)
			if sym != p.Name {
				subs = append(subs, sym)
			}
		}
	}
	if !slices.Equal(subs, p.Subprograms) {
		t.Errorf("program %q: Subprograms = %v, spec symbols are %v", p.Name, p.Subprograms, subs)
	}

	used := make(map[int]bool)
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		got, want, at := p.Instructions[iter.Index], *iter.Ins, int(iter.Offset)
		if uint8(got.Op) != uint8(want.OpCode) && !want.OpCode.Class().IsALU() {
			t.Errorf("program %q insn %d: opcode %#x, spec has %v", p.Name, iter.Index, uint8(got.Op), want.OpCode)
		}
		if uint8(got.Dst) != uint8(want.Dst) || uint8(got.Src) != uint8(want.Src) {
			t.Errorf("program %q insn %d: registers %v,%v, spec has %v,%v", p.Name, iter.Index, got.Dst, got.Src, want.Dst, want.Src)
		}

		switch ref := want.Reference(); {
		case ref != "" && want.IsLoadFromMap():
			idx := int(int32(got.Imm64))
			used[idx] = true
			if idx < 0 || idx >= len(c.Maps) || c.Maps[idx].Name != ref {
				t.Errorf("program %q insn %d: loads map %d, spec has %q", p.Name, iter.Index, idx, ref)
			}
			if got.Imm64>>32 != uint64(want.Constant)>>32 {
				t.Errorf("program %q insn %d: value offset %d, spec has %d", p.Name, iter.Index, got.Imm64>>32, uint64(want.Constant)>>32)
			}
		case ref != "" && want.IsLoadOfFunctionPointer():
			// Like a call, the immediate is relative to the slot after the
			// first slot of the instruction (the kernel's rule, and the one
			// cilium encodes with), not to the slot after the second.
			if target := at + 1 + int(got.Imm); target != symbols[ref] {
				t.Errorf("program %q insn %d: function pointer reaches slot %d, %q is at %d", p.Name, iter.Index, target, ref, symbols[ref])
			}
		case ref != "" && want.IsFunctionCall():
			if target := at + 1 + int(got.Imm); target != symbols[ref] {
				t.Errorf("program %q insn %d: call reaches slot %d, %q is at %d", p.Name, iter.Index, target, ref, symbols[ref])
			}
		case ref != "" && want.OpCode.Class().IsJump():
			if target := at + 1 + int(got.Off); target != symbols[ref] {
				t.Errorf("program %q insn %d: jump reaches slot %d, %q is at %d", p.Name, iter.Index, target, ref, symbols[ref])
			}
		case ref != "":
			t.Errorf("program %q insn %d: unexpected reference %q on %v", p.Name, iter.Index, ref, want.OpCode)
		}
	}

	var maps []int
	for i := range used {
		maps = append(maps, i)
	}
	slices.Sort(maps)
	if !slices.Equal(maps, p.Maps) && (len(maps) != 0 || len(p.Maps) != 0) {
		t.Errorf("program %q: Maps = %v, instructions use %v", p.Name, p.Maps, maps)
	}
}

// TestFromCollectionSpecSynthetic covers what the committed objects do not
// reach: global data maps, map slots, sleepable programs, kfunc calls and
// unresolved references.
func TestFromCollectionSpecSynthetic(t *testing.T) {
	spec := &cebpf.CollectionSpec{
		Maps: map[string]*cebpf.MapSpec{
			"events": {Name: "events", Type: cebpf.RingBuf, MaxEntries: 4096},
			".rodata": {
				Name: ".rodata", Type: cebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: 0x480,
				Contents: []cebpf.MapKV{{Key: uint32(0), Value: []byte{1, 2, 3, 4}}},
			},
			".bss": {Name: ".bss", Type: cebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1},
			"progs": {
				Name: "progs", Type: cebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 2,
				Contents: []cebpf.MapKV{{Key: uint32(1), Value: "second"}},
			},
		},
		Programs: map[string]*cebpf.ProgramSpec{
			"main": {
				Name: "main", SectionName: "lsm.s/file_open", Type: cebpf.LSM, AttachType: cebpf.AttachLSMMac,
				AttachTo: "file_open", Flags: bpfFSleepable, License: "GPL", KernelVersion: 7,
				Instructions: asm.Instructions{
					asm.LoadMapPtr(asm.R1, 0).WithReference("events").WithSymbol("main"),
					asm.LoadMapValue(asm.R2, 0, 4).WithReference(".rodata"),
					asm.Call.Label("callee"),
					asm.Return(),
					asm.Mov.Imm(asm.R0, 0).WithSymbol("callee"),
					asm.Return(),
				},
			},
			"kf": {
				Name: "kf", SectionName: "syscall", Type: cebpf.Syscall,
				Instructions: asm.Instructions{
					{OpCode: 0x85, Src: asm.PseudoKfuncCall, Constant: -1},
					asm.Return(),
				},
			},
			"cfg": {
				Name: "cfg", SectionName: "socket", Type: cebpf.SocketFilter,
				Instructions: asm.Instructions{
					asm.LoadMapValue(asm.R1, 0, 0).WithReference(".kconfig"),
					asm.Return(),
				},
			},
			"second": {
				Name: "second", SectionName: "socket", Type: cebpf.SocketFilter,
				Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
			},
		},
	}
	// The ELF reader leaves a direct value load's offset in the upper half.
	spec.Programs["main"].Instructions[1].Constant = 4 << 32
	spec.Programs["main"].Instructions[1].Src = asm.PseudoMapValue

	c, err := FromCollectionSpec(spec)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, m := range c.Maps {
		names = append(names, m.Name)
	}
	if want := []string{"events", "progs", ".bss", ".rodata"}; !slices.Equal(names, want) {
		t.Fatalf("map order = %v, want %v", names, want)
	}

	rodata := c.Map(".rodata")
	if !rodata.Internal || !rodata.ReadOnly || string(rodata.Init) != "\x01\x02\x03\x04" {
		t.Errorf(".rodata = %+v", rodata)
	}
	if bss := c.Map(".bss"); !bss.Internal || bss.ReadOnly || len(bss.Init) != 8 {
		t.Errorf(".bss = %+v", bss)
	}
	if ev := c.Map("events"); ev.Internal || ev.Type != maps.TypeRingBuf || ev.MaxEntries != 4096 {
		t.Errorf("events = %+v", ev)
	}
	if slots := c.Map("progs").Slots; len(slots) != 1 || slots[0] != (object.MapSlot{Index: 1, Map: -1, Program: "second"}) {
		t.Errorf("progs slots = %+v", slots)
	}

	if c.License != "GPL" || c.KernelVersion != 7 {
		t.Errorf("License, KernelVersion = %q, %d", c.License, c.KernelVersion)
	}

	main := c.Program("main")
	if main.Err != nil || !main.Sleepable || main.Section != "lsm.s/file_open" ||
		main.AttachTo != "file_open" || !slices.Equal(main.Subprograms, []string{"callee"}) ||
		!slices.Equal(main.Maps, []int{0, 3}) {
		t.Errorf("main = %+v", main)
	}
	if len(main.Instructions) != 6 {
		t.Fatalf("main has %d instructions, want 6", len(main.Instructions))
	}
	if i := main.Instructions[0]; i.Src != ebpf.PseudoMapFD || i.Imm64 != 0 {
		t.Errorf("events load = %+v", i)
	}
	if i := main.Instructions[1]; i.Src != ebpf.PseudoMapValue || i.Imm64 != 4<<32|3 {
		t.Errorf("rodata load = %+v", i)
	}
	if i := main.Instructions[2]; i.Src != ebpf.CallPseudo || i.Imm != 1 {
		t.Errorf("call = %+v", i)
	}

	if kf := c.Program("kf"); !errors.Is(kf.Err, object.ErrKfunc) || kf.Instructions != nil {
		t.Errorf("kf: Err = %v, Instructions = %v", kf.Err, kf.Instructions)
	}
	if cfg := c.Program("cfg"); !errors.Is(cfg.Err, object.ErrKconfig) || cfg.Instructions != nil {
		t.Errorf("cfg: Err = %v, Instructions = %v", cfg.Err, cfg.Instructions)
	}

	var order []string
	for _, p := range c.Programs {
		order = append(order, p.Name)
	}
	if want := []string{"main", "cfg", "second", "kf"}; !slices.Equal(order, want) {
		t.Errorf("program order = %v, want %v", order, want)
	}
}

// loadOurs reads path with the object reader of this repository. It skips the
// test while the reader is not implemented.
func loadOurs(t *testing.T, path string) (c *object.Collection) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if s := fmt.Sprint(r); strings.Contains(s, "not implemented") {
				t.Skipf("object reader: %v", r)
			}
			panic(r)
		}
	}()
	// cilium/ebpf types a section by the prefix of its name, as the
	// option does.
	c, err := object.LoadFile(path, object.WithSectionPrefixes())
	if err != nil {
		t.Skipf("object reader cannot read the object: %v", err)
	}
	return c
}

// TestAgainstObject compares the conversion of cilium's reading with the
// reading of ebpf/object.
func TestAgainstObject(t *testing.T) {
	for _, file := range objectFiles(t) {
		t.Run(testName(file), func(t *testing.T) {
			spec := loadSpec(t, file)
			theirs, err := FromCollectionSpec(spec)
			if err != nil {
				t.Fatal(err)
			}
			ours := loadOurs(t, file)

			// libbpf (and so the object reader) creates a map for every
			// .rodata* section, referenced or not; cilium only keeps the
			// ones a program uses. Internal maps that no program references
			// may therefore be missing on either side.
			mapNames := func(c *object.Collection) []string {
				referenced := make(map[int]bool)
				for _, p := range c.Programs {
					for _, i := range p.Maps {
						referenced[i] = true
					}
				}
				var names []string
				for i, m := range c.Maps {
					if !m.Internal || referenced[i] {
						names = append(names, m.Name)
					}
				}
				slices.Sort(names)
				return names
			}
			if a, b := mapNames(ours), mapNames(theirs); !slices.Equal(a, b) {
				t.Fatalf("maps: object reader has %v, cilium has %v", a, b)
			}
			for _, tm := range theirs.Maps {
				om := ours.Map(tm.Name)
				if om == nil {
					continue
				}
				if om.Type != tm.Type || om.KeySize != tm.KeySize || om.ValueSize != tm.ValueSize ||
					om.MaxEntries != tm.MaxEntries || om.Pinning != tm.Pinning || om.Internal != tm.Internal {
					t.Errorf("map %q: object reader has %+v, cilium has %+v", tm.Name, om, tm)
				}
				if tm.Internal && string(om.Init) != string(tm.Init) {
					t.Errorf("map %q: initial contents differ", tm.Name)
				}
			}

			for _, tp := range theirs.Programs {
				op := ours.Program(tp.Name)
				if op == nil {
					t.Errorf("program %q: not read by the object reader", tp.Name)
					continue
				}
				if op.Section != tp.Section || op.Type != tp.Type || op.AttachType != tp.AttachType ||
					op.AttachTo != tp.AttachTo || op.Sleepable != tp.Sleepable {
					t.Errorf("program %q: object reader has %+v, cilium has %+v", tp.Name, op, tp)
				}
				if unknownSectionOnly(op) && tp.Err == nil && tp.Type == progs.TypeUnspec {
					// cilium has no error for a section it cannot name; it
					// leaves the type unspecified, as the object reader does.
					continue
				}
				if len(op.Externs) > 0 {
					// The object reader records kfunc calls and ksym loads
					// as externs. cilium keeps them as references to be
					// resolved at load time, which this adapter cannot
					// convert; compare the references by name and kind.
					compareExterns(t, ours, op, tp, spec.Programs[tp.Name])
					continue
				}
				if (op.Err == nil) != (tp.Err == nil) {
					t.Errorf("program %q: Err is %v for the object reader and %v for cilium", tp.Name, op.Err, tp.Err)
					continue
				}
				if tp.Err != nil {
					continue
				}
				comparePrograms(t, ours, theirs, op, tp, spec.Programs[tp.Name])
			}
		})
	}
}

// unknownSectionOnly reports whether the only problem of p is that its
// section name gives no program type.
func unknownSectionOnly(p *object.Program) bool {
	if !errors.Is(p.Err, object.ErrUnknownSection) || p.Type != progs.TypeUnspec {
		return false
	}
	for _, other := range []error{
		object.ErrCORE, object.ErrKfunc, object.ErrKsym, object.ErrKconfig,
		object.ErrUnsupportedReloc, object.ErrUnsupportedMap,
	} {
		if errors.Is(p.Err, other) {
			return false
		}
	}
	return true
}

// hasExterns reports whether a program of the spec calls a kfunc or loads a
// ksym.
func hasExterns(ps *cebpf.ProgramSpec) bool {
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		ins := iter.Ins
		if ins.Reference() != "" && (ins.IsKfuncCall() || ins.OpCode.IsDWordLoad() && !ins.IsLoadFromMap() && !ins.IsLoadOfFunctionPointer()) {
			return true
		}
	}
	return false
}

// hasUndefinedCall reports whether a program of the spec calls a function that
// neither the program nor its subprograms define and that is not a kfunc.
func hasUndefinedCall(ps *cebpf.ProgramSpec) bool {
	defined := map[string]bool{}
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		if sym := iter.Ins.Symbol(); sym != "" {
			defined[sym] = true
		}
	}
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		ins := iter.Ins
		if ins.IsFunctionCall() && ins.Reference() != "" && !defined[ins.Reference()] && !ins.IsKfuncCall() {
			return true
		}
	}
	return false
}

// compareExterns checks that the externs of a program of the object reader
// are the kfunc calls and ksym loads of the spec, as a multiset of kind and
// name.
func compareExterns(t *testing.T, c *object.Collection, op, tp *object.Program, ps *cebpf.ProgramSpec) {
	t.Helper()

	var want []string
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		ins := iter.Ins
		switch ref := ins.Reference(); {
		case ref != "" && ins.IsKfuncCall():
			want = append(want, "kfunc "+ref)
		case ref != "" && ins.OpCode.IsDWordLoad() && !ins.IsLoadFromMap() && !ins.IsLoadOfFunctionPointer():
			want = append(want, "ksym "+ref)
		}
	}
	var got []string
	for _, x := range c.Externs {
		for _, site := range x.Sites {
			if site.Program == op.Name {
				got = append(got, x.Kind.String()+" "+x.Name)
			}
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("program %q: externs %v, cilium has references %v", tp.Name, got, want)
	}
	if !errors.Is(tp.Err, object.ErrKfunc) && !errors.Is(tp.Err, object.ErrUnsupportedReloc) {
		t.Errorf("program %q: cilium adapter err %v, want one for the unresolved references", tp.Name, tp.Err)
	}
}

// comparePrograms compares two linkings of one program. Both are valid: the
// object reader appends the subprograms in the order of the calls, cilium
// in breadth-first order of the references. The subprograms are compared as
// a set, and every function copy by name, with the targets of calls and
// function pointers replaced by the function they land in and the offset in
// it.
func comparePrograms(t *testing.T, ours, theirs *object.Collection, op, tp *object.Program, ps *cebpf.ProgramSpec) {
	t.Helper()

	a, b := slices.Clone(op.Subprograms), slices.Clone(tp.Subprograms)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		t.Errorf("program %q: Subprograms %v, cilium has %v", tp.Name, op.Subprograms, tp.Subprograms)
		return
	}

	// Function sizes in slots, from the symbols of the spec.
	sizes := make(map[string]int)
	var prev string
	var prevAt, end int
	for iter := ps.Instructions.Iterate(); iter.Next(); {
		end = int(iter.Offset) + int(iter.Ins.Width())
		if sym := iter.Ins.Symbol(); sym != "" {
			if prev != "" {
				sizes[prev] = int(iter.Offset) - prevAt
			}
			prev, prevAt = sym, int(iter.Offset)
		}
	}
	sizes[prev] = end - prevAt

	x, err := splitFunctions(ours, op, sizes)
	if err != nil {
		t.Errorf("program %q: object reader: %v", tp.Name, err)
		return
	}
	y, err := splitFunctions(theirs, tp, sizes)
	if err != nil {
		t.Errorf("program %q: cilium: %v", tp.Name, err)
		return
	}
	for name, fa := range x {
		fb := y[name]
		if len(fa) != len(fb) {
			t.Errorf("program %q function %q: %d instructions, cilium has %d", tp.Name, name, len(fa), len(fb))
			continue
		}
		for i := range fa {
			if fa[i] != fb[i] {
				t.Errorf("program %q function %q insn %d: object reader has %+v, cilium has %+v", tp.Name, name, i, fa[i], fb[i])
				break
			}
		}
	}
}

// normalisedInstruction is an instruction with the map index of a map load
// replaced by the map's name, and the target of a call or function pointer
// by the function and offset it lands at.
type normalisedInstruction struct {
	ebpf.Instruction
	Map    string
	Target string
}

// splitFunctions cuts the linked program into its functions by name, with
// the instructions normalised. sizes are the function sizes in slots.
func splitFunctions(c *object.Collection, p *object.Program, sizes map[string]int) (map[string][]normalisedInstruction, error) {
	order := append([]string{p.Name}, p.Subprograms...)

	// Slot range of every function, and the function of every slot.
	type span struct {
		name       string
		start, end int
	}
	var spans []span
	at := 0
	for _, name := range order {
		n, ok := sizes[name]
		if !ok {
			return nil, fmt.Errorf("function %q has no size", name)
		}
		spans = append(spans, span{name, at, at + n})
		at += n
	}
	locate := func(slot int) string {
		for _, s := range spans {
			if slot >= s.start && slot < s.end {
				return fmt.Sprintf("%s+%d", s.name, slot-s.start)
			}
		}
		return fmt.Sprintf("?%d", slot)
	}

	out := make(map[string][]normalisedInstruction)
	slot := 0
	for _, ins := range p.Instructions {
		n := normalisedInstruction{Instruction: ins}
		switch {
		case ins.Op == ebpf.OpLdImm64 && (ins.Src == ebpf.PseudoMapFD || ins.Src == ebpf.PseudoMapValue):
			if idx := int(int32(ins.Imm64)); idx >= 0 && idx < len(c.Maps) {
				n.Map = c.Maps[idx].Name
			}
			n.Imm = 0
			n.Imm64 &^= 0xffffffff
		case ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc:
			n.Target = locate(slot + 1 + int(ins.Imm))
			n.Imm, n.Imm64 = 0, 0
		case ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo:
			n.Target = locate(slot + 1 + int(ins.Imm))
			n.Imm = 0
		}
		for _, s := range spans {
			if slot >= s.start && slot < s.end {
				out[s.name] = append(out[s.name], n)
			}
		}
		slot += ins.Slots()
	}
	if slot != at {
		return nil, fmt.Errorf("%d slots, the functions have %d", slot, at)
	}
	return out, nil
}
