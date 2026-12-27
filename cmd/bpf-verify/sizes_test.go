package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// mapDef is a map of the "maps" section of an object.
type mapDef struct {
	name                                  string
	typ                                   maps.Type
	keySize, valueSize, maxEntries, flags uint32
}

// buildMapObject returns a little-endian BPF object with one program, called
// prog, and the maps defs. Every LdMapFD of the program names a map by its
// index in defs.
func buildMapObject(t *testing.T, section string, insns []ebpf.Instruction, defs ...mapDef) []byte {
	t.Helper()

	const (
		headerSize = 64
		symbolSize = 24
		defSize    = 20
		relocation = 1 // R_BPF_64_64
	)

	var (
		body     bytes.Buffer
		names    = []byte{0}
		strs     = []byte("\x00prog\x00")
		sections = []elf.Section64{{}}
		defData  []byte
		rels     []byte
		slot     int
	)

	symbols := make([]byte, symbolSize)
	symbol := func(name uint32, typ elf.SymType, section uint16, value, size uint64) {
		symbols, _ = binary.Append(symbols, binary.LittleEndian, elf.Sym64{
			Name: name, Info: byte(elf.STB_GLOBAL)<<4 | byte(typ), Shndx: section, Value: value, Size: size,
		})
	}

	// The relocation names the map, and leaves no addend.
	plain := slices.Clone(insns)
	for i := range plain {
		if plain[i].Op == ebpf.OpLdImm64 {
			plain[i].Imm, plain[i].Imm64 = 0, 0
		}
	}

	code := encodeProgram(t, plain...)
	symbol(1, elf.STT_FUNC, 1, 0, uint64(len(code)))

	for i, d := range defs {
		symbol(uint32(len(strs)), elf.STT_OBJECT, 3, uint64(i*defSize), defSize)
		strs = append(append(strs, d.name...), 0)
		defData, _ = binary.Append(defData, binary.LittleEndian, []uint32{uint32(d.typ), d.keySize, d.valueSize, d.maxEntries, d.flags})
	}

	for _, in := range insns {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoMapFD {
			rels, _ = binary.Append(rels, binary.LittleEndian, elf.Rel64{Off: uint64(slot * 8), Info: uint64(2+in.Imm)<<32 | relocation})
		}

		slot += in.Slots()
	}

	add := func(name string, s elf.Section64, data []byte) {
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}

		s.Name = uint32(len(names))
		s.Off = uint64(headerSize + body.Len())
		s.Size = uint64(len(data))
		names = append(append(names, name...), 0)
		sections = append(sections, s)

		body.Write(data)
	}

	alloc := uint64(elf.SHF_ALLOC)
	add(section, elf.Section64{Type: uint32(elf.SHT_PROGBITS), Flags: alloc | uint64(elf.SHF_EXECINSTR), Addralign: 8}, code)
	add(".rel"+section, elf.Section64{Type: uint32(elf.SHT_REL), Link: 5, Info: 1, Entsize: 16, Addralign: 8}, rels)
	add("maps", elf.Section64{Type: uint32(elf.SHT_PROGBITS), Flags: alloc | uint64(elf.SHF_WRITE), Addralign: 4}, defData)
	add("license", elf.Section64{Type: uint32(elf.SHT_PROGBITS), Flags: alloc, Addralign: 1}, []byte("GPL\x00"))
	add(".symtab", elf.Section64{Type: uint32(elf.SHT_SYMTAB), Link: 6, Info: 1, Entsize: symbolSize, Addralign: 8}, symbols)
	add(".strtab", elf.Section64{Type: uint32(elf.SHT_STRTAB), Addralign: 1}, strs)
	add(".shstrtab", elf.Section64{Type: uint32(elf.SHT_STRTAB), Addralign: 1}, append(slices.Clone(names), ".shstrtab\x00"...))

	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}

	header := elf.Header64{
		Type: uint16(elf.ET_REL), Machine: 247, Version: 1, Ehsize: headerSize,
		Shoff: uint64(headerSize + body.Len()), Shentsize: 64, Shnum: uint16(len(sections)), Shstrndx: 7,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	out, _ := binary.Append(nil, binary.LittleEndian, header)
	out = append(out, body.Bytes()...)
	out, _ = binary.Append(out, binary.LittleEndian, sections)

	return out
}

// sizelessObject is a kprobe that uses a ring buffer, a stack trace map and a
// perf event array that have no size, and a hash map of 7 entries.
func sizelessObject(t *testing.T) string {
	t.Helper()

	const (
		r1, r2, r3, r4, r6, r10 = ebpf.R1, ebpf.R2, ebpf.R3, ebpf.R4, ebpf.R6, ebpf.R10
	)

	return string(buildMapObject(t, "kprobe/f", []ebpf.Instruction{
		ebpf.Mov64Reg(r6, r1),
		ebpf.StDW(r10, -8, 0),
		ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.Mov64Imm(r3, 8), ebpf.Mov64Imm(r4, 0),
		ebpf.CallImm(130), // bpf_ringbuf_output
		ebpf.Mov64Reg(r1, r6), ebpf.LdMapFD(r2, 1), ebpf.Mov64Imm(r3, 0),
		ebpf.CallImm(27), // bpf_get_stackid
		ebpf.Mov64Reg(r1, r6), ebpf.LdMapFD(r2, 2), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -8),
		ebpf.Mov64Imm(ebpf.R5, 8),
		ebpf.CallImm(25), // bpf_perf_event_output
		ebpf.LdMapFD(r1, 3), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
		ebpf.CallImm(1), // bpf_map_lookup_elem
		ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	},
		mapDef{name: "rb", typ: maps.TypeRingBuf},
		mapDef{name: "stacks", typ: maps.TypeStackTrace, keySize: 4},
		mapDef{name: "events", typ: maps.TypePerfEventArray, keySize: 4, valueSize: 4},
		mapDef{name: "seen", typ: maps.TypeHash, keySize: 8, valueSize: 8, maxEntries: 7},
	))
}

func TestStandInSizes(t *testing.T) {
	stdin := sizelessObject(t)

	code, stdout, stderr := exec(t, stdin, "-kernel", "6.1,7.3", "-")

	const want = `
prog: accepted on 6.1, 7.3
  map rb: max entries 0, judged with 4096 as a stand-in; give the loader's size with -map rb=N
  map stacks: max entries 0, judged with 1 as a stand-in; value size 0, judged with 1016 as a stand-in; give the loader's size with -map stacks=N
`

	if code != exitOK || !strings.HasSuffix(stdout, want) || stderr != "" {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}

	// A size from -map is the loader's.
	code, stdout, stderr = exec(t, stdin, "-map", "rb=8192", "-map", "stacks=0x10", "-map", "seen=1", "-")
	if code != exitOK || strings.Contains(stdout, "max entries") || !strings.Contains(stdout, "value size 0") || stderr != "" {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}

	// It replaces a size of the object, here by one that no ring buffer has.
	code, stdout, _ = exec(t, stdin, "-map", "rb=100", "-")
	if code != exitUnverified || !strings.Contains(stdout, "ring buffer of 100 bytes") {
		t.Errorf("exit %d, stdout:\n%s", code, stdout)
	}
}

func TestStandInSizesJSON(t *testing.T) {
	code, stdout, _ := exec(t, sizelessObject(t), "-format", "json", "-")
	if code != exitOK {
		t.Errorf("exit %d\n%s", code, stdout)
	}

	var r jsonReport
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}

	want := []standIn{{Map: "rb", MaxEntries: 4096}, {Map: "stacks", MaxEntries: 1, ValueSize: 1016}}
	if got := r.Programs[0].Results[0].Sizes; !slices.Equal(got, want) {
		t.Errorf("sizes %+v, want %+v", got, want)
	}

	if !strings.Contains(stdout, `"sizes": [`) || strings.Contains(stdout, `"inner"`) {
		t.Errorf("got %s", stdout)
	}
}

func TestMapFlagErrors(t *testing.T) {
	stdin := sizelessObject(t)

	for _, tt := range []struct{ value, stderr string }{
		{"rb", `"rb": want NAME=ENTRIES`},
		{"=1", `"=1": want NAME=ENTRIES`},
		{"rb=", `"rb=": want NAME=ENTRIES`},
		{"rb=0", `ENTRIES must be a number from 1`},
		{"rb=-1", `ENTRIES must be a number from 1`},
		{"rb=4294967296", `ENTRIES must be a number from 1`},
		{"nope=1", `-map: no map "nope" (the object has rb, stacks, events, seen)`},
	} {
		code, stdout, stderr := exec(t, stdin, "-map", tt.value, "-")
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, tt.stderr) {
			t.Errorf("-map %s: exit %d, stdout %q, stderr %q", tt.value, code, stdout, stderr)
		}
	}
}

func TestSizeMaps(t *testing.T) {
	c := &object.Collection{Maps: []*object.MapSpec{
		{Name: "outer", Type: maps.TypeHashOfMaps, KeySize: 4, Inner: &object.MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 4}},
		{Name: "array", Type: maps.TypeArray, KeySize: 4, ValueSize: 4},
		{Name: "percpu", Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 4},
		{Name: "task", Type: maps.TypeTaskStorage, KeySize: 4, ValueSize: 4},
		{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4},
		{Name: "unused", Type: maps.TypeHash, KeySize: 4, ValueSize: 4},
		{Name: "build_ids", Type: maps.TypeStackTrace, KeySize: 4, MaxEntries: 8, Flags: maps.StackBuildID},
	}}
	before := slices.Clone(c.Maps)

	got := sizeMaps(c, map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true, 6: true})

	want := []standIn{
		{Map: "outer", MaxEntries: 1},
		{Map: "outer", MaxEntries: 1, Inner: true},
		{Map: "build_ids", ValueSize: 127 * 32},
	}
	if !slices.Equal(got, want) {
		t.Errorf("stand-ins %+v, want %+v", got, want)
	}

	var entries []uint32
	for _, m := range c.Maps {
		entries = append(entries, m.MaxEntries)
	}

	if want := []uint32{1, 0, 0, 0, uint32(runtime.NumCPU()), 0, 8}; !slices.Equal(entries, want) {
		t.Errorf("max entries %v, want %v", entries, want)
	}

	if before[0].MaxEntries != 0 || before[0].Inner.MaxEntries != 0 {
		t.Error("the specs of the object changed")
	}

	if line := want[1].String(); line != "map outer (inner maps): max entries 0, judged with 1 as a stand-in" {
		t.Errorf("line %q", line)
	}
}

// verifyWith reports whether the walk accepts the program for the release with
// these maps.
func verifyWith(release string, typ progs.Type, insns []ebpf.Instruction, specs ...verifier.MapSpec) error {
	targets, err := parseTargets(release)
	if err != nil {
		return err
	}

	_, err = verifier.Verify(&verifier.Program{Instructions: insns, Type: typ, Maps: specs, GPL: true},
		verifier.WithFeatures(targets[0].set))

	return err
}

// TestStandInSizesAcceptNoMore checks the claim behind the stand-ins: what the
// walk accepts with the smallest size of a map, it accepts with larger ones.
func TestStandInSizesAcceptNoMore(t *testing.T) {
	const (
		r0, r1, r2, r3, r4, r6, r10 = ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R3, ebpf.R4, ebpf.R6, ebpf.R10
	)

	var (
		end = []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}

		// key stores n as a key and points the register at it.
		key = func(reg ebpf.Register, n int32) []ebpf.Instruction {
			return []ebpf.Instruction{ebpf.StDW(r10, -8, 0), ebpf.StW(r10, -8, n), ebpf.Mov64Reg(reg, r10), ebpf.Add64Imm(reg, -8)}
		}

		call = func(id int32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.CallImm(id)} }

		ld = func(reg ebpf.Register) []ebpf.Instruction { return []ebpf.Instruction{ebpf.LdMapFD(reg, 0)} }
	)

	// mov returns the instructions that set a register to a number.
	mov := func(reg ebpf.Register, n int32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.Mov64Imm(reg, n)} }

	lookup := func(n int32) []ebpf.Instruction {
		return slices.Concat(ld(r1), key(r2, n), call(1), []ebpf.Instruction{ebpf.JneImm(r0, 0, 2)}, end,
			[]ebpf.Instruction{ebpf.LdxW(r1, r0, 0)}, end)
	}
	unchecked := slices.Concat(ld(r1), key(r2, 0), call(1), []ebpf.Instruction{ebpf.LdxW(r1, r0, 0)}, end)
	update := slices.Concat(key(r3, 1), key(r2, 1), ld(r1), mov(r4, 0), call(2), end)
	remove := slices.Concat(ld(r1), key(r2, 5), call(3), end)
	tail := func(n int32) []ebpf.Instruction { return slices.Concat(ld(r2), mov(r3, n), call(12), end) }
	output := slices.Concat(key(r2, 0), ld(r1), mov(r3, 8), mov(r4, 0), call(130), end)
	reserve := func(size int32) []ebpf.Instruction {
		return slices.Concat(ld(r1), mov(r2, size), mov(r3, 0), call(131), []ebpf.Instruction{ebpf.JneImm(r0, 0, 2)}, end,
			[]ebpf.Instruction{ebpf.Mov64Reg(r1, r0)}, mov(r2, 0), call(132), end)
	}
	push := slices.Concat(key(r2, 3), ld(r1), mov(r3, 0), call(87), end)
	peek := slices.Concat(key(r2, 3), ld(r1), call(89), end)
	stackID := slices.Concat([]ebpf.Instruction{ebpf.Mov64Reg(r6, r1)}, ld(r2), mov(r3, 0), call(27), end)
	redirect := func(n int32) []ebpf.Instruction {
		return slices.Concat(ld(r1), mov(r2, n), mov(r3, 0), call(51), []ebpf.Instruction{ebpf.Exit()})
	}
	inner := func(n int32) []ebpf.Instruction {
		return slices.Concat(ld(r1), key(r2, n), call(1), []ebpf.Instruction{ebpf.JneImm(r0, 0, 2)}, end,
			[]ebpf.Instruction{ebpf.Mov64Reg(r1, r0)}, key(r2, n), call(1), []ebpf.Instruction{ebpf.JneImm(r0, 0, 2)}, end,
			[]ebpf.Instruction{ebpf.LdxW(r1, r0, 0)}, end)
	}

	sizes := []uint32{1, 2, 64, 4096, 1 << 24, 1 << 31}
	rings := []uint32{ringSize, 2 * ringSize, 1 << 24, 1 << 31}
	lookups := [][]ebpf.Instruction{lookup(0), lookup(5), unchecked, update, remove}
	hash := func(typ maps.Type) verifier.MapSpec { return verifier.MapSpec{Type: typ, KeySize: 4, ValueSize: 4} }
	outer := func(typ maps.Type) verifier.MapSpec {
		return verifier.MapSpec{Type: typ, KeySize: 4, ValueSize: 4,
			Inner: &verifier.MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1}}
	}

	for _, tt := range []struct {
		spec  verifier.MapSpec
		typ   progs.Type
		sizes []uint32
		progs [][]ebpf.Instruction
	}{
		{hash(maps.TypeHash), progs.TypeKprobe, sizes, lookups},
		{hash(maps.TypePerCPUHash), progs.TypeKprobe, sizes, lookups},
		{hash(maps.TypeLRUHash), progs.TypeKprobe, sizes, lookups},
		{hash(maps.TypeLRUPerCPUHash), progs.TypeKprobe, sizes, lookups},
		{verifier.MapSpec{Type: maps.TypeLPMTrie, KeySize: 8, ValueSize: 4, Flags: maps.LPMNoPrealloc}, progs.TypeKprobe, sizes, lookups},
		{hash(maps.TypeProgArray), progs.TypeKprobe, sizes, [][]ebpf.Instruction{tail(0), tail(5), tail(-1)}},
		{verifier.MapSpec{Type: maps.TypeRingBuf}, progs.TypeKprobe, rings, [][]ebpf.Instruction{output, reserve(8), reserve(8192)}},
		{verifier.MapSpec{Type: maps.TypeQueue, ValueSize: 4}, progs.TypeKprobe, sizes, [][]ebpf.Instruction{push, peek}},
		{verifier.MapSpec{Type: maps.TypeStack, ValueSize: 4}, progs.TypeKprobe, sizes, [][]ebpf.Instruction{push, peek}},
		{verifier.MapSpec{Type: maps.TypeBloomFilter, ValueSize: 4}, progs.TypeKprobe, sizes, [][]ebpf.Instruction{push, peek}},
		{verifier.MapSpec{Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 8}, progs.TypeKprobe, sizes, [][]ebpf.Instruction{stackID}},
		{verifier.MapSpec{Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 1016}, progs.TypeKprobe, sizes, [][]ebpf.Instruction{stackID}},
		{hash(maps.TypeDevMap), progs.TypeXDP, sizes, [][]ebpf.Instruction{redirect(0), redirect(5)}},
		{hash(maps.TypeDevMapHash), progs.TypeXDP, sizes, [][]ebpf.Instruction{redirect(0), redirect(5)}},
		{hash(maps.TypeCPUMap), progs.TypeXDP, sizes, [][]ebpf.Instruction{redirect(0), redirect(5)}},
		{hash(maps.TypeXSKMap), progs.TypeXDP, sizes, [][]ebpf.Instruction{redirect(0), redirect(5)}},
		{outer(maps.TypeArrayOfMaps), progs.TypeKprobe, sizes, [][]ebpf.Instruction{inner(0), inner(5)}},
		{outer(maps.TypeHashOfMaps), progs.TypeKprobe, sizes, [][]ebpf.Instruction{inner(0), inner(5)}},
	} {
		accepted := 0

		for i, p := range tt.progs {
			for _, release := range []string{"5.4", "5.10", "6.1", "6.12", "6.18", "7.3"} {
				spec := tt.spec
				spec.MaxEntries = tt.sizes[0]

				if err := verifyWith(release, tt.typ, p, spec); err != nil {

					continue
				}

				accepted++

				for _, n := range tt.sizes[1:] {
					spec.MaxEntries = n
					if err := verifyWith(release, tt.typ, p, spec); err != nil {
						t.Errorf("%v, program %d, %s: accepted with %d entries, not with %d: %v",
							spec.Type, i, release, tt.sizes[0], n, err)
					}
				}
			}
		}

		if accepted == 0 {
			t.Errorf("%v: no program is accepted", tt.spec.Type)
		}
	}
}

// TestArraySizeAcceptsLess is why an array gets no stand-in: a program with
// constant keys that the walk accepts for an array of one entry is too complex
// for a larger one.
func TestArraySizeAcceptsLess(t *testing.T) {
	const (
		r0, r1, r2, r10 = ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R10
		keys, tail      = 11, 1000
	)

	var p []ebpf.Instruction

	// Each key is 1 or 2. An array of one entry has neither, so the walk
	// does not need to know which it is.
	for i := range keys {
		p = append(p, ebpf.CallImm(7), ebpf.Mov64Imm(r1, 1), ebpf.JsetImm(r0, 1, 1), ebpf.Mov64Imm(r1, 2),
			ebpf.StxW(r10, r1, int16(-8*(i+1))))
	}

	for range tail {
		p = append(p, ebpf.Mov64Imm(r0, 0))
	}

	for i := range keys {
		p = append(p, ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, int32(-8*(i+1))), ebpf.CallImm(1))
	}

	p = append(p, ebpf.Mov64Imm(r0, 0), ebpf.Exit())

	spec := verifier.MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	if err := verifyWith("7.3", progs.TypeKprobe, p, spec); err != nil {
		t.Fatalf("one entry: %v", err)
	}

	spec.MaxEntries = 3
	if err := verifyWith("7.3", progs.TypeKprobe, p, spec); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("three entries: %v, want a program that is too large", err)
	}
}
