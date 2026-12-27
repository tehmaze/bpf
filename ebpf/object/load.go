package object

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Relocation types of the BPF ELF psABI.
const (
	rBPF64_64 = 1  // LD_IMM64 map (or data) reference
	rBPF64_32 = 10 // call target
)

// mapDefSize is the size of the five-word legacy struct bpf_map_def.
const mapDefSize = 20

// flagRdonlyProg is BPF_F_RDONLY_PROG, which libbpf sets on .rodata.
const flagRdonlyProg = 1 << 7

// maxZeroInit is the largest .bss that is given an Init of zeros.
const maxZeroInit = 64 << 20

// Load reads a BPF ELF object.
//
// An error is returned only for an object that is not a BPF ELF file or
// whose BTF or relocations are malformed; programs that cannot be loaded
// carry their own [Program.Err].
func Load(r io.ReaderAt, opts ...Option) (*Collection, error) {
	var cfg config
	for _, o := range opts {
		o(&cfg)
	}
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("object: %w", err)
	}
	defer func() { _ = f.Close() }()
	return load(f, &cfg)
}

// LoadFile reads the BPF ELF object at path.
func LoadFile(path string, opts ...Option) (*Collection, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	return Load(fh, opts...)
}

// key identifies a function by section index and byte offset.
type key struct {
	sec int
	off uint64
}

// prep is a function with its relocations applied, before linking.
type prep struct {
	prog  *Program
	name  string
	sec   string
	key   key
	lo    int                // index of the first instruction in the section
	insns []ebpf.Instruction // relocated body
	calls map[int]key        // instruction index -> callee
	maps  map[int]bool

	// core are the CO-RE records that apply to the function.
	core []btf.CORERelo

	// jts are the loads of jump tables, by instruction index.
	jts map[int]jtRef

	// supplied is set for a function given by [WithFuncs]: it has no
	// section, key or debug info.
	supplied bool

	// secSlot is the slot of the function's first instruction in its
	// section, and slots the length of its body in slots.
	secSlot, slots int

	// externs are the kfunc calls and ksym loads of the function, by
	// instruction index.
	externs map[int]externRef

	// relocd are the instructions a relocation record applies to.
	relocd map[int]bool

	errs []error

	// unknown is set for a program whose section name gives no type.
	unknown bool
}

// externRef is a reference to a kfunc or ksym before it has an index in
// [Collection.Externs].
type externRef struct {
	name string
	kind ebpf.ExternKind
	typ  uint32
	weak bool
}

// jtRef is a load of a jump table: the table's offset in .jumptables and its
// entries, as slots of the function's section.
type jtRef struct {
	off     uint64
	entries []uint64
}

func (p *prep) fail(err error) { p.errs = append(p.errs, err) }

type loader struct {
	f     *elf.File
	cfg   *config
	order binary.ByteOrder
	syms  []elf.Symbol // syms[i-1] is symbol i
	coll  *Collection
	ext   *btf.Ext

	mapIndex map[int]int // symbol index (1-based) -> map index
	kconfig  map[string]bool
	byKey    map[key]*prep

	// supplied are the preps of the functions of [WithFuncs] that a call
	// refers to, by name.
	supplied map[string]*prep

	// ksyms are the FUNC and VAR types of the .ksyms section of the BTF, by
	// name.
	ksyms map[string]*btf.Type

	// externIdx maps a kfunc or ksym to its index in Collection.Externs.
	externIdx map[externKey]int

	// dataMap maps a global data section index to its map index.
	dataMap map[int]int

	// jtSec is the index of the .jumptables section, or -1; jtData is its
	// content.
	jtSec  int
	jtData []byte

	// arenaSec is the index of the .addr_space.1 section (the __arena
	// global variables), or -1; arenaMap is the index of the arena map
	// that holds them, or -1, and arenaErr says why there is none.
	arenaSec, arenaMap int
	arenaErr           error

	// valuesOff is the byte offset of the "values" member of each BTF map
	// that has one, by map index.
	valuesOff map[int]uint32

	jtMaps map[jtKey]int

	// coreCache holds the fixups of CO-RE relocations already resolved
	// against the target BTF.
	coreCache map[coreKey]coreResult
}

// externKey identifies an extern by kind and name.
type externKey struct {
	kind ebpf.ExternKind
	name string
}

// jtKey identifies the jump table map of a table in a linked program.
type jtKey struct {
	root, owner *prep
	off         uint64
}

func load(f *elf.File, cfg *config) (*Collection, error) {
	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("object: machine %v is not BPF", f.Machine)
	}
	if f.Class != elf.ELFCLASS64 {
		return nil, errors.New("object: not a 64-bit object")
	}
	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, fmt.Errorf("object: %w", err)
	}
	l := &loader{
		f: f, cfg: cfg, order: f.ByteOrder, syms: syms,
		coll:     &Collection{ByteOrder: f.ByteOrder, cpus: cfg.cpus, vmOpts: cfg.vmOpts, shared: cfg.shared},
		mapIndex: map[int]int{}, kconfig: map[string]bool{}, byKey: map[key]*prep{}, supplied: map[string]*prep{},
		ksyms: map[string]*btf.Type{}, externIdx: map[externKey]int{},
		dataMap: map[int]int{}, jtSec: -1, arenaSec: -1, arenaMap: -1, valuesOff: map[int]uint32{}, jtMaps: map[jtKey]int{},
	}
	if err := l.readMeta(); err != nil {
		return nil, err
	}
	if err := l.readBTF(); err != nil {
		return nil, err
	}
	l.fixDatasecs()
	l.hiddenFuncs()
	if err := l.legacyMaps(); err != nil {
		return nil, err
	}
	if err := l.btfMaps(); err != nil {
		return nil, err
	}
	if err := l.dataMaps(); err != nil {
		return nil, err
	}
	if err := l.arenaData(); err != nil {
		return nil, err
	}
	l.variables()
	preps, err := l.prepare()
	if err != nil {
		return nil, err
	}
	if err := l.mapSlots(); err != nil {
		return nil, err
	}
	for _, p := range preps {
		if p.sec == ".text" {
			continue // a subprogram: appended to the programs that call it
		}
		if err := l.link(p); err != nil {
			return nil, err
		}
		l.coll.Programs = append(l.coll.Programs, p.prog)
	}
	return l.coll, nil
}

func (l *loader) section(name string) (int, *elf.Section) {
	for i, s := range l.f.Sections {
		if s.Name == name {
			return i, s
		}
	}
	return -1, nil
}

// readMeta reads the "license" and "version" sections.
func (l *loader) readMeta() error {
	if _, s := l.section("license"); s != nil && s.Type == elf.SHT_PROGBITS {
		data, err := s.Data()
		if err != nil {
			return fmt.Errorf("object: license: %w", err)
		}
		if i := bytes.IndexByte(data, 0); i >= 0 {
			data = data[:i]
		}
		l.coll.License = string(data)
	}
	if _, s := l.section("version"); s != nil && s.Type == elf.SHT_PROGBITS {
		data, err := s.Data()
		if err != nil {
			return fmt.Errorf("object: version: %w", err)
		}
		if len(data) == 4 {
			l.coll.KernelVersion = l.order.Uint32(data)
		}
	}
	return nil
}

func (l *loader) readBTF() error {
	_, s := l.section(".BTF")
	if s == nil {
		return nil
	}
	data, err := s.Data()
	if err != nil {
		return fmt.Errorf("object: .BTF: %w", err)
	}
	if l.coll.BTF, err = btf.Parse(data); err != nil {
		return fmt.Errorf("object: %w", err)
	}
	if _, ext := l.section(".BTF.ext"); ext != nil {
		data, err := ext.Data()
		if err != nil {
			return fmt.Errorf("object: .BTF.ext: %w", err)
		}
		if l.ext, err = btf.ParseExt(data, l.coll.BTF); err != nil {
			return fmt.Errorf("object: %w", err)
		}
	}
	if ks := l.coll.BTF.Datasec(".kconfig"); ks != nil {
		for _, si := range ks.Secs {
			if v := l.coll.BTF.Type(si.Type); v != nil && v.Kind == btf.KindVar {
				l.kconfig[v.Name] = true
			}
		}
	}
	if ks := l.coll.BTF.Datasec(".ksyms"); ks != nil {
		for _, si := range ks.Secs {
			if t := l.coll.BTF.Type(si.Type); t != nil && (t.Kind == btf.KindVar || t.Kind == btf.KindFunc) {
				l.ksyms[t.Name] = t
			}
		}
	}
	return nil
}

// dataSyms returns the object symbols of section idx, ordered by value, with
// their 1-based symbol numbers.
func (l *loader) dataSyms(idx int) (nums []int) {
	for i, s := range l.syms {
		if int(s.Section) != idx || s.Name == "" {
			continue
		}
		switch elf.ST_TYPE(s.Info) {
		case elf.STT_SECTION, elf.STT_FILE:
			continue
		}
		nums = append(nums, i+1)
	}
	sort.Slice(nums, func(a, b int) bool { return l.syms[nums[a]-1].Value < l.syms[nums[b]-1].Value })
	return nums
}

func (l *loader) legacyMaps() error {
	idx, s := l.section("maps")
	if s == nil {
		return nil
	}
	data, err := s.Data()
	if err != nil {
		return fmt.Errorf("object: maps: %w", err)
	}
	for _, n := range l.dataSyms(idx) {
		sym := l.syms[n-1]
		if sym.Size < mapDefSize || sym.Value+mapDefSize > uint64(len(data)) {
			return fmt.Errorf("object: map %q: bad size %d (want >= %d)", sym.Name, sym.Size, mapDefSize)
		}
		d := data[sym.Value:]
		l.mapIndex[n] = len(l.coll.Maps)
		l.coll.Maps = append(l.coll.Maps, &MapSpec{
			Name:       sym.Name,
			Type:       maps.Type(l.order.Uint32(d[0:])),
			KeySize:    l.order.Uint32(d[4:]),
			ValueSize:  l.order.Uint32(d[8:]),
			MaxEntries: l.order.Uint32(d[12:]),
			Flags:      l.order.Uint32(d[16:]),
		})
	}
	return nil
}

func (l *loader) btfMaps() error {
	idx, s := l.section(".maps")
	if s == nil {
		return nil
	}
	b := l.coll.BTF
	if b == nil {
		return errors.New("object: .maps section without .BTF")
	}
	vars := map[string]*btf.Type{}
	if ds := b.Datasec(".maps"); ds != nil {
		for _, si := range ds.Secs {
			if v := b.Type(si.Type); v != nil && v.Kind == btf.KindVar {
				vars[v.Name] = v
			}
		}
	}
	for _, n := range l.dataSyms(idx) {
		sym := l.syms[n-1]
		def := &MapSpec{Name: sym.Name}
		v := vars[sym.Name]
		if v == nil {
			return fmt.Errorf("object: map symbol %q has no BTF variable in .maps", sym.Name)
		}
		var vo int64
		vo, def.Err = parseBTFMap(b, b.Strip(v.Ref), def, false)
		if vo >= 0 {
			l.valuesOff[len(l.coll.Maps)] = uint32(vo)
		}
		l.mapIndex[n] = len(l.coll.Maps)
		l.coll.Maps = append(l.coll.Maps, def)
	}
	return nil
}

// dataSection reports whether a section name is one of libbpf's global data
// sections: .data, .rodata, .bss and .percpu, with or without a ".suffix".
func dataSection(name string) (readOnly bool, ok bool) {
	for _, p := range []string{".data", ".rodata", ".bss", ".percpu"} {
		if name == p || strings.HasPrefix(name, p+".") {
			return p == ".rodata", true
		}
	}
	return false, false
}

// dataMaps creates, as libbpf does, an array map of one entry for each
// non-empty global data section, and reads the .jumptables section.
func (l *loader) dataMaps() error {
	for i, s := range l.f.Sections {
		if s.Name == ".jumptables" && s.Type == elf.SHT_PROGBITS {
			data, err := s.Data()
			if err != nil {
				return fmt.Errorf("object: .jumptables: %w", err)
			}
			l.jtSec, l.jtData = i, data
			continue
		}
		ro, ok := dataSection(s.Name)
		if !ok || s.Size == 0 || s.Flags&elf.SHF_EXECINSTR != 0 {
			continue
		}
		var data []byte
		switch s.Type {
		case elf.SHT_PROGBITS:
			var err error
			if data, err = s.Data(); err != nil {
				return fmt.Errorf("object: %s: %w", s.Name, err)
			}
		case elf.SHT_NOBITS:
			if s.Size > maxZeroInit {
				l.dataMap[i] = len(l.coll.Maps)
				l.coll.Maps = append(l.coll.Maps, &MapSpec{
					Name: s.Name, Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(min(s.Size, math.MaxUint32)), MaxEntries: 1,
					Internal: true,
					Err:      fmt.Errorf("%w: %s has %d bytes of zeros", ErrUnsupportedMap, s.Name, s.Size),
				})
				continue
			}
			data = make([]byte, s.Size)
		default:
			continue
		}
		typ := maps.TypeArray
		if s.Name == ".percpu" || strings.HasPrefix(s.Name, ".percpu.") {
			typ = maps.TypePerCPUArray
		}
		def := &MapSpec{
			Name: s.Name, Type: typ, KeySize: 4, ValueSize: uint32(len(data)), MaxEntries: 1,
			Internal: true, ReadOnly: ro, Init: data,
		}
		if ro {
			def.Flags = flagRdonlyProg
		}
		// As libbpf: the value of a global data map is described by the
		// section's DATASEC, and the key by nothing.
		if l.coll.BTF != nil {
			if ts := l.coll.BTF.TypesByName(s.Name, btf.KindDatasec); len(ts) > 0 {
				def.Value = ts[0].ID
			}
		}
		l.dataMap[i] = len(l.coll.Maps)
		l.coll.Maps = append(l.coll.Maps, def)
	}
	return nil
}

// arenaSection is the section of the __arena global variables.
const arenaSection = ".addr_space.1"

// arenaPage is the page size that arena offsets are counted in: the arena's
// max_entries is a number of pages, and x86_64 pages are 4 KiB.
const arenaPage = 4096

// arenaDefaultPages is the size of an arena that declares no max_entries,
// as libbpf sizes it: 4 GiB.
const arenaDefaultPages = 1 << 32 / arenaPage

// arenaData finds the .addr_space.1 section and the one arena map that holds
// its variables. As libbpf does on a kernel that takes LD_IMM64 offsets over
// the full 32 bits, the variables go in the last pages of the arena: the
// map's InitOffset is its size less the variables rounded up to a page. A
// problem is kept in arenaErr and fails the programs that use the
// variables.
func (l *loader) arenaData() error {
	idx, s := l.section(arenaSection)
	if s == nil {
		return nil
	}
	l.arenaSec = idx
	var data []byte
	switch s.Type {
	case elf.SHT_PROGBITS:
		var err error
		if data, err = s.Data(); err != nil {
			return fmt.Errorf("object: %s: %w", arenaSection, err)
		}
	case elf.SHT_NOBITS:
		data = make([]byte, s.Size)
	}
	for i, m := range l.coll.Maps {
		if m.Type != maps.TypeArena {
			continue
		}
		if l.arenaMap >= 0 {
			l.arenaErr = fmt.Errorf("%w: maps %q and %q are both arenas; __arena variables need exactly one",
				ErrUnsupportedReloc, l.coll.Maps[l.arenaMap].Name, m.Name)
			return nil
		}
		l.arenaMap = i
	}
	if l.arenaMap < 0 {
		l.arenaErr = fmt.Errorf("%w: __arena variables without an arena map", ErrUnsupportedReloc)
		return nil
	}
	m := l.coll.Maps[l.arenaMap]
	pages := uint64(m.MaxEntries)
	if pages == 0 {
		pages = arenaDefaultPages
	}
	size := pages * arenaPage
	need := (uint64(len(data)) + arenaPage - 1) / arenaPage * arenaPage
	if need > size {
		l.arenaErr = fmt.Errorf("%w: arena %q has %d bytes, too few for %d bytes of __arena variables",
			ErrUnsupportedReloc, m.Name, size, len(data))
		l.arenaMap = -1
		return nil
	}
	m.Init, m.InitOffset = data, size-need
	return nil
}

// mapSlots reads the relocations of the .maps section, which are the
// initializers of the "values" members of program arrays and maps in maps.
func (l *loader) mapSlots() error {
	idx, _ := l.section(".maps")
	if idx < 0 {
		return nil
	}
	syms := l.dataSyms(idx)
	for _, rs := range l.f.Sections {
		if rs.Type != elf.SHT_REL || int(rs.Info) != idx {
			continue
		}
		data, err := rs.Data()
		if err != nil {
			return fmt.Errorf("object: %s: %w", rs.Name, err)
		}
		if len(data)%16 != 0 {
			return fmt.Errorf("object: %s: size %d is not a multiple of 16", rs.Name, len(data))
		}
		for off := 0; off < len(data); off += 16 {
			rOff := l.order.Uint64(data[off:])
			symNo := int(l.order.Uint64(data[off+8:]) >> 32)
			if symNo < 1 || symNo > len(l.syms) {
				return fmt.Errorf("object: %s: bad symbol index %d", rs.Name, symNo)
			}
			mi := -1
			for _, n := range syms {
				if m := l.syms[n-1]; m.Value <= rOff && rOff < m.Value+m.Size {
					mi = l.mapIndex[n]
					rOff -= m.Value
				}
			}
			vo, ok := l.valuesOff[mi]
			if mi < 0 || !ok {
				if mi >= 0 && l.coll.Maps[mi].Err != nil {
					continue
				}
				return fmt.Errorf("object: %s: relocation at %#x is not in the values of a map", rs.Name, rOff)
			}
			def := l.coll.Maps[mi]
			if rOff < uint64(vo) || (rOff-uint64(vo))%8 != 0 {
				return fmt.Errorf("object: map %q: initializer at offset %#x is not a slot of values", def.Name, rOff)
			}
			slot := MapSlot{Index: uint32((rOff - uint64(vo)) / 8), Map: -1}
			sym := l.syms[symNo-1]
			if def.Type == maps.TypeProgArray {
				if elf.ST_TYPE(sym.Info) != elf.STT_FUNC {
					def.Err = fmt.Errorf("%w: %q slot %d is not a function", ErrUnsupportedMap, def.Name, slot.Index)
					continue
				}
				slot.Program = sym.Name
			} else {
				target, ok := l.mapIndex[symNo]
				if !ok {
					def.Err = fmt.Errorf("%w: %q slot %d is not a map", ErrUnsupportedMap, def.Name, slot.Index)
					continue
				}
				slot.Map = target
			}
			def.Slots = append(def.Slots, slot)
		}
	}
	for _, m := range l.coll.Maps {
		slots := m.Slots
		sort.Slice(slots, func(a, b int) bool { return slots[a].Index < slots[b].Index })
	}
	return nil
}
