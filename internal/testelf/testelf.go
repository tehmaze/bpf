package testelf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
)

// Errors reported per function in [Func.Err]; test with [errors.Is].
var (
	// ErrCORE marks a function that has CO-RE relocations in .BTF.ext.
	ErrCORE = errors.New("testelf: CO-RE relocation")

	// ErrKfunc marks a call to a kernel function (kfunc), a relocation
	// against an undefined function symbol.
	ErrKfunc = errors.New("testelf: kfunc call")

	// ErrKsym marks a reference to an undefined variable symbol (a ksym).
	ErrKsym = errors.New("testelf: ksym reference")

	// ErrGlobalData marks a reference to global data: the .data, .rodata and
	// .bss sections and .kconfig externs.
	ErrGlobalData = errors.New("testelf: global data")

	// ErrUnsupportedReloc marks a relocation of a type or shape that the
	// loader does not handle, such as a pointer to a function.
	ErrUnsupportedReloc = errors.New("testelf: unsupported relocation")

	// ErrUnsupportedMap marks a map definition that the loader does not
	// handle, such as a map in map; it is reported in [MapDef.Err] and in
	// the [Func.Err] of every function that uses the map.
	ErrUnsupportedMap = errors.New("testelf: unsupported map definition")
)

// Relocation types of the BPF ELF psABI.
const (
	rBPF64_64 = 1  // LD_IMM64 map (or data) reference
	rBPF64_32 = 10 // call target
)

// mapDefSize is the size of the five-word legacy struct bpf_map_def.
const mapDefSize = 20

// MapDef is a map definition, either a legacy struct bpf_map_def from the
// "maps" section or a BTF-defined map from ".maps".
type MapDef struct {
	Name       string
	Type       uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32

	// MapExtra is the map_extra attribute, for the map types that use it
	// (arenas, bloom filters).
	MapExtra uint64

	// Internal marks a map that libbpf would create for a global data
	// section: an array of one entry whose value is the section, named after
	// the section (".data", ".rodata.str1.1", ".bss").
	Internal bool

	// ReadOnly marks a map that is frozen once initialised: .rodata and the
	// jump table maps. For .rodata, Flags also has BPF_F_RDONLY_PROG, as in
	// libbpf.
	ReadOnly bool

	// Init is the initial value of key 0 of an Internal map: the section's
	// bytes, or zeros for .bss. It is nil for other maps.
	Init []byte

	// Value is the BTF type of the value of a map defined in .maps; 0 for
	// other maps.
	Value uint32

	// Inner is the template of the maps inside a map-in-map, from
	// __array(values, struct {...}); nil for other maps. Its Name is empty.
	Inner *MapDef

	// Slots are the initial entries of a program array or a map-in-map, from
	// a "values" initializer, by index, in ascending order.
	Slots []MapSlot

	// JumpTable is set on the maps of type 34 (BPF_MAP_TYPE_INSN_ARRAY)
	// that stand for a jump table: the target of each entry, as an
	// instruction slot of the linked program of the function named in Owner.
	JumpTable []uint32

	// Owner is the function whose linked program a jump table map belongs
	// to; it is empty for other maps.
	Owner string

	// Err is non-nil when the definition could not be interpreted; the other
	// fields are then unreliable. Functions that use the map fail with it.
	Err error
}

// MapSlot is an initial entry of a program array or a map-in-map.
type MapSlot struct {
	// Index is the key of the entry.
	Index uint32

	// Map is the index in [Object.Maps] of the inner map, for a map-in-map;
	// -1 for a program array.
	Map int

	// Func is the name of the program, for a program array; empty for a
	// map-in-map. Look it up with [Object.Func].
	Func string
}

// Map types that the loader gives meaning to.
const (
	mapTypeArray       = 2
	mapTypePerCPUArray = 6
	mapTypeProgArray   = 3
	mapTypeArrayOfMaps = 12
	mapTypeHashOfMaps  = 13
	mapTypeInsnArray   = 34
)

// flagRdonlyProg is BPF_F_RDONLY_PROG, which libbpf sets on .rodata.
const flagRdonlyProg = 1 << 7

// maxZeroInit is the largest .bss that is given an Init of zeros.
const maxZeroInit = 64 << 20

// Func is one function of an object: a program (a function in a section such
// as "socket" or "xdp") or a subprogram (a function in ".text").
type Func struct {
	// Name is the function's symbol name.
	Name string

	// Section is the name of the ELF section that holds the function.
	Section string

	// Linkage is [LinkageStatic] or [LinkageGlobal]: from the BTF FUNC type,
	// or from the symbol binding in an object without BTF.
	Linkage uint32

	// Tags are the strings of the BTF DECL_TAGs on the function, such as
	// "comment:test_retval=42", in BTF order.
	Tags []string

	// Raw is the function's own body as compiled: no relocation applied, so
	// map loads and calls still carry the assembler's placeholders.
	Raw []ebpf.Instruction

	// Insns is the runnable program: Raw with map loads resolved to
	// [ebpf.PseudoMapFD] indices of [Object.Maps], followed by a copy of
	// every function it calls, transitively and once each, with the call
	// immediates pointing at the copies. It is nil when Err is non-nil.
	Insns []ebpf.Instruction

	// Subprogs are the names of the appended functions, in order.
	Subprogs []string

	// Maps are the indices into [Object.Maps] that Insns refer to, sorted.
	// They include the jump table maps created for this function.
	Maps []int

	// FuncInfo are the func_info records of Insns: one for the function at
	// slot 0 and one for each appended subprogram at the slot where its copy
	// starts. It is empty when the object has no .BTF.ext.
	FuncInfo []FuncInfo

	// LineInfo are the line_info records of the function and its appended
	// subprograms, rebased onto Insns the same way as FuncInfo.
	LineInfo []LineInfo

	// Err is nil, or the reasons the function cannot be loaded: an
	// errors.Join of wrapped [ErrCORE], [ErrKfunc], [ErrKsym],
	// [ErrGlobalData], [ErrUnsupportedReloc] and [ErrUnsupportedMap] values,
	// including those of the functions it calls.
	Err error
}

// IsSubprogram reports whether the function lives in ".text", where the
// compiler puts functions that are only called by other functions.
func (f *Func) IsSubprogram() bool { return f.Section == ".text" }

// Object is a loaded BPF object file.
type Object struct {
	// Maps are the map definitions: legacy maps first, ordered by symbol
	// offset, then BTF maps ordered by symbol offset, then the global data
	// maps in section order, then the jump tables, which belong to one
	// function each. A map's index is its position here, and is what
	// relocated LD_IMM64 instructions carry in Imm.
	Maps []MapDef

	// Funcs are all functions, ordered by section and offset.
	Funcs []*Func

	// Programs maps a section name to the linked instructions of its function,
	// for sections that hold exactly one loadable function. It exists for
	// objects built one program per section; use Funcs otherwise.
	Programs map[string][]ebpf.Instruction

	// BTF is the parsed .BTF section, nil when the object has none.
	BTF *BTF

	// RawBTF is the .BTF section as it is in the file, loadable as program
	// BTF; nil when the object has none.
	RawBTF []byte

	// CoreRelos are the CO-RE relocation records of .BTF.ext.
	CoreRelos []CoreRelo

	// Ext is the parsed .BTF.ext section, nil when the object has none.
	Ext *BTFExt
}

// Func returns the function with the given name, or nil.
func (o *Object) Func(name string) *Func {
	for _, f := range o.Funcs {
		if f.Name == name {
			return f
		}
	}
	return nil
}

// Load reads the ELF object at path. An error is returned only for a
// malformed ELF or BTF; functions that cannot be loaded carry their own
// [Func.Err].
func Load(path string) (*Object, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return load(f)
}

// key identifies a function by section index and byte offset.
type key struct {
	sec int
	off uint64
}

// prep is a function with its relocations applied, before linking.
type prep struct {
	fn    *Func
	key   key
	lo    int                // index of the first instruction in the section
	insns []ebpf.Instruction // relocated body
	calls map[int]key        // instruction index -> callee
	maps  map[int]bool

	// core are the CO-RE records that apply to the function.
	core []CoreRelo

	// jts are the loads of jump tables, by instruction index.
	jts map[int]jtRef

	// secSlot is the slot of the function's first instruction in its
	// section, and slots the length of its body in slots.
	secSlot, slots int

	// relocd are the instructions a relocation record applies to.
	relocd map[int]bool

	errs []error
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
	order binary.ByteOrder
	syms  []elf.Symbol // syms[i-1] is symbol i
	obj   *Object

	mapIndex map[int]int // symbol index (1-based) -> map index
	kconfig  map[string]bool
	byKey    map[key]*prep

	// dataMap maps a global data section index to its map index.
	dataMap map[int]int

	// jtSec is the index of the .jumptables section, or -1; jtData is its
	// content.
	jtSec  int
	jtData []byte

	// valuesOff is the byte offset of the "values" member of each BTF map
	// that has one, by map index.
	valuesOff map[int]uint32

	jtMaps map[jtKey]int
}

// jtKey identifies the jump table map of a table in a linked program.
type jtKey struct {
	root, owner *prep
	off         uint64
}

func load(f *elf.File) (*Object, error) {
	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("testelf: machine %v is not BPF", f.Machine)
	}
	if f.Class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("testelf: not a 64-bit object")
	}
	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}
	l := &loader{
		f: f, order: f.ByteOrder, syms: syms,
		obj:      &Object{Programs: map[string][]ebpf.Instruction{}},
		mapIndex: map[int]int{}, kconfig: map[string]bool{}, byKey: map[key]*prep{},
		dataMap: map[int]int{}, jtSec: -1, valuesOff: map[int]uint32{}, jtMaps: map[jtKey]int{},
	}
	if err := l.readBTF(); err != nil {
		return nil, err
	}
	if err := l.legacyMaps(); err != nil {
		return nil, err
	}
	if err := l.btfMaps(); err != nil {
		return nil, err
	}
	if err := l.dataMaps(); err != nil {
		return nil, err
	}
	preps, err := l.prepare()
	if err != nil {
		return nil, err
	}
	if err := l.mapSlots(); err != nil {
		return nil, err
	}
	for _, p := range preps {
		l.link(p)
		if p.fn.Err == nil {
			// Only the section's sole function becomes its program.
			n := 0
			for _, q := range preps {
				if q.fn.Section == p.fn.Section {
					n++
				}
			}
			if n == 1 {
				l.obj.Programs[p.fn.Section] = p.fn.Insns
			}
		}
		l.obj.Funcs = append(l.obj.Funcs, p.fn)
	}
	return l.obj, nil
}

func (l *loader) section(name string) (int, *elf.Section) {
	for i, s := range l.f.Sections {
		if s.Name == name {
			return i, s
		}
	}
	return -1, nil
}

func (l *loader) readBTF() error {
	_, s := l.section(".BTF")
	if s == nil {
		return nil
	}
	data, err := s.Data()
	if err != nil {
		return err
	}
	if l.obj.BTF, err = ParseBTF(data); err != nil {
		return err
	}
	l.obj.RawBTF = data
	if _, ext := l.section(".BTF.ext"); ext != nil {
		data, err := ext.Data()
		if err != nil {
			return err
		}
		if l.obj.Ext, err = ParseBTFExt(data, l.obj.BTF); err != nil {
			return err
		}
		l.obj.CoreRelos = l.obj.Ext.Core
	}
	if ks := l.obj.BTF.Datasec(".kconfig"); ks != nil {
		for _, si := range ks.Secs {
			if v := l.obj.BTF.Type(si.Type); v != nil && v.Kind == KindVar {
				l.kconfig[v.Name] = true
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
		return err
	}
	for _, n := range l.dataSyms(idx) {
		sym := l.syms[n-1]
		if sym.Size < mapDefSize || sym.Value+mapDefSize > uint64(len(data)) {
			return fmt.Errorf("testelf: map %q: bad size %d (want >= %d)", sym.Name, sym.Size, mapDefSize)
		}
		d := data[sym.Value:]
		l.mapIndex[n] = len(l.obj.Maps)
		l.obj.Maps = append(l.obj.Maps, MapDef{
			Name:       sym.Name,
			Type:       l.order.Uint32(d[0:]),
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
	b := l.obj.BTF
	if b == nil {
		return errors.New("testelf: .maps section without .BTF")
	}
	vars := map[string]*Type{}
	if ds := b.Datasec(".maps"); ds != nil {
		for _, si := range ds.Secs {
			if v := b.Type(si.Type); v != nil && v.Kind == KindVar {
				vars[v.Name] = v
			}
		}
	}
	for _, n := range l.dataSyms(idx) {
		sym := l.syms[n-1]
		def := MapDef{Name: sym.Name}
		v := vars[sym.Name]
		if v == nil {
			return fmt.Errorf("testelf: map symbol %q has no BTF variable in .maps", sym.Name)
		}
		var vo int64
		vo, def.Err = parseBTFMap(b, b.Strip(v.Ref), &def, false)
		if vo >= 0 {
			l.valuesOff[len(l.obj.Maps)] = uint32(vo)
		}
		l.mapIndex[n] = len(l.obj.Maps)
		l.obj.Maps = append(l.obj.Maps, def)
	}
	return nil
}

// parseBTFMap fills def from the struct st. The struct's members are
// pointers whose pointee encodes the attribute: an array of N elements for
// __uint(name, N), the type for __type(name, T), and for __array(values, T) an
// array of pointers to T. It returns the byte offset of the "values" member,
// or -1 when there is none. inner is set for a map template, which cannot
// have values of its own.
func parseBTFMap(b *BTF, st *Type, def *MapDef, inner bool) (valuesOff int64, err error) {
	valuesOff = -1
	if st == nil || st.Kind != KindStruct {
		return -1, fmt.Errorf("%w: %q is not a struct", ErrUnsupportedMap, def.Name)
	}
	var haveType bool
	var keyType, valType uint32
	var haveKeySize, haveValSize bool
	var values *Member
	for i, m := range st.Members {
		if m.Name == "values" {
			values = &st.Members[i]
			valuesOff = int64(m.Offset / 8)
			continue
		}
		if e := b.Type(m.Type); m.Name == "map_extra" && e != nil && (e.Kind == KindEnum || e.Kind == KindEnum64) {
			// __ulong(map_extra, V) is an enum with the single value V.
			if len(e.Enums) != 1 {
				return -1, fmt.Errorf("%w: %q map_extra is an enum of %d values", ErrUnsupportedMap, def.Name, len(e.Enums))
			}
			def.MapExtra = e.Enums[0].Value
			continue
		}
		p := b.Type(m.Type)
		if p == nil || p.Kind != KindPtr {
			return -1, fmt.Errorf("%w: %q member %q is not a pointer", ErrUnsupportedMap, def.Name, m.Name)
		}
		switch m.Name {
		case "type", "max_entries", "map_flags", "key_size", "value_size", "numa_node", "map_extra", "pinning":
			a := b.Type(p.Ref)
			if a == nil || a.Kind != KindArray {
				return -1, fmt.Errorf("%w: %q member %q is not __uint", ErrUnsupportedMap, def.Name, m.Name)
			}
			switch m.Name {
			case "type":
				def.Type, haveType = a.Nelems, true
			case "max_entries":
				def.MaxEntries = a.Nelems
			case "map_flags":
				def.Flags = a.Nelems
			case "map_extra":
				def.MapExtra = uint64(a.Nelems)
			case "key_size":
				def.KeySize, haveKeySize = a.Nelems, true
			case "value_size":
				def.ValueSize, haveValSize = a.Nelems, true
			}
		case "key":
			keyType = p.Ref
		case "value":
			valType = p.Ref
		default:
			return -1, fmt.Errorf("%w: %q has unknown member %q", ErrUnsupportedMap, def.Name, m.Name)
		}
	}
	if !haveType {
		return -1, fmt.Errorf("%w: %q has no type", ErrUnsupportedMap, def.Name)
	}
	for _, c := range []struct {
		name string
		id   uint32
		have bool
		size *uint32
	}{
		{"key", keyType, haveKeySize, &def.KeySize},
		{"value", valType, haveValSize, &def.ValueSize},
	} {
		def.Value = valType
		if c.id == 0 {
			continue
		}
		n, err := b.Sizeof(c.id)
		if err != nil {
			return -1, fmt.Errorf("%w: %q %s: %w", ErrUnsupportedMap, def.Name, c.name, err)
		}
		if c.have && *c.size != n {
			return -1, fmt.Errorf("%w: %q %s_size %d does not match the size %d of its type", ErrUnsupportedMap, def.Name, c.name, *c.size, n)
		}
		*c.size = n
	}
	// The kernel fixes the value (and, for arrays, key) size of these.
	switch def.Type {
	case mapTypeProgArray, mapTypeArrayOfMaps, mapTypeHashOfMaps:
		if def.ValueSize == 0 {
			def.ValueSize = 4
		}
		if def.KeySize == 0 && def.Type != mapTypeHashOfMaps {
			def.KeySize = 4
		}
	}
	if values == nil {
		return -1, nil
	}
	if inner {
		return -1, fmt.Errorf("%w: %q: an inner map cannot have values", ErrUnsupportedMap, def.Name)
	}
	arr := b.Type(values.Type)
	var ptr *Type
	if arr != nil && arr.Kind == KindArray {
		ptr = b.Type(arr.Ref)
	}
	if ptr == nil || ptr.Kind != KindPtr {
		return -1, fmt.Errorf("%w: %q: values is not an array of pointers", ErrUnsupportedMap, def.Name)
	}
	target := b.Strip(ptr.Ref)
	switch {
	case target != nil && target.Kind == KindFuncProto && def.Type == mapTypeProgArray:
	case target != nil && target.Kind == KindStruct && (def.Type == mapTypeArrayOfMaps || def.Type == mapTypeHashOfMaps):
		def.Inner = &MapDef{}
		if _, err := parseBTFMap(b, target, def.Inner, true); err != nil {
			return -1, fmt.Errorf("%w: %q inner map: %w", ErrUnsupportedMap, def.Name, err)
		}
	default:
		return -1, fmt.Errorf("%w: %q: values does not fit a map of type %d", ErrUnsupportedMap, def.Name, def.Type)
	}
	return valuesOff, nil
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
				return err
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
				return err
			}
		case elf.SHT_NOBITS:
			if s.Size > maxZeroInit {
				l.dataMap[i] = len(l.obj.Maps)
				l.obj.Maps = append(l.obj.Maps, MapDef{
					Name: s.Name, Type: mapTypeArray, KeySize: 4, ValueSize: uint32(min(s.Size, math.MaxUint32)), MaxEntries: 1,
					Internal: true,
					Err:      fmt.Errorf("%w: %s has %d bytes of zeros", ErrUnsupportedMap, s.Name, s.Size),
				})
				continue
			}
			data = make([]byte, s.Size)
		default:
			continue
		}
		typ := uint32(mapTypeArray)
		if s.Name == ".percpu" || strings.HasPrefix(s.Name, ".percpu.") {
			typ = mapTypePerCPUArray
		}
		def := MapDef{
			Name: s.Name, Type: typ, KeySize: 4, ValueSize: uint32(len(data)), MaxEntries: 1,
			Internal: true, ReadOnly: ro, Init: data,
		}
		if ro {
			def.Flags = flagRdonlyProg
		}
		l.dataMap[i] = len(l.obj.Maps)
		l.obj.Maps = append(l.obj.Maps, def)
	}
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
			return err
		}
		if len(data)%16 != 0 {
			return fmt.Errorf("testelf: %s: size %d is not a multiple of 16", rs.Name, len(data))
		}
		for off := 0; off < len(data); off += 16 {
			rOff := l.order.Uint64(data[off:])
			symNo := int(l.order.Uint64(data[off+8:]) >> 32)
			if symNo < 1 || symNo > len(l.syms) {
				return fmt.Errorf("testelf: %s: bad symbol index %d", rs.Name, symNo)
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
				if mi >= 0 && l.obj.Maps[mi].Err != nil {
					continue
				}
				return fmt.Errorf("testelf: %s: relocation at %#x is not in the values of a map", rs.Name, rOff)
			}
			def := &l.obj.Maps[mi]
			if rOff < uint64(vo) || (rOff-uint64(vo))%8 != 0 {
				return fmt.Errorf("testelf: map %q: initializer at offset %#x is not a slot of values", def.Name, rOff)
			}
			slot := MapSlot{Index: uint32((rOff - uint64(vo)) / 8), Map: -1}
			sym := l.syms[symNo-1]
			if def.Type == mapTypeProgArray {
				if elf.ST_TYPE(sym.Info) != elf.STT_FUNC {
					def.Err = fmt.Errorf("%w: %q slot %d is not a function", ErrUnsupportedMap, def.Name, slot.Index)
					continue
				}
				slot.Func = sym.Name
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
	for i := range l.obj.Maps {
		slots := l.obj.Maps[i].Slots
		sort.Slice(slots, func(a, b int) bool { return slots[a].Index < slots[b].Index })
	}
	return nil
}

// prepare finds the functions, decodes and relocates them.
func (l *loader) prepare() ([]*prep, error) {
	rels := map[int]*elf.Section{} // target section index -> REL section
	for _, s := range l.f.Sections {
		if s.Type == elf.SHT_REL {
			rels[int(s.Info)] = s
		}
	}
	var all []*prep
	secPreps := map[int][]*prep{}
	secInsns := map[int][]ebpf.Instruction{}
	slotToIdx := map[int]map[uint64]int{}
	for i, s := range l.f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_EXECINSTR == 0 || s.Size == 0 {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, err
		}
		insns, err := ebpf.Decode(data, l.order)
		if err != nil {
			return nil, fmt.Errorf("testelf: section %q: %w", s.Name, err)
		}
		secInsns[i] = insns
		m := make(map[uint64]int, len(insns)+1)
		slot := uint64(0)
		for n, ins := range insns {
			m[slot*ebpf.SlotSize] = n
			slot += uint64(ins.Slots())
		}
		m[slot*ebpf.SlotSize] = len(insns)
		slotToIdx[i] = m

		type fsym struct {
			name string
			off  uint64
			bind elf.SymBind
		}
		var fs []fsym
		for _, sym := range l.syms {
			if int(sym.Section) == i && elf.ST_TYPE(sym.Info) == elf.STT_FUNC {
				fs = append(fs, fsym{sym.Name, sym.Value, elf.ST_BIND(sym.Info)})
			}
		}
		if len(fs) == 0 { // no function symbols: the section is one function
			fs = append(fs, fsym{s.Name, 0, elf.STB_GLOBAL})
		}
		sort.SliceStable(fs, func(a, b int) bool { return fs[a].off < fs[b].off })
		for n, fn := range fs {
			end := s.Size
			if n+1 < len(fs) {
				end = fs[n+1].off
			}
			lo, ok1 := m[fn.off]
			hi, ok2 := m[end]
			if !ok1 || !ok2 || hi <= lo {
				return nil, fmt.Errorf("testelf: function %q in %q: bounds %#x..%#x are not instruction boundaries", fn.name, s.Name, fn.off, end)
			}
			f := &Func{Name: fn.name, Section: s.Name, Linkage: LinkageGlobal}
			if fn.bind == elf.STB_LOCAL {
				f.Linkage = LinkageStatic
			}
			if b := l.obj.BTF; b != nil {
				if t := b.Func(fn.name); t != nil {
					f.Linkage = t.Linkage
					f.Tags = b.DeclTags(t.ID)
				}
			}
			f.Raw = append([]ebpf.Instruction(nil), insns[lo:hi]...)
			p := &prep{
				fn: f, key: key{i, fn.off}, lo: lo,
				insns: append([]ebpf.Instruction(nil), insns[lo:hi]...),
				calls: map[int]key{}, maps: map[int]bool{}, relocd: map[int]bool{}, jts: map[int]jtRef{},
				secSlot: int(fn.off / ebpf.SlotSize),
			}
			for _, ins := range p.insns {
				p.slots += ins.Slots()
			}
			l.byKey[p.key] = p
			secPreps[i] = append(secPreps[i], p)
			all = append(all, p)
		}
	}

	// CO-RE relocations by function.
	for _, r := range l.obj.CoreRelos {
		for i, s := range l.f.Sections {
			if s.Name != r.Section {
				continue
			}
			if idx, ok := slotToIdx[i][uint64(r.InsnOff)]; ok {
				if p := owner(secPreps[i], idx); p != nil {
					p.core = append(p.core, r)
				}
			}
		}
	}

	for _, p := range all {
		if len(p.core) > 0 {
			r := p.core[0]
			p.fail(fmt.Errorf("%w: %d record(s) in %s, the first of kind %d for %q", ErrCORE, len(p.core), p.fn.Name, r.Kind, r.Access))
		}
	}

	for i, rs := range rels {
		ps := secPreps[i]
		if ps == nil {
			continue
		}
		if err := l.relocate(rs, ps, i, slotToIdx[i]); err != nil {
			return nil, err
		}
	}

	// Calls without a relocation are relative to a function of the same
	// section, as in a static function called from another function there.
	for i, ps := range secPreps {
		for _, p := range ps {
			slot := uint64(0)
			for _, ins := range secInsns[i][:p.lo] {
				slot += uint64(ins.Slots())
			}
			for n, ins := range p.insns {
				if ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo && !p.relocd[n] {
					target := (int64(slot) + int64(ins.Imm) + 1) * ebpf.SlotSize
					l.callTo(p, n, key{i, uint64(target)})
				}
				slot += uint64(ins.Slots())
			}
		}
	}
	return all, nil
}

// callTo records that instruction n of p calls the function at k.
func (l *loader) callTo(p *prep, n int, k key) {
	if _, ok := l.byKey[k]; !ok {
		p.fail(fmt.Errorf("%w: call at %d of %s targets %#x in %q, which is not a function", ErrUnsupportedReloc, n, p.fn.Name, k.off, l.f.Sections[k.sec].Name))
		return
	}
	p.calls[n] = k
}

func owner(ps []*prep, idx int) *prep {
	for _, p := range ps {
		if idx >= p.lo && idx < p.lo+len(p.insns) {
			return p
		}
	}
	return nil
}

func (l *loader) relocate(rs *elf.Section, ps []*prep, secIdx int, slotToIdx map[uint64]int) error {
	data, err := rs.Data()
	if err != nil {
		return err
	}
	const entSize = 16
	if len(data)%entSize != 0 {
		return fmt.Errorf("testelf: %s: size %d is not a multiple of %d", rs.Name, len(data), entSize)
	}
	for off := 0; off < len(data); off += entSize {
		rOff := l.order.Uint64(data[off:])
		info := l.order.Uint64(data[off+8:])
		symNo, typ := int(info>>32), uint32(info)
		idx, ok := slotToIdx[rOff]
		if !ok {
			return fmt.Errorf("testelf: %s: offset %#x is not an instruction boundary", rs.Name, rOff)
		}
		if symNo < 1 || symNo > len(l.syms) {
			return fmt.Errorf("testelf: %s: bad symbol index %d", rs.Name, symNo)
		}
		p := owner(ps, idx)
		if p == nil {
			return fmt.Errorf("testelf: %s: offset %#x is outside every function", rs.Name, rOff)
		}
		n := idx - p.lo
		p.relocd[n] = true
		l.relocOne(p, n, typ, symNo, secIdx)
	}
	return nil
}

// relocOne applies one relocation to instruction n of p, or records why it
// cannot be applied.
func (l *loader) relocOne(p *prep, n int, typ uint32, symNo, secIdx int) {
	sym := l.syms[symNo-1]
	if sym.Name == "" && int(sym.Section) < len(l.f.Sections) {
		sym.Name = l.f.Sections[sym.Section].Name // a section symbol
	}
	ins := &p.insns[n]
	undef := sym.Section == elf.SHN_UNDEF
	switch typ {
	case rBPF64_64:
		if ins.Op != ebpf.OpLdImm64 {
			p.fail(fmt.Errorf("%w: R_BPF_64_64 against %q is not on an LD_IMM64", ErrUnsupportedReloc, sym.Name))
			return
		}
		if mi, ok := l.mapIndex[symNo]; ok {
			if err := l.obj.Maps[mi].Err; err != nil {
				p.fail(fmt.Errorf("map %q: %w", sym.Name, err))
				return
			}
			if ins.Imm != 0 || ins.Imm64 != 0 {
				p.fail(fmt.Errorf("%w: R_BPF_64_64 against map %q with a non-zero addend", ErrUnsupportedReloc, sym.Name))
				return
			}
			ins.Src = ebpf.PseudoMapFD
			ins.Imm = int32(mi)
			ins.Imm64 = uint64(uint32(mi))
			p.maps[mi] = true
			return
		}
		if mi, ok := l.dataMap[int(sym.Section)]; ok && !undef {
			if err := l.obj.Maps[mi].Err; err != nil {
				p.fail(fmt.Errorf("map %q: %w", l.obj.Maps[mi].Name, err))
				return
			}
			// As libbpf: the second immediate is the offset into the
			// section's value; the first held the addend.
			off := uint32(int32(ins.Imm)) + uint32(sym.Value)
			ins.Src = ebpf.PseudoMapValue
			ins.Imm = int32(mi)
			ins.Imm64 = uint64(off)<<32 | uint64(uint32(mi))
			p.maps[mi] = true
			return
		}
		if l.jtSec >= 0 && int(sym.Section) == l.jtSec {
			l.jumpTable(p, n, sym)
			return
		}
		switch {
		case undef && l.kconfig[sym.Name]:
			p.fail(fmt.Errorf("%w: .kconfig extern %q", ErrGlobalData, sym.Name))
		case undef:
			p.fail(fmt.Errorf("%w: undefined symbol %q", ErrKsym, sym.Name))
		case int(sym.Section) < len(l.f.Sections) && l.f.Sections[sym.Section].Flags&elf.SHF_EXECINSTR != 0:
			// The address of a function (a callback): BPF_PSEUDO_FUNC, with
			// the offset to the function filled in at link time.
			target := uint64(int64(sym.Value) + int64(int32(ins.Imm)))
			ins.Src = ebpf.PseudoFunc
			l.callTo(p, n, key{int(sym.Section), target})
		default:
			p.fail(fmt.Errorf("%w: R_BPF_64_64 against %q, which is not a map, global data or a function", ErrUnsupportedReloc, sym.Name))
		}
	case rBPF64_32:
		if ins.Op != ebpf.OpCall || ins.Src != ebpf.CallPseudo {
			p.fail(fmt.Errorf("%w: R_BPF_64_32 against %q is not on a pseudo call", ErrUnsupportedReloc, sym.Name))
			return
		}
		if undef {
			p.fail(fmt.Errorf("%w: %q", ErrKfunc, sym.Name))
			return
		}
		if int(sym.Section) >= len(l.f.Sections) || l.f.Sections[sym.Section].Flags&elf.SHF_EXECINSTR == 0 {
			p.fail(fmt.Errorf("%w: call against %q, which is not in an executable section", ErrUnsupportedReloc, sym.Name))
			return
		}
		// As libbpf: the symbol's offset plus the call's immediate, which is
		// -1 for a global function and the callee's offset for a static one
		// reached through the section symbol.
		target := uint64(int64(sym.Value) + (int64(ins.Imm)+1)*ebpf.SlotSize)
		l.callTo(p, n, key{int(sym.Section), target})
	default:
		p.fail(fmt.Errorf("%w: type %d against %q", ErrUnsupportedReloc, typ, sym.Name))
	}
}

// link builds the runnable program of root: its body followed by the bodies
// of the functions it calls, transitively and once each (as libbpf does), with
// the call immediates pointing at the appended copies.
func (l *loader) link(root *prep) {
	type ref struct {
		p *prep
		i int
	}
	var (
		out    []ebpf.Instruction
		refs   []ref
		slotOf []int
		start  = map[*prep]int{}
		placed []*prep
		slots  int
	)
	place := func(p *prep) {
		start[p] = slots
		placed = append(placed, p)
		for i, ins := range p.insns {
			out = append(out, ins)
			refs = append(refs, ref{p, i})
			slotOf = append(slotOf, slots)
			slots += ins.Slots()
		}
	}
	place(root)
	for n := 0; n < len(out); n++ {
		if k, ok := refs[n].p.calls[refs[n].i]; ok {
			if c := l.byKey[k]; c != nil {
				if _, done := start[c]; !done {
					place(c)
				}
			}
		}
	}

	var errs []error
	maps := map[int]bool{}
	for _, p := range placed {
		for _, e := range p.errs {
			if p != root {
				e = fmt.Errorf("via %s: %w", p.fn.Name, e)
			}
			errs = append(errs, e)
		}
		for m := range p.maps {
			maps[m] = true
		}
	}
	for _, p := range placed[1:] {
		root.fn.Subprogs = append(root.fn.Subprogs, p.fn.Name)
	}
	if len(errs) > 0 {
		root.fn.Err = errors.Join(errs...)
		return
	}
	for n, r := range refs {
		if k, ok := r.p.calls[r.i]; ok {
			out[n].Imm = int32(start[l.byKey[k]] - slotOf[n] - 1)
			if out[n].Op == ebpf.OpLdImm64 {
				out[n].Imm64 = uint64(uint32(out[n].Imm))
			}
		}
		if ref, ok := r.p.jts[r.i]; ok {
			mi := l.jumpTableMap(root, r.p, ref, start[r.p])
			out[n].Src = ebpf.PseudoMapValue
			out[n].Imm = int32(mi)
			out[n].Imm64 = uint64(uint32(mi))
			maps[mi] = true
		}
	}
	l.debugInfo(root.fn, placed, start)
	for m := range maps {
		root.fn.Maps = append(root.fn.Maps, m)
	}
	sort.Ints(root.fn.Maps)
	root.fn.Insns = out
}

// jumpTable records that instruction n of p loads the jump table sym of the
// .jumptables section, after checking the table.
func (l *loader) jumpTable(p *prep, n int, sym elf.Symbol) {
	end := sym.Value + sym.Size
	if sym.Size == 0 || sym.Size%8 != 0 || sym.Value%8 != 0 || end > uint64(len(l.jtData)) {
		p.fail(fmt.Errorf("%w: jump table %q (offset %d, size %d) is malformed", ErrUnsupportedReloc, sym.Name, sym.Value, sym.Size))
		return
	}
	ref := jtRef{off: sym.Value}
	for o := sym.Value; o < end; o += 8 {
		v := l.order.Uint64(l.jtData[o:])
		// As libbpf, an entry before the function or beyond 32 bits is an
		// error; one past the function's end is left for the verifier.
		if v%8 != 0 || v/8 < uint64(p.secSlot) || v/8-uint64(p.secSlot) > math.MaxUint32 {
			p.fail(fmt.Errorf("%w: jump table %q entry %#x is not in function %s", ErrUnsupportedReloc, sym.Name, v, p.fn.Name))
			return
		}
		ref.entries = append(ref.entries, v/8-uint64(p.secSlot))
	}
	p.jts[n] = ref
}

// jumpTableMap returns the index of the jump table map of the table ref
// loaded by p, a function placed at slot base of the program of root. It
// creates the map on first use. Entries are relative to the function holding
// the load, as in libbpf, and moved to where that function sits in the
// linked program.
func (l *loader) jumpTableMap(root, p *prep, ref jtRef, base int) int {
	k := jtKey{root, p, ref.off}
	if mi, ok := l.jtMaps[k]; ok {
		return mi
	}
	def := MapDef{
		Name: ".jumptables", Type: mapTypeInsnArray, KeySize: 4, ValueSize: 16,
		MaxEntries: uint32(len(ref.entries)), ReadOnly: true, Owner: root.fn.Name,
	}
	for _, e := range ref.entries {
		def.JumpTable = append(def.JumpTable, uint32(base)+uint32(e))
	}
	mi := len(l.obj.Maps)
	l.obj.Maps = append(l.obj.Maps, def)
	l.jtMaps[k] = mi
	return mi
}

// debugInfo fills fn.FuncInfo and fn.LineInfo from the .BTF.ext records of
// the functions placed in its program, moved to where their copies start.
func (l *loader) debugInfo(fn *Func, placed []*prep, start map[*prep]int) {
	ext := l.obj.Ext
	if ext == nil {
		return
	}
	for _, p := range placed {
		sec := l.f.Sections[p.key.sec].Name
		first := uint32(p.secSlot)
		for _, fi := range ext.Funcs[sec] {
			if fi.InsnOff == uint32(p.key.off) {
				fn.FuncInfo = append(fn.FuncInfo, FuncInfo{InsnOff: uint32(start[p]), TypeID: fi.TypeID})
			}
		}
		for _, li := range ext.Lines[sec] {
			if slot := li.InsnOff / ebpf.SlotSize; li.InsnOff%ebpf.SlotSize == 0 && slot >= first && slot < first+uint32(p.slots) {
				li.InsnOff = uint32(start[p]) + slot - first
				fn.LineInfo = append(fn.LineInfo, li)
			}
		}
	}
}
