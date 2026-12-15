// Package testelf is a minimal ELF loader for BPF test fixtures. It is only
// meant for tests: it understands legacy (non-BTF) map definitions in the
// "maps" section and a small set of relocations, and rejects the rest.
package testelf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/tehmaze/bpf/ebpf"
)

// Relocation types of the BPF ELF psABI.
const (
	rBPF64_64 = 1  // LD_IMM64 map (or data) reference
	rBPF64_32 = 10 // call target
)

// mapDefSize is the size of the five-word legacy struct bpf_map_def.
const mapDefSize = 20

// MapDef is a legacy struct bpf_map_def read from the "maps" section.
type MapDef struct {
	Name       string
	Type       uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32
}

// Object is a loaded BPF object file.
type Object struct {
	// Maps are the map definitions ordered by symbol offset; a map's index is
	// its position here, and is what relocated LD_IMM64 instructions carry in
	// Imm.
	Maps []MapDef

	// Programs maps an executable section name to its decoded instructions.
	Programs map[string][]ebpf.Instruction
}

// Load reads the ELF object at path.
func Load(path string) (*Object, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return load(f)
}

func load(f *elf.File) (*Object, error) {
	if f.Machine != elf.EM_BPF {
		return nil, fmt.Errorf("testelf: machine %v is not BPF", f.Machine)
	}
	if f.Class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("testelf: not a 64-bit object")
	}
	order := f.ByteOrder
	syms, err := f.Symbols() // syms[i-1] is symbol i
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}

	obj := &Object{Programs: map[string][]ebpf.Instruction{}}

	// Maps, by symbol, ordered by offset.
	mapsIdx := -1
	for i, s := range f.Sections {
		if s.Name == "maps" {
			mapsIdx = i
		}
	}
	mapIndex := map[int]int{} // symbol index (1-based) -> map index
	if mapsIdx >= 0 {
		data, err := f.Sections[mapsIdx].Data()
		if err != nil {
			return nil, err
		}
		type ms struct {
			sym  elf.Symbol
			idx  int
			name string
		}
		var list []ms
		for i, s := range syms {
			if int(s.Section) != mapsIdx || s.Name == "" {
				continue
			}
			switch elf.ST_TYPE(s.Info) {
			case elf.STT_SECTION, elf.STT_FILE:
				continue
			}
			list = append(list, ms{s, i + 1, s.Name})
		}
		sort.Slice(list, func(a, b int) bool { return list[a].sym.Value < list[b].sym.Value })
		for _, m := range list {
			if m.sym.Size < mapDefSize || m.sym.Value+mapDefSize > uint64(len(data)) {
				return nil, fmt.Errorf("testelf: map %q: bad size %d (want >= %d)", m.name, m.sym.Size, mapDefSize)
			}
			d := data[m.sym.Value:]
			mapIndex[m.idx] = len(obj.Maps)
			obj.Maps = append(obj.Maps, MapDef{
				Name:       m.name,
				Type:       order.Uint32(d[0:]),
				KeySize:    order.Uint32(d[4:]),
				ValueSize:  order.Uint32(d[8:]),
				MaxEntries: order.Uint32(d[12:]),
				Flags:      order.Uint32(d[16:]),
			})
		}
	}

	// Programs and their relocation sections.
	rels := map[int]*elf.Section{} // target section index -> REL section
	for _, s := range f.Sections {
		switch s.Type {
		case elf.SHT_REL:
			rels[int(s.Info)] = s
		case elf.SHT_RELA: //nolint:misspell // ELF section type name, not a misspelling
			return nil, fmt.Errorf("testelf: section %q: RELA relocations are not supported", s.Name) //nolint:misspell // ELF relocation type name, not a misspelling
		}
	}
	for i, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_EXECINSTR == 0 || s.Size == 0 {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, err
		}
		insns, err := ebpf.Decode(data, order)
		if err != nil {
			return nil, fmt.Errorf("testelf: section %q: %w", s.Name, err)
		}
		if rs := rels[i]; rs != nil {
			if err := relocate(s.Name, insns, rs, order, syms, mapIndex, i); err != nil {
				return nil, err
			}
		}
		obj.Programs[s.Name] = insns
	}
	return obj, nil
}

func relocate(name string, insns []ebpf.Instruction, rs *elf.Section, order binary.ByteOrder,
	syms []elf.Symbol, mapIndex map[int]int, secIdx int) error {
	data, err := rs.Data()
	if err != nil {
		return err
	}
	const entSize = 16
	if len(data)%entSize != 0 {
		return fmt.Errorf("testelf: %s: size %d is not a multiple of %d", rs.Name, len(data), entSize)
	}
	// Byte offset of slot -> instruction index.
	slotToIdx := make(map[uint64]int, len(insns))
	slot := uint64(0)
	for i, ins := range insns {
		slotToIdx[slot*ebpf.SlotSize] = i
		slot += uint64(ins.Slots())
	}
	for off := 0; off < len(data); off += entSize {
		rOff := order.Uint64(data[off:])
		info := order.Uint64(data[off+8:])
		symNo, typ := int(info>>32), uint32(info)
		idx, ok := slotToIdx[rOff]
		if !ok {
			return fmt.Errorf("testelf: %s: offset %#x is not an instruction boundary", rs.Name, rOff)
		}
		if symNo < 1 || symNo > len(syms) {
			return fmt.Errorf("testelf: %s: bad symbol index %d", rs.Name, symNo)
		}
		sym := syms[symNo-1]
		ins := &insns[idx]
		switch typ {
		case rBPF64_64:
			if ins.Op != ebpf.OpLdImm64 {
				return fmt.Errorf("testelf: %s: R_BPF_64_64 at %#x is not on an LD_IMM64", rs.Name, rOff)
			}
			mi, ok := mapIndex[symNo]
			if !ok {
				return fmt.Errorf("testelf: %s: R_BPF_64_64 against %q: not a map in the maps section (global data is unsupported)", rs.Name, sym.Name)
			}
			if ins.Imm != 0 || ins.Imm64 != 0 {
				return fmt.Errorf("testelf: %s: R_BPF_64_64 against map %q with a non-zero addend", rs.Name, sym.Name)
			}
			ins.Src = ebpf.PseudoMapFD
			ins.Imm = int32(mi)
			ins.Imm64 = uint64(mi)
		case rBPF64_32:
			// A call to a function symbol in the same section: patch in the
			// pseudo-call displacement (in slots, relative to the next insn).
			if ins.Op != ebpf.OpCall || ins.Src != 1 {
				return fmt.Errorf("testelf: %s: R_BPF_64_32 at %#x is not on a pseudo call", rs.Name, rOff)
			}
			if int(sym.Section) != secIdx || elf.ST_TYPE(sym.Info) != elf.STT_FUNC {
				return fmt.Errorf("testelf: %s: R_BPF_64_32 against %q: only same-section function calls are supported", rs.Name, sym.Name)
			}
			ins.Imm = int32(int64(sym.Value/ebpf.SlotSize) - int64(rOff/ebpf.SlotSize) - 1)
		default:
			return fmt.Errorf("testelf: %s: unsupported relocation type %d against %q", rs.Name, typ, sym.Name)
		}
	}
	return nil
}
