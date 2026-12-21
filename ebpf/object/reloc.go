package object

import (
	"debug/elf"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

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
			return nil, fmt.Errorf("object: section %q: %w", s.Name, err)
		}
		insns, err := ebpf.Decode(data, l.order)
		if err != nil {
			return nil, fmt.Errorf("object: section %q: %w", s.Name, err)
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
		}
		var fs []fsym
		for _, sym := range l.syms {
			if int(sym.Section) == i && elf.ST_TYPE(sym.Info) == elf.STT_FUNC {
				fs = append(fs, fsym{sym.Name, sym.Value})
			}
		}
		if len(fs) == 0 { // no function symbols: the section is one function
			fs = append(fs, fsym{s.Name, 0})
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
				return nil, fmt.Errorf("object: function %q in %q: bounds %#x..%#x are not instruction boundaries", fn.name, s.Name, fn.off, end)
			}
			pr := &Program{Name: fn.name, Section: s.Name}
			pr.Raw = append([]ebpf.Instruction(nil), insns[lo:hi]...)
			p := &prep{
				prog: pr, name: fn.name, sec: s.Name, key: key{i, fn.off}, lo: lo,
				insns: append([]ebpf.Instruction(nil), insns[lo:hi]...),
				calls: map[int]key{}, maps: map[int]bool{}, relocd: map[int]bool{}, jts: map[int]jtRef{}, externs: map[int]externRef{},
				secSlot: int(fn.off / ebpf.SlotSize),
			}
			for _, ins := range p.insns {
				p.slots += ins.Slots()
			}
			if s.Name != ".text" {
				pr.NoAutoload = strings.HasPrefix(s.Name, "?")
				si, ok := parseSection(strings.TrimPrefix(s.Name, "?"))
				if !ok && l.cfg.sectionPrefixes {
					si, ok = parseSectionPrefix(strings.TrimPrefix(s.Name, "?"))
				}
				if ok {
					pr.Type, pr.AttachType, pr.AttachTo, pr.Sleepable = si.typ, si.attach, si.attachTo, si.sleepable
				} else {
					p.unknown = true
				}
			}
			l.byKey[p.key] = p
			secPreps[i] = append(secPreps[i], p)
			all = append(all, p)
		}
	}

	// CO-RE relocations by function.
	if l.ext != nil {
		for _, r := range l.ext.Core {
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
		p.fail(fmt.Errorf("%w: call at %d of %s targets %#x in %q, which is not a function", ErrUnsupportedReloc, n, p.name, k.off, l.f.Sections[k.sec].Name))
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
		return fmt.Errorf("object: %s: %w", rs.Name, err)
	}
	const entSize = 16
	if len(data)%entSize != 0 {
		return fmt.Errorf("object: %s: size %d is not a multiple of %d", rs.Name, len(data), entSize)
	}
	for off := 0; off < len(data); off += entSize {
		rOff := l.order.Uint64(data[off:])
		info := l.order.Uint64(data[off+8:])
		symNo, typ := int(info>>32), uint32(info)
		idx, ok := slotToIdx[rOff]
		if !ok {
			return fmt.Errorf("object: %s: offset %#x is not an instruction boundary", rs.Name, rOff)
		}
		if symNo < 1 || symNo > len(l.syms) {
			return fmt.Errorf("object: %s: bad symbol index %d", rs.Name, symNo)
		}
		p := owner(ps, idx)
		if p == nil {
			return fmt.Errorf("object: %s: offset %#x is outside every function", rs.Name, rOff)
		}
		n := idx - p.lo
		p.relocd[n] = true
		l.relocOne(p, n, typ, symNo)
	}
	return nil
}

// relocOne applies one relocation to instruction n of p, or records why it
// cannot be applied.
func (l *loader) relocOne(p *prep, n int, typ uint32, symNo int) {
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
			if err := l.coll.Maps[mi].Err; err != nil {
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
			if err := l.coll.Maps[mi].Err; err != nil {
				p.fail(fmt.Errorf("map %q: %w", l.coll.Maps[mi].Name, err))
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
		if l.arenaSec >= 0 && int(sym.Section) == l.arenaSec && !undef {
			if l.arenaMap < 0 {
				p.fail(fmt.Errorf("%q: %w", sym.Name, l.arenaErr))
				return
			}
			// As libbpf: a map value load of the arena, the second
			// immediate the variable's offset in the arena's memory.
			off := uint32(int32(ins.Imm)) + uint32(sym.Value) + uint32(l.coll.Maps[l.arenaMap].InitOffset) //nolint:gosec // offsets wrap at 32 bits like the immediate
			ins.Src = ebpf.PseudoMapValue
			ins.Imm = int32(l.arenaMap)                              //nolint:gosec // a map index
			ins.Imm64 = uint64(off)<<32 | uint64(uint32(l.arenaMap)) //nolint:gosec // as above
			p.maps[l.arenaMap] = true
			return
		}
		switch {
		case undef && l.kconfig[sym.Name]:
			p.fail(fmt.Errorf("%w: %q", ErrKconfig, sym.Name))
		case undef:
			l.ksym(p, n, sym)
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
			if l.isKfunc(sym) {
				l.kfunc(p, n, sym)
			} else {
				l.undefinedFunc(p, n, sym)
			}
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

// isKfunc tells whether the undefined function sym is a kfunc: the BTF
// places the declaration of a kfunc in the .ksyms section. An object without
// BTF cannot tell, and its undefined functions are taken for kfuncs.
func (l *loader) isKfunc(sym elf.Symbol) bool {
	if l.coll.BTF == nil {
		return true
	}
	t := l.ksyms[sym.Name]
	return t != nil && t.Kind == btf.KindFunc
}

// undefinedFunc records that instruction n of p calls the global function sym
// that the object does not define: it is linked to the body that WithFuncs
// supplies, or the program fails with [ErrUnresolvedFunc].
func (l *loader) undefinedFunc(p *prep, n int, sym elf.Symbol) {
	if ins := p.insns[n]; ins.Imm != -1 {
		p.fail(fmt.Errorf("%w: call to %q has immediate %d, want -1", ErrUnresolvedFunc, sym.Name, ins.Imm))
		return
	}
	body := l.cfg.funcs[sym.Name]
	if len(body) == 0 {
		p.fail(fmt.Errorf("%w: %q", ErrUnresolvedFunc, sym.Name))
		return
	}
	s := l.supplied[sym.Name]
	if s == nil {
		s = &prep{
			name: sym.Name, supplied: true, key: key{sec: -1 - len(l.supplied)},
			insns: slices.Clone(body),
		}
		for _, ins := range body {
			s.slots += ins.Slots()
		}
		l.supplied[sym.Name] = s
		l.byKey[s.key] = s
	}
	p.calls[n] = s.key
}

// kfunc records that instruction n of p, a call, refers to the kernel
// function sym. The type is the FUNC of the BTF .ksyms section, as declared
// by the object.
func (l *loader) kfunc(p *prep, n int, sym elf.Symbol) {
	if ins := p.insns[n]; ins.Imm != -1 {
		p.fail(fmt.Errorf("%w: call to %q has immediate %d, want -1", ErrKfunc, sym.Name, ins.Imm))
		return
	}
	ref := externRef{name: sym.Name, kind: ebpf.ExternKfunc, weak: elf.ST_BIND(sym.Info) == elf.STB_WEAK}
	if t := l.ksyms[sym.Name]; t != nil && t.Kind == btf.KindFunc {
		ref.typ = t.ID
	}
	p.externs[n] = ref
}

// ksym records that instruction n of p, an LD_IMM64, refers to the kernel
// variable sym. A variable whose BTF type is not void is typed.
func (l *loader) ksym(p *prep, n int, sym elf.Symbol) {
	ins := p.insns[n]
	if ins.Imm != 0 || ins.Imm64 != 0 {
		p.fail(fmt.Errorf("%w: load of %q has a non-zero addend", ErrKsym, sym.Name))
		return
	}
	ref := externRef{name: sym.Name, kind: ebpf.ExternKsym, weak: elf.ST_BIND(sym.Info) == elf.STB_WEAK}
	if t := l.ksyms[sym.Name]; t != nil && t.Kind == btf.KindVar {
		if u := l.coll.BTF.Strip(t.Ref); u != nil && u.Kind != btf.KindVoid {
			ref.typ = t.Ref
		}
	}
	p.externs[n] = ref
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
			p.fail(fmt.Errorf("%w: jump table %q entry %#x is not in function %s", ErrUnsupportedReloc, sym.Name, v, p.name))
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
	def := &MapSpec{
		Name: ".jumptables", Type: maps.TypeInsnArray, KeySize: 4, ValueSize: maps.InsnArraySize,
		MaxEntries: uint32(len(ref.entries)), ReadOnly: true, Owner: root.name,
	}
	for _, e := range ref.entries {
		def.JumpTable = append(def.JumpTable, uint32(base)+uint32(e))
	}
	mi := len(l.coll.Maps)
	l.coll.Maps = append(l.coll.Maps, def)
	l.jtMaps[k] = mi
	return mi
}

// coreReloc is a CO-RE relocation record placed in a linked program.
type coreReloc struct {
	// Slot is the instruction slot of the relocated instruction in the
	// linked program.
	Slot int

	// Relo is the record as it is in .BTF.ext.
	Relo btf.CORERelo
}
