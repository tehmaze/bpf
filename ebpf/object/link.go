package object

import (
	"debug/elf"
	"errors"
	"fmt"
	"sort"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// link builds the runnable program of root: its body followed by the bodies
// of the functions it calls, transitively and once each (as libbpf does), with
// the call immediates pointing at the appended copies. It fills the fields of
// root.prog; the error is for a .BTF.ext that does not hold together.
func (l *loader) link(root *prep) error {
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

	prog := root.prog
	var errs []error
	maps := map[int]bool{}
	var core []coreReloc
	for _, p := range placed {
		for _, e := range p.errs {
			if p != root {
				e = fmt.Errorf("via %s: %w", p.name, e)
			}
			errs = append(errs, e)
		}
		for m := range p.maps {
			maps[m] = true
		}
		for _, r := range p.core {
			slot := int(r.InsnOff / ebpf.SlotSize)
			core = append(core, coreReloc{Slot: start[p] + slot - p.secSlot, Relo: r})
		}
	}
	for _, p := range placed[1:] {
		prog.Subprograms = append(prog.Subprograms, p.name)
	}
	var coreErr, unknownErr error
	if len(core) > 0 && l.cfg.target == nil {
		r := core[0].Relo
		coreErr = fmt.Errorf("%w: %d record(s) in %s, the first of kind %v for %q; no target BTF was given", ErrCORE, len(core), root.name, r.Kind, r.Access)
	}
	if root.unknown {
		unknownErr = fmt.Errorf("%w: %q", ErrUnknownSection, root.sec)
	}
	if len(errs) > 0 {
		prog.Err = errors.Join(append(errs, coreErr, unknownErr)...)
		return nil
	}

	used := map[int]bool{}
	for n, r := range refs {
		if k, ok := r.p.calls[r.i]; ok {
			out[n].Imm = int32(start[l.byKey[k]] - slotOf[n] - 1)
			if out[n].Op == ebpf.OpLdImm64 {
				out[n].Imm64 = uint64(uint32(out[n].Imm))
			}
		}
		if ref, ok := r.p.externs[r.i]; ok {
			xi := l.extern(ref)
			ex := l.coll.Externs[xi]
			ex.Sites = append(ex.Sites, ExternSite{Program: root.name, Insn: slotOf[n]})
			used[xi] = true
			out[n].Imm = int32(xi)
			if ref.kind == ebpf.ExternKfunc {
				out[n].Src = ebpf.CallKfunc
			} else {
				out[n].Src = ebpf.PseudoBTFID
			}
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
	if err := l.debugInfo(prog, placed, start); err != nil {
		return err
	}
	for m := range maps {
		prog.Maps = append(prog.Maps, m)
	}
	sort.Ints(prog.Maps)
	for xi := range used {
		prog.Externs = append(prog.Externs, xi)
	}
	sort.Ints(prog.Externs)
	prog.core = core
	if len(core) > 0 && l.cfg.target != nil {
		patched, applied, err := l.applyCORE(root, out, slotOf, core)
		if err != nil {
			coreErr = err
		} else {
			out, prog.CORE = patched, applied
		}
	}
	prog.Err = errors.Join(coreErr, unknownErr)
	if coreErr != nil {
		prog.linked = out
		return nil
	}
	prog.Instructions = out
	return nil
}

// extern returns the index in Collection.Externs of the kfunc or ksym ref,
// adding it on first reference. A later reference that disagrees on the type
// or weakness keeps the first declaration, except that a strong declaration
// wins over a weak one.
func (l *loader) extern(ref externRef) int {
	k := externKey{ref.kind, ref.name}
	if xi, ok := l.externIdx[k]; ok {
		if x := l.coll.Externs[xi]; !ref.weak {
			x.Weak = false
		}
		return xi
	}
	xi := len(l.coll.Externs)
	l.externIdx[k] = xi
	l.coll.Externs = append(l.coll.Externs, &Extern{Extern: ebpf.Extern{Name: ref.name, Kind: ref.kind, Weak: ref.weak, Typed: ref.typ != 0}, Type: ref.typ})
	return xi
}

// hiddenFuncs makes static, in the BTF of the collection, the subprograms
// that the object defines as global or weak symbols of hidden or internal
// visibility, as libbpf does before it loads the BTF: a verifier then checks
// them as part of their callers. A subprogram is a function of .text.
func (l *loader) hiddenFuncs() {
	text, _ := l.section(".text")
	if text < 0 || l.coll.BTF == nil {
		return
	}
	for _, sym := range l.syms {
		if int(sym.Section) != text || elf.ST_TYPE(sym.Info) != elf.STT_FUNC || elf.ST_BIND(sym.Info) == elf.STB_LOCAL {
			continue
		}
		if v := elf.ST_VISIBILITY(sym.Other); v != elf.STV_HIDDEN && v != elf.STV_INTERNAL {
			continue
		}
		for _, f := range l.coll.BTF.TypesByName(sym.Name, btf.KindFunc) {
			if f.Linkage == btf.LinkageGlobal {
				f.Linkage = btf.LinkageStatic
				break
			}
		}
	}
}

// suppliedFunc returns the FUNC that the object declares for the function
// name that [WithFuncs] supplies, made static, or nil when the object
// declares none. The kernel refuses func_info that names an extern FUNC, and
// checks a global one on its own; a static one it checks as part of the
// caller, as loaders that link such bodies in mark them.
func (l *loader) suppliedFunc(name string) *btf.Type {
	fns := l.coll.BTF.TypesByName(name, btf.KindFunc)
	if len(fns) == 0 {
		return nil
	}
	t := fns[0]
	for _, f := range fns {
		if f.Linkage == btf.LinkageExtern {
			t = f
			break
		}
	}
	t.Linkage = btf.LinkageStatic
	return t
}

// debugInfo fills prog.FuncInfo and prog.Lines from the .BTF.ext records of
// the functions placed in its program, moved to where their copies start.
func (l *loader) debugInfo(prog *Program, placed []*prep, start map[*prep]int) error {
	if l.ext == nil {
		return nil
	}
	var lines []btf.LineInfo
	for _, p := range placed {
		if p.supplied {
			if t := l.suppliedFunc(p.name); t != nil {
				prog.FuncInfo = append(prog.FuncInfo, btf.FuncInfo{InsnOff: uint32(start[p]), TypeID: t.ID})
			}
			continue
		}
		sec := l.f.Sections[p.key.sec].Name
		first := uint32(p.secSlot)
		for _, fi := range l.ext.Funcs[sec] {
			if fi.InsnOff == uint32(p.key.off) {
				prog.FuncInfo = append(prog.FuncInfo, btf.FuncInfo{InsnOff: uint32(start[p]), TypeID: fi.TypeID})
			}
		}
		for _, li := range l.ext.Lines[sec] {
			if slot := li.InsnOff / ebpf.SlotSize; li.InsnOff%ebpf.SlotSize == 0 && slot >= first && slot < first+uint32(p.slots) {
				li.InsnOff = uint32(start[p]) + slot - first
				lines = append(lines, li)
			}
		}
	}
	var err error
	if prog.Lines, err = l.coll.BTF.Lines(lines); err != nil {
		return fmt.Errorf("object: line_info of %s: %w", prog.Name, err)
	}
	if len(prog.Lines) == 0 {
		prog.Lines = nil
	}
	return nil
}
