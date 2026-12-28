package verifier

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// jumpTableEntrySize is the size of an entry of a jump table as a program
// reads it: 8 bytes, the kernel's instruction pointer.
const jumpTableEntrySize = 8

// collectJumpTables finds, for every gotox, the jump tables of its
// subprogram and the instructions they lead to. The kernel takes every
// jump table that a subprogram loads as the possible targets of each gotox
// in it, and rejects a gotox in a subprogram that loads none. A table whose
// entries it cannot place is left to the later walk to refuse.
func (g *graph) collectJumpTables(p *Program) error {
	var gotox []int
	tables := make([][]int, len(g.starts))
	for pc, in := range g.at {
		switch {
		case in == nil:
		case in.Op == ebpf.OpGotox:
			gotox = append(gotox, pc)
		case in.Op == ebpf.OpLdImm64 && (in.Src == ebpf.PseudoMapValue || in.Src == ebpf.PseudoMapIdxValue):
			if m := int(in.Imm); m >= 0 && m < len(p.Maps) && p.Maps[m].Type == maps.TypeInsnArray &&
				!slices.Contains(tables[g.sub[pc]], m) {
				tables[g.sub[pc]] = append(tables[g.sub[pc]], m)
			}
		}
	}
	if len(gotox) == 0 {
		return nil
	}
	g.jumpTables = map[int][]int{}
	g.jumpEdges = map[int][]int{}
	for _, pc := range gotox {
		sub := g.sub[pc]
		if len(tables[sub]) == 0 {
			return &Error{Insn: -1, Kind: KindStructure,
				Msg: fmt.Sprintf("no jump tables found for subprog starting at %d", g.starts[sub])}
		}
		end := g.n
		if sub+1 < len(g.starts) {
			end = g.starts[sub+1]
		}
		var edges []int
		for _, mi := range tables[sub] {
			m := &p.Maps[mi]
			if !m.Frozen || len(m.JumpTable) == 0 || uint32(len(m.JumpTable)) != m.MaxEntries {
				return notImpl("jump table map %d is not frozen or does not hold one entry per slot", mi)
			}
			for _, e := range m.JumpTable {
				if int64(e) >= int64(g.n) || g.at[e] == nil {
					return notImpl("jump table entry %d is not the start of an instruction", e)
				}
				if int(e) < g.starts[sub] || int(e) >= end {
					return &Error{Insn: pc, Kind: KindStructure,
						Msg: fmt.Sprintf("jump table for insn %d points outside of the subprog [%d,%d]", pc, g.starts[sub], end)}
				}
				edges = append(edges, int(e))
			}
		}
		slices.Sort(edges)
		g.jumpTables[pc] = tables[sub]
		g.jumpEdges[pc] = slices.Compact(edges)
	}
	return nil
}

// jumpTableValue is the LD_IMM64 of the value of a jump table map: a pointer
// to its entries, which a program may only read, 8 bytes at a time.
func (w *walker) jumpTableValue(st *verifierState, in *ebpf.Instruction, m *MapSpec, off int64) error {
	if !w.c.privileged {
		return notImpl("jump table in an unprivileged program")
	}
	if off != 0 {
		return notImpl("jump table loaded at an offset")
	}
	r := newPtr(PtrToMapValue, 0)
	r.Map = m
	st.cur().Regs[in.Dst] = r
	return nil
}

// jumpTableRead checks a read of size bytes at off bytes into the entries
// of the jump table m and returns the entry it reads. The kernel's check of
// the extent is against the entries, 8 bytes each, or against the value
// size of 16 bytes of the map; which of the two applies is not recorded, so
// an access that only one of them allows is left unjudged.
func (w *walker) jumpTableRead(regno int, r *regState, insnOff, size int, write bool) (regState, error) {
	m := r.Map
	c, ok := r.Var.IsConst()
	if !ok {
		return regState{}, notImpl("jump table read at a variable offset")
	}
	off := int64(r.Off) + int64(insnOff) + int64(c)
	entries := int64(len(m.JumpTable)) * jumpTableEntrySize
	if write {
		return regState{}, errf(KindMemAccess, "write into map forbidden, value_size=%d off=%d size=%d", entries, off, size)
	}
	if err := w.checkMoved(regno, r, insnOff, size, int(entries), func(off, size int) string {
		return fmt.Sprintf("invalid access to map value, value_size=%d off=%d size=%d", entries, off, size)
	}); err != nil {
		return regState{}, err
	}
	if size != jumpTableEntrySize {
		return regState{}, errf(KindMemAccess, "Invalid read of %d bytes from insn_array", size)
	}
	known, wide := min(entries, int64(maps.InsnArraySize)), max(entries, int64(maps.InsnArraySize))
	switch {
	case off < 0 || off+int64(size) > wide:
		return regState{}, errf(KindMemAccess, "invalid access to map value, value_size=%d off=%d size=%d", entries, off, size)
	case off%jumpTableEntrySize != 0:
		return regState{}, errf(KindMemAccess, "misaligned value access off %d size %d", off, size)
	case off+int64(size) > known:
		return regState{}, notImpl("jump table read past the first 16 bytes")
	}
	e := newPtr(PtrToInsn, 0)
	e.Map = m
	return e, nil
}

// gotox runs an indirect jump. Every entry of the table the register came
// from is a possible target, and each is walked. Only a jump table load,
// which an unprivileged program may not make, gives a register the type.
func (w *walker) gotox(st *verifierState, in *ebpf.Instruction, pc int) (*verifierState, error) {
	d := int(in.Dst)
	if err := st.checkRegRead(d); err != nil {
		return nil, err
	}
	r := &st.cur().Regs[d]
	if r.Type != PtrToInsn {
		return nil, errf(KindMemAccess, "R%d has type %s, expected PTR_TO_INSN", d, typeName(r))
	}
	if !slices.ContainsFunc(w.g.jumpTables[pc], func(mi int) bool { return &w.p.Maps[mi] == r.Map }) {
		return nil, notImpl("gotox through a jump table that its subprogram does not load")
	}
	var targets []int
	for _, e := range r.Map.JumpTable {
		targets = append(targets, int(e))
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	for _, t := range targets[1:] {
		alt := st.clone()
		alt.InsnIdx = t
		w.more = append(w.more, alt)
	}
	st.InsnIdx = targets[0]
	return nil, nil
}
