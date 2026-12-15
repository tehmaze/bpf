package ebpf

import "github.com/tehmaze/bpf"

// jumpTable is what a map of type [maps.TypeInsnArray] must offer for the
// program to use it as a jump table; [maps.InsnArray] does.
type jumpTable interface {
	Slots() []uint32
}

// checkJumpTables validates what gotox needs. Every entry of a jump table map
// that a map value load names must be an instruction of the program and not
// the second slot of an LD_IMM64 (valid_offsets in kernel/bpf/bpf_insn_array.c),
// and every gotox must jump through a register that holds an entry of such a
// table (check_indirect_jump in kernel/bpf/verifier.c).
func checkJumpTables(ops []op, cfg *config) error {
	var tables []int32
	seen := map[int32]bool{}
	gotox := false
	for pc := range ops {
		o := &ops[pc]
		switch {
		case o.code == uint8(OpLdImm64) && o.src == uint8(PseudoMapValue) && o.flags&opReadOnly != 0:
			if !seen[o.imm] {
				seen[o.imm] = true
				tables = append(tables, o.imm)
			}
		case o.code == uint8(OpGotox):
			gotox = true
		}
	}
	for _, mi := range tables {
		for i, slot := range cfg.maps[mi].(jumpTable).Slots() {
			if int64(slot) >= int64(len(ops)) || ops[slot].code == opPlaceholder {
				return insnError(0, bpf.ErrInvalidProgram, "jump table %d entry %d is slot %d, not an instruction", mi, i, slot)
			}
		}
	}
	if !gotox {
		return nil
	}
	return checkGotox(ops, cfg, tables)
}

// regKind is what the gotox check knows about a register.
type regKind uint8

const (
	// The zero regKind is any value.

	// kindTable is a pointer into the entries of a jump table.
	kindTable regKind = iota + 1

	// kindEntry is a value loaded from a jump table entry.
	kindEntry
)

// regState is the kind of a register and, for the table kinds, the index of
// the map.
type regState struct {
	kind regKind
	m    int32
}

type regFile [11]regState

// join merges the state of another path into f and reports whether f changed.
func (f *regFile) join(g *regFile) bool {
	changed := false
	for i := range f {
		if f[i] != g[i] && f[i] != (regState{}) {
			f[i] = regState{}
			changed = true
		}
	}
	return changed
}

// checkGotox is a forward dataflow over the program that follows pointers
// into jump tables. It is deliberately structural: it tracks loads of a table,
// adds to the pointer, a 64-bit load through it and register copies, and
// forgets everything else, so a program that spills the entry to the stack
// before gotox is rejected where the kernel's verifier would accept it. The
// starting points are the first instruction, every function (call and
// function address target) and every jump table entry, each with no
// knowledge.
func checkGotox(ops []op, cfg *config, tables []int32) error {
	state := make([]*regFile, len(ops))
	var work []int
	reach := func(pc int, in *regFile) {
		if pc < 0 || pc >= len(ops) {
			return
		}
		if state[pc] == nil {
			c := *in
			state[pc] = &c
			work = append(work, pc)
		} else if state[pc].join(in) {
			work = append(work, pc)
		}
	}
	var none regFile
	reach(0, &none)
	for pc := range ops {
		o := &ops[pc]
		switch {
		case o.code == uint8(OpCall) && o.src == uint8(CallPseudo):
			reach(int(o.target), &none)
		case o.code == uint8(OpLdImm64) && o.src == uint8(PseudoFunc):
			reach(int(o.target), &none)
		}
	}
	for _, mi := range tables {
		for _, slot := range cfg.maps[mi].(jumpTable).Slots() {
			reach(int(slot), &none)
		}
	}
	for len(work) > 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		o := &ops[pc]
		s := *state[pc]
		if o.code == opPlaceholder {
			continue
		}
		next := pc + 1
		switch Class(o.code & 7) {
		case ClassLD:
			next = pc + 2
			if o.code == uint8(OpLdImm64) {
				s[o.dst&15%11] = regState{}
				if o.src == uint8(PseudoMapValue) && o.flags&opReadOnly != 0 {
					s[o.dst&15%11] = regState{kindTable, o.imm}
				}
			} else { // LD_ABS, LD_IND
				next = pc + 1
				for i := 0; i <= 5; i++ {
					s[i] = regState{}
				}
			}
		case ClassLDX:
			// Read the base before the destination is written: they may be
			// the same register.
			src := s[o.src&15%11]
			s[o.dst&15%11] = regState{}
			if Mode(o.code&0xe0) == ModeMEM && Size(o.code&0x18) == SizeDW && src.kind == kindTable {
				s[o.dst&15%11] = regState{kindEntry, src.m}
			}
		case ClassSTX:
			if Mode(o.code&0xe0) == ModeATOMIC {
				switch op := AtomicOp(o.imm); {
				case op == AtomicLoadAcq:
					s[o.dst&15%11] = regState{}
				case op == AtomicCmpXchg:
					s[0] = regState{}
				case op == AtomicXchg || op&AtomicFetch != 0:
					s[o.src&15%11] = regState{}
				}
			}
		case ClassALU:
			s[o.dst&15%11] = regState{}
		case ClassALU64:
			d := &s[o.dst&15%11]
			switch ALUOp(o.code & 0xf0) {
			case ALUMov:
				if o.code&0x08 != 0 && o.off == 0 {
					*d = s[o.src&15%11]
				} else {
					*d = regState{}
				}
			case ALUAdd, ALUSub:
				// A table pointer stays one whatever is added, an entry
				// does not.
				if d.kind != kindTable {
					*d = regState{}
				}
			default:
				*d = regState{}
			}
		case ClassJMP, ClassJMP32:
			switch o.code {
			case uint8(OpExit):
				continue
			case uint8(OpJA), uint8(OpGotol):
				reach(int(o.target), &s)
				continue
			case uint8(OpGotox):
				if s[o.dst&15%11].kind != kindEntry {
					return insnError(pc, bpf.ErrInvalidInstruction, "gotox r%d does not hold a jump table entry", o.dst)
				}
				continue
			case uint8(OpCall), uint8(OpCall) | uint8(SourceX):
				for i := 0; i <= 5; i++ {
					s[i] = regState{}
				}
			default:
				reach(int(o.target), &s)
			}
		}
		reach(next, &s)
	}
	return nil
}
