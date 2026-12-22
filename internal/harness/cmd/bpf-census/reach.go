package main

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// helperTailCall is bpf_tail_call.
const helperTailCall = 12

// callsMap is the program array that Cilium's static tail calls go through.
const callsMap = "cilium_calls"

// liveInsns returns, by instruction index, the instructions of insns that a
// run can reach when every value read from a read-only global data section
// of c is the one the section holds. A conditional jump against an
// immediate is decided when its register was loaded, in the straight-line
// code before it, from such a section through a pointer that a map value
// load set. Every other branch is taken both ways. When the program has an
// instruction the walk does not follow, every instruction is live.
func liveInsns(insns []ebpf.Instruction, c *object.Collection) []bool {
	n := len(insns)
	live := make([]bool, n)
	all := func() []bool {
		for i := range live {
			live[i] = true
		}
		return live
	}
	// slot[i] is the slot of instruction i; index maps a slot back.
	slot := make([]int, n+1)
	index := map[int]int{}
	for i, ins := range insns {
		index[slot[i]] = i
		slot[i+1] = slot[i] + ins.Slots()
	}
	index[slot[n]] = n
	target := func(i int, off int) (int, bool) {
		t, ok := index[slot[i]+1+off]
		return t, ok && t < n
	}

	// succ lists the successors of each instruction, both ways for every
	// branch, for the predecessor counts the backward scan needs.
	succ := make([][]int, n)
	for i, ins := range insns {
		next := i + 1
		switch {
		case ins.Op == ebpf.OpExit:
		case ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo:
			t, ok := target(i, int(ins.Imm))
			if !ok {
				return all()
			}
			succ[i] = []int{t, next}
		case ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc:
			t, ok := target(i, int(ins.Imm))
			if !ok {
				return all()
			}
			succ[i] = []int{t, next}
		case ins.Op == ebpf.OpJA:
			if ins.Src != 0 {
				return all() // gotox
			}
			t, ok := target(i, int(ins.Off))
			if !ok {
				return all()
			}
			succ[i] = []int{t}
		case ins.Op == ebpf.OpGotol:
			t, ok := target(i, int(ins.Imm))
			if !ok {
				return all()
			}
			succ[i] = []int{t}
		case ins.Op.IsJump() && ins.Op != ebpf.OpCall:
			t, ok := target(i, int(ins.Off))
			if !ok {
				return all()
			}
			succ[i] = []int{next, t}
		default:
			succ[i] = []int{next}
		}
		for _, s := range succ[i] {
			if s > n {
				return all()
			}
		}
	}
	single := make([]int, n) // the one predecessor of an instruction, or -1
	count := make([]int, n)
	for i := range single {
		single[i] = -1
	}
	for i, ss := range succ {
		for _, s := range ss {
			if s < n {
				count[s]++
				single[s] = i
			}
		}
	}
	straight := func(k int) bool { return k > 0 && count[k] == 1 && single[k] == k-1 }

	work := []int{0}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if i >= n || live[i] {
			continue
		}
		live[i] = true
		ss := succ[i]
		if taken, ok := decide(insns, i, straight, c); ok && len(ss) == 2 {
			if taken {
				ss = ss[1:]
			} else {
				ss = ss[:1]
			}
		}
		work = append(work, ss...)
	}
	return live
}

// decide returns whether the conditional jump at i is taken, when its
// register holds a constant of a read-only section.
func decide(insns []ebpf.Instruction, i int, straight func(int) bool, c *object.Collection) (taken, ok bool) {
	ins := insns[i]
	cls := ins.Op.Class()
	if (cls != ebpf.ClassJMP && cls != ebpf.ClassJMP32) || ins.Op.Source() != ebpf.SourceK {
		return false, false
	}
	switch ins.Op.JumpOp() {
	case ebpf.JumpA, ebpf.JumpCALL, ebpf.JumpEXIT, ebpf.JumpCOND:
		return false, false
	}
	v, ok := constReg(insns, i, ins.Dst, straight, c)
	if !ok {
		return false, false
	}
	imm := uint64(int64(ins.Imm))
	if cls == ebpf.ClassJMP32 {
		v, imm = uint64(uint32(v)), uint64(uint32(imm))
	}
	sv, si := int64(v), int64(imm)
	if cls == ebpf.ClassJMP32 {
		sv, si = int64(int32(v)), int64(int32(imm))
	}
	switch ins.Op.JumpOp() {
	case ebpf.JumpEQ:
		return v == imm, true
	case ebpf.JumpNE:
		return v != imm, true
	case ebpf.JumpGT:
		return v > imm, true
	case ebpf.JumpGE:
		return v >= imm, true
	case ebpf.JumpLT:
		return v < imm, true
	case ebpf.JumpLE:
		return v <= imm, true
	case ebpf.JumpSET:
		return v&imm != 0, true
	case ebpf.JumpSGT:
		return sv > si, true
	case ebpf.JumpSGE:
		return sv >= si, true
	case ebpf.JumpSLT:
		return sv < si, true
	case ebpf.JumpSLE:
		return sv <= si, true
	}
	return false, false
}

// constReg returns the value of register r before instruction i, when the
// straight-line code before i loads it from a read-only section of c.
func constReg(insns []ebpf.Instruction, i int, r ebpf.Register, straight func(int) bool, c *object.Collection) (uint64, bool) {
	k, w := lastWrite(insns, i, r, straight)
	if w == nil || w.Op.Class() != ebpf.ClassLDX || (w.Op.Mode() != ebpf.ModeMEM && w.Op.Mode() != ebpf.ModeMEMSX) {
		return 0, false
	}
	_, p := lastWrite(insns, k, w.Src, straight)
	if p == nil || p.Op != ebpf.OpLdImm64 || p.Src != ebpf.PseudoMapValue || int(p.Imm) < 0 || int(p.Imm) >= len(c.Maps) {
		return 0, false
	}
	m := c.Maps[p.Imm]
	if !m.Internal || !m.ReadOnly {
		return 0, false
	}
	size := map[ebpf.Size]int{ebpf.SizeB: 1, ebpf.SizeH: 2, ebpf.SizeW: 4, ebpf.SizeDW: 8}[w.Op.Size()]
	off := int(uint32(p.Imm64>>32)) + int(w.Off)
	if off < 0 || off+size > len(m.Init) {
		return 0, false
	}
	b := m.Init[off : off+size]
	var v uint64
	switch size {
	case 1:
		v = uint64(b[0])
	case 2:
		v = uint64(c.ByteOrder.Uint16(b))
	case 4:
		v = uint64(c.ByteOrder.Uint32(b))
	default:
		v = c.ByteOrder.Uint64(b)
	}
	if w.Op.Mode() == ebpf.ModeMEMSX {
		sh := 64 - 8*size
		v = uint64(int64(v<<sh) >> sh)
	}
	return v, true
}

// lastWrite finds, walking back from instruction i through straight-line
// code only, the instruction that last wrote register r, and returns its
// index and the instruction; nil when it cannot tell.
func lastWrite(insns []ebpf.Instruction, i int, r ebpf.Register, straight func(int) bool) (int, *ebpf.Instruction) {
	for k := i; straight(k); {
		k--
		ins := &insns[k]
		switch {
		case ins.Op == ebpf.OpCall:
			if r <= ebpf.R5 {
				return k, nil
			}
		case ins.Op.IsJump():
		case ins.Op.Class() == ebpf.ClassST:
		case ins.Op.Class() == ebpf.ClassSTX:
			if ins.Op.Mode() == ebpf.ModeATOMIC && ins.Src == r {
				return k, nil // fetch forms write src
			}
		case ins.Dst == r:
			return k, ins
		}
	}
	return i, nil
}

// tailSlot returns the cilium_calls slot that p is declared for, from the "tail:cilium_calls/<slot>" BTF tag of its
// function, and whether it is a tail call at all.
func tailSlot(c *object.Collection, p *object.Program) (uint32, bool) {
	if !strings.HasSuffix(p.Section, "/tail") || c.BTF == nil {
		return 0, false
	}
	fn := c.BTF.Func(p.Name)
	if fn == nil {
		return 0, false
	}
	for _, tag := range c.BTF.DeclTags(fn.ID) {
		var s uint32
		if _, err := fmt.Sscanf(tag, "tail:"+callsMap+"/%d", &s); err == nil {
			return s, true
		}
	}
	return 0, false
}

// unloaded returns the tail call programs of c that Cilium's loader leaves
// out: those that no live static tail call, from a program that is not a
// tail call or from one reached that way, names. The value is the slot.
// When a program on the way has no instructions (a CO-RE relocation that
// needs the kernel's BTF, say), it returns nothing.
func unloaded(c *object.Collection) map[string]uint32 {
	calls := -1
	for i, m := range c.Maps {
		if m.Name == callsMap {
			calls = i
		}
	}
	bySlot := map[uint32]*object.Program{}
	slots := map[string]uint32{}
	var roots []*object.Program
	for _, p := range c.Programs {
		if s, ok := tailSlot(c, p); ok {
			bySlot[s], slots[p.Name] = p, s
		} else {
			roots = append(roots, p)
		}
	}
	if calls < 0 || len(slots) == 0 {
		return nil
	}
	seen := map[string]bool{}
	blind := false // a program that cannot be read may make any tail call
	var visit func(p *object.Program)
	visit = func(p *object.Program) {
		if seen[p.Name] {
			return
		}
		seen[p.Name] = true
		if p.Instructions == nil {
			blind = true
			return
		}
		insns := p.Instructions
		live := liveInsns(insns, c)
		for i, ins := range insns {
			if !live[i] || ins.Op != ebpf.OpCall || ins.Src != ebpf.CallHelper || ins.Imm != helperTailCall || i < 2 {
				continue
			}
			// The static form: r2 = cilium_calls, r3 (or w3) = slot, call.
			idx, mp := insns[i-1], insns[i-2]
			if !idx.Op.IsALU() || idx.Op.ALUOp() != ebpf.ALUMov || idx.Op.Source() != ebpf.SourceK || idx.Dst != ebpf.R3 {
				continue
			}
			if mp.Op != ebpf.OpLdImm64 || mp.Src != ebpf.PseudoMapFD || int(mp.Imm) != calls {
				continue
			}
			if t := bySlot[uint32(idx.Imm)]; t != nil {
				visit(t)
			}
		}
	}
	for _, p := range roots {
		visit(p)
	}
	if blind {
		return nil
	}
	out := map[string]uint32{}
	for name, s := range slots {
		if !seen[name] {
			out[name] = s
		}
	}
	return out
}
