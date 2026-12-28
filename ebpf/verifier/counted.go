package verifier

import (
	"math"
	"math/bits"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// Linux 7.4 does not follow the iterations of every loop. In a loop with one
// back edge it looks for the conditional jumps that lie on every way to that
// edge and that leave the loop, and that compare a counter which changes by a
// constant in each iteration with a value the loop does not change. From the
// values at the entry such a jump bounds the number of iterations. If every
// other value that the loop may still read is one that the loop leaves alone,
// sets from a few known values or counts the same way, the kernel gives each
// counter the range of all the iterations when the path enters the loop, and
// puts it back each time the path takes the back edge. The checks of the loop
// body then see values that no run has.
//
// Verify walks a program that has such a loop a second time with those ranges.
// The walk is at least as wide as the kernel's: it takes the largest of the
// bounds where the kernel takes the smallest, and it widens where it cannot
// tell whether the kernel does. So a program that fails it is left open.

// slopeLimit is the largest step a counter may have.
const slopeLimit = math.MaxInt16

// maxLeaves is the number of values that a location may have before the
// analysis gives up on it.
const maxLeaves = 8

// leaf is a value in terms of the values at the start of an iteration: that of
// location base plus off, or the constant off when base is negative. With
// low32 only the low 32 bits of the sum count, zero extended.
type leaf struct {
	base  int
	off   int64
	low32 bool
}

// sym is what an instruction of the loop may leave in a location: one of the
// leaves, or, with other set, a value the analysis does not follow.
type sym struct {
	leaves []leaf
	other  bool
}

var otherSym = sym{other: true}

func constSym(v int64) sym { return sym{leaves: []leaf{{base: -1, off: v}}} }

// single returns the one leaf of s.
func (s sym) single() (leaf, bool) {
	if s.other || len(s.leaves) != 1 {
		return leaf{}, false
	}
	return s.leaves[0], true
}

// join adds the values of b to those of s and reports whether s changed.
func (s *sym) join(b sym) bool {
	if s.other {
		return false
	}
	if b.other {
		*s = otherSym
		return true
	}
	changed := false
	for _, l := range b.leaves {
		if !slices.Contains(s.leaves, l) {
			if len(s.leaves) == maxLeaves {
				*s = otherSym
				return true
			}
			s.leaves = append(slices.Clip(s.leaves), l)
			changed = true
		}
	}
	return changed
}

// A location is one of the registers R0 to R9, or a stack slot of the frame,
// numbered from numCounted on.
const numCounted = 10

// latch is a conditional jump that bounds the iterations of a loop.
type latch struct {
	op     ebpf.JumpOp
	is32   bool
	lhs    leaf // the counter
	rhs    leaf // the bound
	slope  int64
	low32  bool
	imm    int64
	hasImm bool
}

// countedLoop is a loop that the kernel may give ranges.
type countedLoop struct {
	header int
	body   map[int]bool

	// back holds, per location, what the back edge leaves in it.
	back []sym

	latches []latch

	// read marks the locations that the kernel surely holds to be read
	// again: those that some path from the header reads before it writes
	// them, stack slots by their offset from the frame pointer. A read
	// that the analysis may see and the kernel may not is left out.
	read []bool
}

// countedInfo are the loops that have ranges, by header.
type countedInfo struct {
	loops map[int]*countedLoop
}

// loopEntry is one entry of a path into a loop of countedInfo. The frames of
// the states of the path share it.
type loopEntry struct {
	loop *countedLoop

	// count is the bound of the number of times the header runs, 0 when the
	// path follows the iterations.
	count uint32

	// linear are the counters and the values they had when the path entered.
	linear []counter
}

type counter struct {
	loc   int
	slope int64
	low32 bool
	entry regState
}

// countedLoops finds the loops of g that may get ranges, nil for none.
func (w *walker) countedLoops() *countedInfo {
	g := w.g
	nlocs := numCounted + w.lim.stack/slotSize
	info := &countedInfo{loops: map[int]*countedLoop{}}
	for i, start := range g.starts {
		end := g.n
		if i+1 < len(g.starts) {
			end = g.starts[i+1]
		}
		w.findLoops(start, end, nlocs, info.loops)
	}
	if len(info.loops) == 0 {
		return nil
	}
	return info
}

// findLoops adds the loops of the subprogram in the slots from start to end.
func (w *walker) findLoops(start, end, nlocs int, out map[int]*countedLoop) {
	g := w.g
	succ := func(pc int) []int {
		var s []int
		for _, t := range g.edges(pc, false) {
			if t >= start && t < end && g.at[t] != nil {
				s = append(s, t)
			}
		}
		return s
	}
	// Order the instructions that the start reaches in reverse postorder.
	order := make([]int, 0, end-start)
	seen := make([]bool, end-start)
	type frame struct {
		pc   int
		next []int
	}
	stack := []frame{{start, succ(start)}}
	seen[0] = true
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if len(top.next) == 0 {
			order = append(order, top.pc)
			stack = stack[:len(stack)-1]
			continue
		}
		t := top.next[0]
		top.next = top.next[1:]
		if !seen[t-start] {
			seen[t-start] = true
			stack = append(stack, frame{t, succ(t)})
		}
	}
	slices.Reverse(order)
	num := make([]int, end-start)
	preds := make([][]int, end-start)
	for i, pc := range order {
		num[pc-start] = i
	}
	for _, pc := range order {
		for _, t := range succ(pc) {
			preds[t-start] = append(preds[t-start], pc)
		}
	}
	idom := dominators(order, num, preds, start)
	dominates := func(a, b int) bool {
		for num[b-start] > num[a-start] {
			b = idom[b-start]
		}
		return a == b
	}
	backs := map[int][]int{}
	var headers []int
	for _, pc := range order {
		for _, t := range succ(pc) {
			if num[t-start] <= num[pc-start] && dominates(t, pc) {
				if backs[t] == nil {
					headers = append(headers, t)
				}
				backs[t] = append(backs[t], pc)
			}
		}
	}
	bodies := map[int]map[int]bool{}
	for _, h := range headers {
		body := map[int]bool{h: true}
		work := slices.Clone(backs[h])
		for len(work) > 0 {
			pc := work[len(work)-1]
			work = work[:len(work)-1]
			if !body[pc] {
				body[pc] = true
				work = append(work, preds[pc-start]...)
			}
		}
		bodies[h] = body
	}
	// innermost is the header of the smallest loop that holds pc.
	innermost := func(pc int) int {
		best := -1
		for _, h := range headers {
			if bodies[h][pc] && (best < 0 || len(bodies[h]) < len(bodies[best])) {
				best = h
			}
		}
		return best
	}
	for _, h := range headers {
		body := bodies[h]
		n := 0
		for _, p := range preds[h-start] {
			if body[p] {
				n++
			}
		}
		if n != 1 {
			continue
		}
		var cands []int
		for pc := backs[h][0]; ; pc = idom[pc-start] {
			if in := g.at[pc]; isCondJump(in) && in.Op != ebpf.OpMayGoto && innermost(pc) == h {
				t, _ := jumpTarget(in, pc)
				if !body[t] || !body[pc+1] {
					cands = append(cands, pc)
				}
			}
			if pc == h || pc == start {
				break
			}
		}
		if len(cands) == 0 {
			continue
		}
		at, back := evolution(g, h, body, order, succ, nlocs)
		l := &countedLoop{header: h, body: body, back: back}
		for _, pc := range cands {
			if la, ok := matchLatch(g.at[pc], pc, body, at[pc], back); ok {
				l.latches = append(l.latches, la)
			}
		}
		if len(l.latches) == 0 {
			continue
		}
		l.read = w.surelyRead(h, succ, nlocs)
		out[h] = l
	}
}

// dominators returns the immediate dominator of each slot of order.
func dominators(order, num []int, preds [][]int, start int) []int {
	idom := make([]int, len(num))
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = start
	for changed := true; changed; {
		changed = false
		for _, pc := range order[1:] {
			d := -1
			for _, p := range preds[pc-start] {
				if idom[p-start] < 0 {
					continue
				}
				if d < 0 {
					d = p
					continue
				}
				a, b := p, d
				for a != b {
					for num[a-start] > num[b-start] {
						a = idom[a-start]
					}
					for num[b-start] > num[a-start] {
						b = idom[b-start]
					}
				}
				d = a
			}
			if d >= 0 && idom[pc-start] != d {
				idom[pc-start] = d
				changed = true
			}
		}
	}
	return idom
}

// evolution follows one iteration of the loop at header. It returns what each
// location holds before each instruction of the body, and after the back edge.
func evolution(g *graph, header int, body map[int]bool, order []int, succ func(int) []int, nlocs int) (map[int][]sym, []sym) {
	in := map[int][]sym{header: make([]sym, nlocs)}
	for i := range nlocs {
		in[header][i] = sym{leaves: []leaf{{base: i}}}
	}
	var back []sym
	merge := func(dst []sym, src []sym) bool {
		changed := false
		for i := range dst {
			changed = dst[i].join(src[i]) || changed
		}
		return changed
	}
	copySyms := func(s []sym) []sym { return slices.Clone(s) }
	for changed := true; changed; {
		changed = false
		for _, pc := range order {
			state, ok := in[pc]
			if !ok || !body[pc] {
				continue
			}
			state = copySyms(state)
			transferSym(g.at[pc], state)
			for _, t := range succ(pc) {
				switch {
				case t == header:
					if back == nil {
						back = copySyms(state)
						changed = true
					} else {
						changed = merge(back, state) || changed
					}
				case !body[t]:
				case in[t] == nil:
					in[t] = copySyms(state)
					changed = true
				default:
					changed = merge(in[t], state) || changed
				}
			}
		}
	}
	return in, back
}

// slotLoc is the location of the stack slot that an aligned access of 8 bytes
// at off names, -1 for none.
func slotLoc(off int, n int) int {
	if off >= 0 || off%slotSize != 0 {
		return -1
	}
	if loc := numCounted + (-off-1)/slotSize; loc < n {
		return loc
	}
	return -1
}

// clobberSlots forgets the stack slots that the size bytes at off touch.
func clobberSlots(s []sym, off, size int) {
	for b := off; b < off+size && b < 0; b++ {
		if loc := numCounted + (-b-1)/slotSize; loc < len(s) {
			s[loc] = otherSym
		}
	}
}

// transferSym applies the instruction in to s.
func transferSym(in *ebpf.Instruction, s []sym) {
	set := func(r ebpf.Register, v sym) {
		if int(r) < numCounted {
			s[r] = v
		}
	}
	reg := func(r ebpf.Register) sym {
		if int(r) < numCounted {
			return s[r]
		}
		return otherSym
	}
	switch class := in.Op.Class(); class {
	case ebpf.ClassALU, ebpf.ClassALU64:
		set(in.Dst, aluSym(in, class == ebpf.ClassALU, reg(in.Dst), reg(in.Src)))
	case ebpf.ClassLD:
		switch {
		case in.Op == ebpf.OpLdImm64 && in.Src == 0:
			set(in.Dst, constSym(int64(in.Imm64))) //nolint:gosec // the bits of the value
		case in.Op == ebpf.OpLdImm64:
			set(in.Dst, otherSym)
		default: // LD_ABS and LD_IND clobber the caller saved registers
			for r := range 6 {
				s[r] = otherSym
			}
		}
	case ebpf.ClassLDX:
		v := otherSym
		if in.Op.Mode() == ebpf.ModeMEM {
			v = fill(in, s)
		}
		set(in.Dst, v)
	case ebpf.ClassST, ebpf.ClassSTX:
		size := in.Op.Size().Bytes()
		if in.Op.Mode() == ebpf.ModeATOMIC {
			op := ebpf.AtomicOp(in.Imm)
			if op == ebpf.AtomicLoadAcq {
				set(in.Dst, fill(in, s))
				return
			}
			if op == ebpf.AtomicCmpXchg {
				set(ebpf.R0, otherSym)
			} else if op != ebpf.AtomicStoreRel && op&ebpf.AtomicFetch != 0 {
				set(in.Src, otherSym)
			}
		}
		if in.Dst != ebpf.R10 {
			return
		}
		loc := slotLoc(int(in.Off), len(s))
		rmw := in.Op.Mode() == ebpf.ModeATOMIC && ebpf.AtomicOp(in.Imm) != ebpf.AtomicStoreRel
		if rmw || loc < 0 || size != slotSize {
			clobberSlots(s, int(in.Off), size)
			return
		}
		if class == ebpf.ClassSTX {
			s[loc] = reg(in.Src)
		} else {
			s[loc] = constSym(int64(in.Imm))
		}
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		if in.Op == ebpf.OpCall || in.Op == opCallX {
			for r := range 6 {
				s[r] = otherSym
			}
		}
	}
}

// fill is what the load in reads from the stack.
func fill(in *ebpf.Instruction, s []sym) sym {
	if in.Src != ebpf.R10 {
		return otherSym
	}
	if loc := slotLoc(int(in.Off), len(s)); loc >= 0 {
		switch in.Op.Size() {
		case ebpf.SizeDW:
			return s[loc]
		case ebpf.SizeW:
			return low32Sym(s[loc])
		}
	}
	return otherSym
}

// low32Sym is the low 32 bits of v.
func low32Sym(v sym) sym {
	if v.other {
		return v
	}
	out := sym{}
	for _, l := range v.leaves {
		if l.base < 0 {
			l.off = int64(uint32(l.off)) //nolint:gosec // truncation is the point
		} else {
			l.low32 = true
		}
		out.join(sym{leaves: []leaf{l}})
	}
	return out
}

// aluSym is the result of the ALU instruction in on dst and src.
func aluSym(in *ebpf.Instruction, is32 bool, dst, src sym) sym {
	imm := constSym(int64(in.Imm))
	x := in.Op.Source() == ebpf.SourceX
	switch in.Op.ALUOp() {
	case ebpf.ALUMov:
		if in.Off != 0 {
			return otherSym
		}
		v := imm
		if x {
			v = src
		}
		if is32 {
			v = low32Sym(v)
		}
		return v
	case ebpf.ALUAdd:
		add := imm
		if x {
			add = src
		}
		c, ok := add.single()
		if !ok || c.base >= 0 || dst.other {
			return otherSym
		}
		out := sym{}
		for _, l := range dst.leaves {
			// The sum of the low 32 bits of a value and a number is
			// only of that form again as a 32-bit sum.
			if l.low32 && !is32 {
				return otherSym
			}
			l.off += c.off
			if l.base < 0 && is32 {
				l.off = int64(uint32(l.off)) //nolint:gosec // truncation is the point
			}
			out.join(sym{leaves: []leaf{l}})
		}
		if is32 {
			out = low32Sym(out)
		}
		return out
	case ebpf.ALUEnd:
		// A conversion to little endian of 64 bits changes nothing.
		if is32 && !x && in.Imm == 64 {
			return dst
		}
		if is32 && !x && in.Imm == 32 {
			return low32Sym(dst)
		}
	}
	return otherSym
}

// matchLatch reads the jump in at pc as a bound of the loop's iterations. at
// holds the values before the jump and back those after the back edge.
func matchLatch(in *ebpf.Instruction, pc int, body map[int]bool, at, back []sym) (latch, bool) {
	l := latch{op: in.Op.JumpOp(), is32: in.Op.Class() == ebpf.ClassJMP32}
	if t, _ := jumpTarget(in, pc); !body[t] {
		var ok bool
		if l.op, ok = negatedJump(l.op); !ok {
			return l, false
		}
	}
	switch l.op {
	case ebpf.JumpLT, ebpf.JumpLE, ebpf.JumpGT, ebpf.JumpGE, ebpf.JumpSLT, ebpf.JumpSLE, ebpf.JumpSGT, ebpf.JumpSGE, ebpf.JumpNE:
	default:
		return l, false
	}
	operand := func(r ebpf.Register) (leaf, bool) {
		if int(r) >= numCounted || at == nil {
			return leaf{}, false
		}
		return at[r].single()
	}
	// linear sets l's counter to v when v changes by a constant step.
	linear := func(v leaf) bool {
		if v.base < 0 || back == nil {
			return false
		}
		step, ok := back[v.base].single()
		if !ok || step.base != v.base || step.off == 0 || step.off > slopeLimit || step.off < -slopeLimit-1 {
			return false
		}
		l.lhs, l.slope, l.low32 = v, step.off, v.low32 || step.low32
		return true
	}
	invariant := func(v leaf) bool {
		if v.low32 {
			return false
		}
		if v.base < 0 {
			return true
		}
		step, ok := back[v.base].single()
		return v.off == 0 && ok && step == leaf{base: v.base}
	}
	dst, okd := operand(in.Dst)
	if in.Op.Source() != ebpf.SourceX {
		if !okd || !linear(dst) {
			return l, false
		}
		l.imm, l.hasImm = int64(in.Imm), true
		return l, true
	}
	src, oks := operand(in.Src)
	if !okd || !oks {
		return l, false
	}
	if linear(src) {
		l.op = flippedJump(l.op)
		if !invariant(dst) {
			return l, false
		}
		l.rhs = dst
		return l, true
	}
	if !linear(dst) || !invariant(src) {
		return l, false
	}
	l.rhs = src
	return l, true
}

// negatedJump is the condition under which the jump is not taken.
func negatedJump(op ebpf.JumpOp) (ebpf.JumpOp, bool) {
	for _, p := range [][2]ebpf.JumpOp{
		{ebpf.JumpEQ, ebpf.JumpNE}, {ebpf.JumpLT, ebpf.JumpGE}, {ebpf.JumpLE, ebpf.JumpGT},
		{ebpf.JumpSLT, ebpf.JumpSGE}, {ebpf.JumpSLE, ebpf.JumpSGT},
	} {
		if op == p[0] {
			return p[1], true
		}
		if op == p[1] {
			return p[0], true
		}
	}
	return op, false
}

// flippedJump is the condition with its operands swapped.
func flippedJump(op ebpf.JumpOp) ebpf.JumpOp {
	for _, p := range [][2]ebpf.JumpOp{
		{ebpf.JumpLT, ebpf.JumpGT}, {ebpf.JumpLE, ebpf.JumpGE},
		{ebpf.JumpSLT, ebpf.JumpSGT}, {ebpf.JumpSLE, ebpf.JumpSGE},
	} {
		if op == p[0] {
			return p[1]
		}
		if op == p[1] {
			return p[0]
		}
	}
	return op
}

// surelyRead marks the locations that a path from header surely reads before
// writing them, see countedLoop.read.
func (w *walker) surelyRead(header int, succ func(int) []int, nlocs int) []bool {
	read := make([]bool, nlocs)
	for loc := range read {
		seen := map[int]bool{}
		work := []int{header}
		for len(work) > 0 && !read[loc] {
			pc := work[len(work)-1]
			work = work[:len(work)-1]
			if seen[pc] {
				continue
			}
			seen[pc] = true
			use, def := w.sureUseDef(pc, loc)
			if use {
				read[loc] = true
			} else if !def {
				work = append(work, succ(pc)...)
			}
		}
	}
	return read
}

// sureUseDef reports whether the instruction at pc surely reads loc, and
// whether it overwrites it.
func (w *walker) sureUseDef(pc, loc int) (use, def bool) {
	in := w.g.at[pc]
	if loc >= numCounted {
		off := -slotSize * (loc - numCounted + 1)
		switch class := in.Op.Class(); {
		case class == ebpf.ClassLDX && in.Src == ebpf.R10:
			return int(in.Off) >= off && int(in.Off) < off+slotSize, false
		case (class == ebpf.ClassST || class == ebpf.ClassSTX) && in.Dst == ebpf.R10 && in.Op.Mode() == ebpf.ModeMEM:
			return false, int(in.Off) == off && in.Op.Size() == ebpf.SizeDW
		}
		return false, false
	}
	r := bit(ebpf.Register(loc))
	uses, defs := w.c.usesDefs(in)
	switch {
	case in.Op == ebpf.OpCall || in.Op == opCallX:
		// How many arguments a function takes is not known here.
		if in.Src != ebpf.CallHelper {
			uses = 0
		} else if _, ok := w.c.helper(in.Imm); !ok {
			uses = 0
		}
	case in.Op == ebpf.OpExit && w.g.sub[pc] != 0:
		// A function may return nothing.
		uses = 0
	}
	return uses&r != 0, defs&r != 0
}

// enterLoops keeps the loops that the path is in, and gives the counters of a
// loop their ranges: when the path enters it, and again when it takes the back
// edge.
func (w *walker) enterLoops(st *verifierState, pc int) {
	f := st.cur()
	for len(f.Loops) > 0 && !f.Loops[len(f.Loops)-1].loop.body[pc] {
		f.Loops = f.Loops[:len(f.Loops)-1]
	}
	l := w.counted.loops[pc]
	if l == nil {
		return
	}
	if n := len(f.Loops); n > 0 && f.Loops[n-1].loop == l {
		if e := f.Loops[n-1]; e.count != 0 {
			for _, c := range e.linear {
				w.widenCounter(f, c, e.count)
			}
		}
		return
	}
	e := &loopEntry{loop: l}
	w.widenLoop(st, e)
	f.Loops = append(slices.Clip(f.Loops), e)
}

// innerLoop is the entry of the innermost loop that st runs, of the deepest
// frame that is in one, or nil.
func innerLoop(st *verifierState) *loopEntry {
	for i := st.Cur; i >= 0; i-- {
		if loops := st.Frames[i].Loops; len(loops) > 0 {
			return loops[len(loops)-1]
		}
	}
	return nil
}

// sameLoops reports whether the two states are in the same loops with the same
// bounds, so that what was explored from one stands for the other.
func sameLoops(a, b *verifierState) bool {
	return slices.EqualFunc(a.Frames, b.Frames, func(x, y *funcState) bool {
		return slices.EqualFunc(x.Loops, y.Loops, func(e, f *loopEntry) bool { return e.loop == f.loop && e.count == f.count })
	})
}

// inCountedLoop reports whether a frame of st runs a loop that has ranges.
func inCountedLoop(st *verifierState) bool {
	for _, f := range st.Frames[:st.Cur+1] {
		for _, e := range f.Loops {
			if e.count != 0 {
				return true
			}
		}
	}
	return false
}

// inLoop reports whether a frame of st is in a loop.
func inLoop(st *verifierState) bool {
	return slices.ContainsFunc(st.Frames[:st.Cur+1], func(f *funcState) bool { return len(f.Loops) > 0 })
}

// location returns the value of loc in f: a register, or a spilled or zeroed
// stack slot.
func location(f *funcState, loc int) (regState, bool) {
	if loc < numCounted {
		r := f.Regs[loc]
		return r, r.Type != NotInit
	}
	slot := loc - numCounted
	if slot >= len(f.Stack.spills) {
		return regState{}, false
	}
	if r := f.Stack.spills[slot]; r != nil {
		return *r, f.Stack.sizes[slot] == slotSize
	}
	for i := slot * slotSize; i < (slot+1)*slotSize; i++ {
		if f.Stack.kinds[i] != byteZero {
			return regState{}, false
		}
	}
	return constScalar(0), true
}

// setLocation stores r in loc of f.
func setLocation(f *funcState, loc int, r regState) {
	if loc < numCounted {
		f.Regs[loc] = r
		return
	}
	slot := loc - numCounted
	for i := slot * slotSize; i < (slot+1)*slotSize; i++ {
		f.Stack.kinds[i] = byteSpill
	}
	f.Stack.spills[slot] = &r
	f.Stack.sizes[slot] = slotSize
}

// unboundScalar reports whether r is a number that nothing is known about,
// which is its own range.
func unboundScalar(r *regState) bool {
	return r.Type == Scalar && r.ID == 0 && r.Var == scalar.Unknown()
}

// widensType reports whether the kernel gives a value of the type a range.
func widensType(t ValueType) bool {
	switch t {
	case Scalar, PtrToMapValue, PtrToMapKey, PtrToStack, PtrToPacket, PtrToPacketMeta, PtrToMem, PtrToBTFID:
		return true
	}
	return false
}

// constValue is the value of a number, or the offset of a pointer, that is
// known.
func constValue(r *regState) (uint64, bool) {
	v, ok := r.Var.IsConst()
	if !ok || r.Var.Var.Mask != 0 {
		return 0, false
	}
	if r.Type == Scalar {
		return v, true
	}
	return v + uint64(int64(r.Off)), true
}

// iterations is the bound that the latch puts on the number of times the
// header runs, when the path enters the loop with the frame f.
func (la *latch) iterations(f *funcState) (uint64, bool) {
	entry := func(v leaf) (regState, uint64, bool) {
		if v.base < 0 {
			return constScalar(uint64(v.off)), uint64(v.off), true
		}
		r, ok := location(f, v.base)
		if !ok {
			return r, 0, false
		}
		c, ok := constValue(&r)
		return r, c + uint64(v.off), ok
	}
	lr, initial, ok := entry(la.lhs)
	if !ok {
		return 0, false
	}
	var rr regState
	var bound uint64
	if la.hasImm {
		rr, bound = constScalar(uint64(la.imm)), uint64(la.imm)
	} else if rr, bound, ok = entry(la.rhs); !ok {
		return 0, false
	}
	// A pointer compares with a pointer of the same kind, at full width.
	if (lr.Type == Scalar) != (rr.Type == Scalar) || lr.Type != Scalar && (la.is32 || la.low32 || lr.Type != rr.Type || lr.Map != rr.Map) {
		return 0, false
	}
	step := uint64(la.slope)
	signed := la.op == ebpf.JumpSLT || la.op == ebpf.JumpSLE || la.op == ebpf.JumpSGT || la.op == ebpf.JumpSGE
	switch {
	case la.is32 && signed:
		initial, bound, step = uint64(int64(int32(initial))), uint64(int64(int32(bound))), uint64(int64(int32(step))) //nolint:gosec // as a signed word
	case la.is32 || la.low32:
		initial, bound, step = uint64(uint32(initial)), uint64(uint32(bound)), uint64(int64(int32(step))) //nolint:gosec // as a word
	}
	n, ok := takenBackEdges(la.op, initial, step, bound)
	if !ok || n >= math.MaxUint32-2 {
		return 0, false
	}
	return n + 1, true
}

// takenBackEdges counts the iterations k from 0 for which the counter
// initial+k*step still satisfies op against bound. It reports false when the
// loop does not start, runs away from the bound or, for "!=", steps over it.
func takenBackEdges(op ebpf.JumpOp, initial, step, bound uint64) (uint64, bool) {
	s := int64(step)
	if s == 0 {
		return 0, false
	}
	up := s > 0
	var holds bool
	switch op {
	case ebpf.JumpLT:
		holds = up && initial < bound
	case ebpf.JumpLE:
		holds = up && initial <= bound
	case ebpf.JumpGT:
		holds = !up && initial > bound
	case ebpf.JumpGE:
		holds = !up && initial >= bound
	case ebpf.JumpSLT:
		holds = up && int64(initial) < int64(bound)
	case ebpf.JumpSLE:
		holds = up && int64(initial) <= int64(bound)
	case ebpf.JumpSGT:
		holds = !up && int64(initial) > int64(bound)
	case ebpf.JumpSGE:
		holds = !up && int64(initial) >= int64(bound)
	case ebpf.JumpNE:
		diff := bound - initial
		if !up {
			diff, step = -diff, -step
		}
		if diff == 0 || diff%step != 0 {
			return 0, false
		}
		return diff / step, true
	}
	if !holds {
		return 0, false
	}
	diff, size := bound-initial, step
	if !up {
		diff, size = initial-bound, -step
	}
	switch op {
	case ebpf.JumpLT, ebpf.JumpGT, ebpf.JumpSLT, ebpf.JumpSGT:
		return (diff-1)/size + 1, true
	}
	return diff/size + 1, true
}

// widenLoop gives the values of the frame the ranges they have over the
// iterations of the loop of e, when the loop is one that the kernel may give
// ranges.
func (w *walker) widenLoop(st *verifierState, e *loopEntry) {
	f := st.cur()
	l := e.loop
	var count uint64
	for i := range l.latches {
		if n, ok := l.latches[i].iterations(f); ok {
			count = max(count, n)
		}
	}
	if count == 0 {
		return
	}
	type union struct {
		loc int
		r   regState
	}
	var linear []counter
	var unions []union
	for loc := range l.back {
		r, ok := location(f, loc)
		read, v := l.read[loc], l.back[loc]
		step, single := v.single()
		// A register that holds nothing yet is one that the kernel
		// cannot give a range.
		if !ok && loc < numCounted && read && (!single || step != leaf{base: loc}) {
			return
		}
		if !ok || unboundScalar(&r) {
			continue
		}
		switch {
		case single && step == leaf{base: loc}:
		case single && step.base == loc && step.off != 0 && step.off <= slopeLimit && step.off >= -slopeLimit-1:
			if !widensType(r.Type) || step.low32 && r.Type != Scalar {
				if read {
					return
				}
				continue
			}
			linear = append(linear, counter{loc: loc, slope: step.off, low32: step.low32, entry: r})
		default:
			u, ok := w.unionOf(f, l, loc, r)
			if !ok {
				if read {
					return
				}
				continue
			}
			unions = append(unions, union{loc, u})
		}
	}
	e.count = uint32(count) //nolint:gosec // bounded by iterations
	e.linear = linear
	for _, u := range unions {
		setLocation(f, u.loc, u.r)
	}
	for _, c := range linear {
		w.widenCounter(f, c, e.count)
	}
}

// unionOf is the union of the entry value r of loc and the values that the
// back edge sets it to: numbers, and values that the loop leaves alone.
func (w *walker) unionOf(f *funcState, l *countedLoop, loc int, r regState) (regState, bool) {
	v := l.back[loc]
	if v.other || len(v.leaves) == 0 || !widensType(r.Type) {
		return r, false
	}
	out := r
	for _, x := range v.leaves {
		var s regState
		switch {
		case x.low32:
			return r, false
		case x.base < 0:
			s = constScalar(uint64(x.off))
		case x.off != 0:
			return r, false
		default:
			if x.base != loc {
				if b, ok := l.back[x.base].single(); !ok || b != (leaf{base: x.base}) {
					return r, false
				}
			}
			var ok bool
			if s, ok = location(f, x.base); !ok {
				return r, false
			}
		}
		if s.Type != out.Type || s.Map != out.Map {
			return r, false
		}
		if s.Type != Scalar && s.Off != out.Off {
			return r, false
		}
		out.Var = out.Var.Join(s.Var)
	}
	return w.ranged(out), true
}

// ranged cuts what tied a value that got a range to others: the ID of a
// number, and for a packet pointer its ID and the bytes that a comparison with
// pkt_end proved, which the kernel cuts by no more than all of them.
func (w *walker) ranged(r regState) regState {
	r.Link, r.Cut = 0, false
	switch r.Type {
	case Scalar:
		r.ID = 0
	case PtrToPacket, PtrToPacketMeta:
		r.ID, r.Range, r.PktRange = w.newID(), 0, 0
	}
	return r
}

// widenCounter gives the counter c the values it has over count iterations.
func (w *walker) widenCounter(f *funcState, c counter, count uint32) {
	cur, ok := location(f, c.loc)
	if !ok || cur.Type != c.entry.Type {
		return
	}
	r := c.entry
	r.Var = counterRange(c.entry.Var, c.slope, count, c.low32)
	r = w.ranged(r)
	if r.Type == Scalar {
		r.Off = 0
	}
	setLocation(f, c.loc, r)
}

// counterRange is the range of a counter that starts in v and changes by slope
// count-1 times.
func counterRange(v scalar.Scalar, slope int64, count uint32, low32 bool) scalar.Scalar {
	total, ok := mulOK(slope, int64(count)-1)
	lo, hi := v.SMin, v.SMax
	if ok {
		if total > 0 {
			ok = hi <= math.MaxInt64-total
			hi += total
		} else {
			ok = lo >= math.MinInt64-total
			lo += total
		}
	}
	// The low bits that the step leaves alone stay known.
	k := min(bits.TrailingZeros64(uint64(slope)), bits.TrailingZeros64(v.Var.Mask))
	low := uint64(1)<<k - 1
	out := scalar.Unknown()
	out.Var = scalar.Tnum{Value: v.Var.Value & low, Mask: ^low}
	if ok {
		out.SMin, out.SMax = lo, hi
		if lo >= 0 {
			out.UMin, out.UMax = uint64(lo), uint64(hi)
		}
	}
	if low32 {
		if ok && lo >= 0 && hi <= math.MaxUint32 {
			out.UMin, out.UMax = uint64(lo), uint64(hi)
		} else {
			out = scalar.Unknown()
			out.Var = scalar.Tnum{Mask: math.MaxUint32}
			out.SMin, out.SMax, out.UMin, out.UMax = 0, math.MaxUint32, 0, math.MaxUint32
		}
		return out.Join(v)
	}
	return out.Join(out)
}

func mulOK(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	p := a * b
	return p, p/b == a
}
