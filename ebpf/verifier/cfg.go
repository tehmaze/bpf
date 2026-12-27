package verifier

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/internal/fields"
)

// regMask is a set of registers, bit n for Rn.
type regMask uint16

const (
	// callerSaved is R0 to R5, which a call clobbers.
	callerSaved regMask = 0x3f

	// calleeSaved is R6 to R9, which a call preserves.
	calleeSaved regMask = 0x3c0
)

func bit(r ebpf.Register) regMask { return 1 << r }

// graph is the control flow graph of a program in raw slots.
type graph struct {
	// at holds the instruction that starts at each slot, nil on the second
	// slot of an LD_IMM64.
	at []*ebpf.Instruction

	// n is the number of slots.
	n int

	// starts are the first slots of the subprograms, in order; starts[0]
	// is 0, the main program.
	starts []int

	// sub gives the subprogram that each slot belongs to.
	sub []int

	// prune marks the slots where the walk stores and compares states.
	prune []bool

	// liveIn is the set of registers that may still be read, before each
	// slot, from the slot to the end of its subprogram.
	liveIn []regMask

	// tailCalls marks the subprograms that make a tail call, themselves or
	// through a subprogram they call.
	tailCalls []bool

	// leaves marks the subprograms whose own code makes a tail call or
	// uses LD_ABS or LD_IND, any of which can leave the subprogram before
	// it sets a result.
	leaves []leaveKind

	// changesPkt marks the subprograms that may change packet data,
	// themselves or through a subprogram they call: they call a helper of
	// changesPacket or make a tail call, whose target may change it.
	changesPkt []bool

	// legacyLoads marks the subprograms that use LD_ABS or LD_IND,
	// themselves or through a subprogram they call.
	legacyLoads []bool

	// refs are the subprograms that the code of each subprogram names, by a
	// call or by a load of their address, whether or not a path reaches it.
	refs [][]funcRef

	// jumpTables holds, for each gotox by slot, the indexes of the jump
	// table maps that its subprogram loads, and jumpEdges the slots those
	// tables lead to, sorted and without duplicates.
	jumpTables map[int][]int
	jumpEdges  map[int][]int
}

// funcRef is a subprogram that an instruction names.
type funcRef struct {
	sub int
	pc  int

	// load is set when the instruction loads the address of the subprogram,
	// and clear when it calls it.
	load bool
}

// addRef records that the instruction at slot pc names the subprogram that
// starts at slot target.
func (g *graph) addRef(pc, target int, load bool) {
	from, to := g.sub[pc], g.sub[target]
	for _, r := range g.refs[from] {
		if r.sub == to && r.load == load {
			return
		}
	}
	g.refs[from] = append(g.refs[from], funcRef{sub: to, pc: pc, load: load})
}

// markCalls fills g.tailCalls, g.changesPkt, g.legacyLoads and g.refs.
func (g *graph) markCalls() {
	g.tailCalls = make([]bool, len(g.starts))
	g.leaves = make([]leaveKind, len(g.starts))
	g.changesPkt = make([]bool, len(g.starts))
	g.legacyLoads = make([]bool, len(g.starts))
	g.refs = make([][]funcRef, len(g.starts))
	var edges [][2]int
	for pc, in := range g.at {
		switch {
		case in == nil:
		case in.Op == ebpf.OpCall && in.Src == ebpf.CallHelper && in.Imm == helperTailCall:
			g.tailCalls[g.sub[pc]] = true
			g.leaves[g.sub[pc]] |= leaveTailCall
			g.changesPkt[g.sub[pc]] = true
		case in.Op == ebpf.OpCall && in.Src == ebpf.CallHelper:
			if name, ok := ebpf.HelperName(in.Imm); ok && changesPacket[name] {
				g.changesPkt[g.sub[pc]] = true
			}
		case in.Op.Class() == ebpf.ClassLD && in.Op != ebpf.OpLdImm64:
			g.legacyLoads[g.sub[pc]] = true
			g.leaves[g.sub[pc]] |= leaveLegacyLoad
		case isPseudoCall(in):
			if t := pc + 1 + int(in.Imm); t >= 0 && t < g.n {
				edges = append(edges, [2]int{g.sub[pc], g.sub[t]})
				g.addRef(pc, t, false)
			}
		case isFuncLoad(in):
			if t := pc + 1 + int(in.Imm); t >= 0 && t < g.n {
				g.addRef(pc, t, true)
			}
		}
	}
	for _, marks := range [][]bool{g.tailCalls, g.changesPkt, g.legacyLoads} {
		for changed := true; changed; {
			changed = false
			for _, e := range edges {
				if marks[e[1]] && !marks[e[0]] {
					marks[e[0]], changed = true, true
				}
			}
		}
	}
}

// leaveKind is a set of the ways to leave a subprogram without EXIT.
type leaveKind uint8

const (
	leaveTailCall leaveKind = 1 << iota
	leaveLegacyLoad
)

// helperTailCall is the ID of bpf_tail_call.
const helperTailCall = 12

// helperSet is the helper table that the structural check runs with: every
// helper that the kernel has ever had, so that an ID is only unknown when no
// kernel knows it.
var helperSet = sync.OnceValue(func() *ebpf.HelperSet {
	hs := ebpf.NewHelperSet()
	for id := int32(1); id < 400; id++ {
		if _, ok := ebpf.HelperName(id); ok {
			hs.Register(id, func(*ebpf.Call) (uint64, error) { return 0, nil })
		}
	}
	return hs
})

// structure runs the structural checks of package ebpf on p, with the
// instructions that the later walk models in place of the ones the checks
// reject.
//
// The kernel rejects a malformed ALU, load or store instruction (a write to
// r10, say) only when the walk reaches it, so a program that keeps one in
// code that no path can reach loads. structure replaces each such
// instruction by a harmless one of the same size and returns the errors by
// slot, for the walk to raise when it gets there.
func structure(p *Program, c *config) (map[int]*Error, error) {
	if err := checkMapCompat(p, c); err != nil {
		return nil, err
	}
	insns := slices.Clone(p.Instructions)
	for i, in := range insns {
		switch {
		case in.Op == ebpf.OpLdImm64 && in.Src != 0 && in.Src != ebpf.PseudoFunc:
			insns[i] = ebpf.LdImm64(in.Dst, 0)
		case in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc:
			insns[i] = ebpf.Mov64Imm(ebpf.R0, 0)
		}
	}
	opts := []ebpf.Option{ebpf.WithHelpers(helperSet())}
	if c.features != nil {
		opts = append(opts, ebpf.WithFeatures(c.features))
	}
	deferred := map[int]*Error{}
	slot := 0
	// unmodelled is the first instruction of a form that Linux 7.4 added
	// and the walk has no rules for, -1 for none.
	unmodelled := -1
	for i, in := range p.Instructions {
		if err := unknownOpcode(in, opts); err != nil {
			err.Insn = slot
			return nil, err
		}
		used := fields.Used(uint8(in.Op), uint8(in.Dst), uint8(in.Src), in.Off, in.Imm)
		msg := fields.Message(uint8(in.Op))
		if c.since(7, 4) && newForm(in) {
			// The source register selects the form of an exit and of a
			// may_goto, and a callx has its own message.
			used &^= fields.Src
			if in.Op == opCallX {
				used = fields.Used(uint8(in.Op), 0, uint8(in.Src), in.Off, in.Imm)
				msg = "BPF_CALL|BPF_X uses reserved fields"
			}
			if unmodelled < 0 {
				unmodelled = slot
			}
		}
		if used != 0 {
			e := &Error{Insn: slot, Kind: KindStructure, Msg: msg}
			if c.checksUnreached(in.Op) {
				return nil, e
			}
			deferred[slot] = e
			insns[i] = clearReserved(insns[i])
		}
		slot += in.Slots()
	}
	if unmodelled >= 0 {
		// Put instructions of the older forms in their place, so that the
		// structural checks still run.
		for i, in := range insns {
			switch {
			case in.Op == opCallX:
				insns[i] = ebpf.Mov64Imm(ebpf.R0, 0)
			case newForm(in):
				insns[i].Src = 0
			}
		}
	}
	slot = 0
	for i, in := range insns {
		if in.Op == ebpf.OpGotox {
			// The structural check of package ebpf follows jump tables
			// loosely; the walk models them. What remains for it to
			// check is the encoding and the release, which a program of
			// the gotox and an exit shows.
			if err := ebpf.Validate([]ebpf.Instruction{in, ebpf.Exit()}, opts...); err != nil && !strings.Contains(err.Error(), "does not hold a jump table entry") {
				e := &Error{Insn: slot, Kind: KindStructure, Msg: err.Error()}
				var ie *bpf.InstructionError
				if errors.As(err, &ie) {
					e.Msg = ie.Err.Error()
				}
				switch {
				case errors.Is(err, ebpf.ErrUnsupportedByKernel):
					e.Kind = KindUnsupported
				case strings.Contains(e.Msg, "gotox encoding"):
					e.Msg = "BPF_JA|BPF_X uses reserved fields"
				}
				return nil, e
			}
			insns[i] = ebpf.Exit()
		}
		slot += in.Slots()
	}
	for {
		err := ebpf.Validate(insns, opts...)
		if err == nil {
			if unmodelled >= 0 {
				return nil, notImpl("callx or unwinding at instruction %d", unmodelled)
			}
			return deferred, nil
		}
		e := &Error{Insn: -1, Kind: KindStructure, Msg: err.Error()}
		var ie *bpf.InstructionError
		if errors.As(err, &ie) {
			e.Insn = ie.PC
			e.Msg = ie.Err.Error()
		}
		var call *ebpf.Instruction
		idx := -1
		if e.Insn >= 0 {
			slot := 0
			for i := range p.Instructions {
				if slot == e.Insn {
					call, idx = &p.Instructions[i], i
					break
				}
				slot += p.Instructions[i].Slots()
			}
		}
		isHelper := call != nil && call.Op == ebpf.OpCall && call.Src == ebpf.CallHelper
		// The kernel looks a helper up only when the walk reaches the
		// call, so a call of one it lacks may sit on a path it never
		// takes.
		missingHelper := isHelper && (errors.Is(err, ebpf.ErrUnsupportedByKernel) || errors.Is(err, bpf.ErrUnknownHelper))
		if missingHelper {
			e.Kind = KindHelper
			if errors.Is(err, ebpf.ErrUnsupportedByKernel) {
				e.Kind = KindUnsupported
			}
			e.Msg = fmt.Sprintf("invalid func %s", helperLabel(call.Imm))
		}
		if idx >= 0 && (missingHelper || errors.Is(err, bpf.ErrInvalidInstruction) && !errors.Is(err, ebpf.ErrUnsupportedByKernel) && walkTimeCheck(call)) {
			deferred[e.Insn] = e
			if call.Slots() == 2 {
				insns[idx] = ebpf.LdImm64(ebpf.R0, 0)
			} else {
				insns[idx] = ebpf.Mov64Imm(ebpf.R0, 0)
			}
			continue
		}
		switch {
		case errors.Is(err, ebpf.ErrUnsupportedByKernel):
			e.Kind = KindUnsupported
			if isHelper {
				e.Msg = fmt.Sprintf("invalid func %s", helperLabel(call.Imm))
			}
		case errors.Is(err, bpf.ErrUnknownHelper):
			e.Kind = KindHelper
			if isHelper {
				e.Msg = fmt.Sprintf("invalid func %s", helperLabel(call.Imm))
			}
		}
		return nil, e
	}
}

// opCallX is the call through a register.
const opCallX = ebpf.OpCall | ebpf.Opcode(ebpf.SourceX)

// newForm reports whether in is one of the forms Linux 7.4 added: callx, an
// exit that unwinds (BPF_UNWIND_EXIT) or the may_goto that takes its branch
// after such an exit (BPF_UNWIND_GOTO), both told by a source register of 1.
func newForm(in ebpf.Instruction) bool {
	switch in.Op {
	case opCallX:
		return true
	case ebpf.OpExit, ebpf.OpMayGoto:
		return in.Src == 1
	}
	return false
}

// unknownOpcode returns the error for an instruction whose opcode the target
// kernel does not know. The kernel looks at the opcode of every instruction
// before the walk, so it does not matter whether a path reaches this one.
func unknownOpcode(in ebpf.Instruction, opts []ebpf.Option) *Error {
	switch in.Op.Class() {
	case ebpf.ClassLDX:
		if in.Op.Mode() != ebpf.ModeMEMSX {
			return nil
		}
	case ebpf.ClassALU64:
		if in.Op.ALUOp() != ebpf.ALUEnd {
			return nil
		}
	case ebpf.ClassJMP:
		if in.Op != ebpf.OpMayGoto {
			return nil
		}
	case ebpf.ClassJMP32:
		if in.Op.JumpOp() == ebpf.JumpA {
			in.Imm = 0
		}
	default:
		return nil
	}
	if in.Op.Class() != ebpf.ClassALU64 {
		in.Off = 0
	}
	err := ebpf.Validate([]ebpf.Instruction{clearReserved(in), ebpf.Exit()}, opts...)
	if !errors.Is(err, ebpf.ErrUnsupportedByKernel) {
		return nil
	}
	e := &Error{Kind: KindUnsupported, Msg: err.Error()}
	var ie *bpf.InstructionError
	if errors.As(err, &ie) {
		e.Msg = ie.Err.Error()
	}
	return e
}

// checksUnreached reports whether the target kernel looks at the reserved
// fields of an instruction with opcode op before the walk, and so refuses one
// that no path reaches. Linux 7.1 and later do so for every instruction, the
// older ones for loads, and Linux 5.11 and older for stores of a register too.
func (c *config) checksUnreached(op ebpf.Opcode) bool {
	return c.since(7, 1) || op.Class() == ebpf.ClassLDX || op.Class() == ebpf.ClassSTX && !c.since(5, 12)
}

// clearReserved returns in with zero in its reserved fields.
func clearReserved(in ebpf.Instruction) ebpf.Instruction {
	set := fields.Reserved(uint8(in.Op), uint8(in.Src), in.Off)
	if set&fields.Dst != 0 {
		in.Dst = 0
	}
	if set&fields.Src != 0 {
		in.Src = 0
	}
	if set&fields.Off != 0 {
		in.Off = 0
	}
	if set&fields.Imm != 0 {
		in.Imm = 0
	}
	return in
}

// walkTimeCheck reports whether the kernel checks the operands of in when
// the walk reaches it: every instruction that is not a jump or a call.
func walkTimeCheck(in *ebpf.Instruction) bool {
	switch in.Op.Class() {
	case ebpf.ClassALU, ebpf.ClassALU64, ebpf.ClassLD, ebpf.ClassLDX, ebpf.ClassST, ebpf.ClassSTX:
		return !isFuncLoad(in)
	}
	return false
}

// helperLabel is the kernel's "name#id" for a helper.
func helperLabel(id int32) string {
	if name, ok := ebpf.HelperName(id); ok {
		return fmt.Sprintf("%s#%d", name, id)
	}
	return fmt.Sprintf("unknown#%d", id)
}

// isCondJump reports whether in is a conditional jump with two successors.
func isCondJump(in *ebpf.Instruction) bool {
	switch in.Op.Class() {
	case ebpf.ClassJMP:
		switch in.Op.JumpOp() {
		case ebpf.JumpA, ebpf.JumpCALL, ebpf.JumpEXIT:
			return false
		}
		return true
	case ebpf.ClassJMP32:
		return in.Op.JumpOp() != ebpf.JumpA
	}
	return false
}

// jumpTarget returns the target slot of a jump or gotol at slot pc.
func jumpTarget(in *ebpf.Instruction, pc int) (int, bool) {
	switch in.Op.Class() {
	case ebpf.ClassJMP:
		switch in.Op.JumpOp() {
		case ebpf.JumpCALL, ebpf.JumpEXIT:
			return 0, false
		}
		if in.Op.Source() == ebpf.SourceX && in.Op.JumpOp() == ebpf.JumpA {
			return 0, false // gotox
		}
		return pc + 1 + int(in.Off), true
	case ebpf.ClassJMP32:
		if in.Op.JumpOp() == ebpf.JumpA {
			return pc + 1 + int(in.Imm), true
		}
		return pc + 1 + int(in.Off), true
	}
	return 0, false
}

// isPseudoCall reports whether in is a bpf-to-bpf call.
func isPseudoCall(in *ebpf.Instruction) bool {
	return in.Op == ebpf.OpCall && in.Src == ebpf.CallPseudo
}

// isFuncLoad reports whether in loads the address of a subprogram.
func isFuncLoad(in *ebpf.Instruction) bool {
	return in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoFunc
}

// edges returns the successors of the instruction at pc. With calls, a
// bpf-to-bpf call also leads to its callee; without, the callee is left
// out, which is what the liveness of one subprogram needs.
func (g *graph) edges(pc int, calls bool) []int {
	in := g.at[pc]
	next := pc + in.Slots()
	switch {
	case in.Op == ebpf.OpExit:
		return nil
	case in.Op == ebpf.OpGotox:
		return g.jumpEdges[pc]
	case isPseudoCall(in):
		if calls {
			return []int{next, pc + 1 + int(in.Imm)}
		}
		return []int{next}
	}
	if t, ok := jumpTarget(in, pc); ok {
		if in.Op.JumpOp() == ebpf.JumpA {
			return []int{t}
		}
		return []int{next, t}
	}
	return []int{next}
}

// buildGraph checks the control flow of p and returns its graph. It rejects
// jumps between subprograms, a subprogram that can run into the next one,
// code that nothing reaches and, for a kernel that has no bounded loops,
// every back-edge.
func buildGraph(p *Program, c *config, lim limits) (*graph, error) {
	g := &graph{}
	for i := range p.Instructions {
		in := &p.Instructions[i]
		g.at = append(g.at, in)
		if in.Slots() == 2 {
			g.at = append(g.at, nil)
		}
	}
	g.n = len(g.at)
	starts := map[int]bool{0: true}
	var roots []int
	for pc, in := range g.at {
		switch {
		case in == nil:
		case isPseudoCall(in):
			starts[pc+1+int(in.Imm)] = true
		case isFuncLoad(in):
			t := pc + 1 + int(in.Imm)
			starts[t] = true
			roots = append(roots, t)
		}
	}
	for s := range starts {
		g.starts = append(g.starts, s)
	}
	sort.Ints(g.starts)
	if len(g.starts) > lim.subprogs {
		return nil, &Error{Insn: -1, Msg: fmt.Sprintf("too many subprograms %d", len(g.starts)), Kind: KindLimit}
	}
	g.sub = make([]int, g.n)
	for i, s := range g.starts {
		end := g.n
		if i+1 < len(g.starts) {
			end = g.starts[i+1]
		}
		for pc := s; pc < end; pc++ {
			g.sub[pc] = i
		}
	}
	// Each subprogram ends in an exit or a jump, and jumps stay inside it.
	for i, s := range g.starts {
		end := g.n
		if i+1 < len(g.starts) {
			end = g.starts[i+1]
		}
		last := s
		for pc := s; pc < end; pc++ {
			if g.at[pc] == nil {
				continue
			}
			last = pc
			if g.at[pc].Op == ebpf.OpGotox && c.since(6, 19) && !c.since(7, 3) {
				// Linux 6.19 to 7.2 give gotox the edge to the next
				// instruction as well, which must stay in the subprogram.
				if t := pc + 1; t >= end {
					return nil, &Error{Insn: pc, Msg: fmt.Sprintf("jump out of range from insn %d to %d", pc, t), Kind: KindStructure}
				}
			}
			if t, ok := jumpTarget(g.at[pc], pc); ok && g.sub[t] != i {
				return nil, &Error{Insn: pc, Msg: fmt.Sprintf("jump out of range from insn %d to %d", pc, t), Kind: KindStructure}
			}
		}
		in := g.at[last]
		if in.Op != ebpf.OpExit && in.Op != ebpf.OpJA && in.Op != ebpf.OpGotol && in.Op != ebpf.OpGotox {
			return nil, &Error{Insn: last, Msg: "last insn is not an exit or jmp", Kind: KindStructure}
		}
	}
	if err := g.collectJumpTables(p); err != nil {
		return nil, err
	}
	if err := g.walkEdges(c, roots); err != nil {
		return nil, err
	}
	g.markPrune()
	g.computeLiveness(c)
	g.markCalls()
	return g, nil
}

// walkEdges searches the graph depth first from the main program and from
// each function address, rejects unreachable code and, when the kernel has
// no bounded loops, back-edges.
func (g *graph) walkEdges(c *config, roots []int) error {
	const (
		white = iota
		grey
		black
	)
	color := make([]uint8, g.n)
	loops := c.boundedLoops()
	type frame struct {
		pc    int
		edges []int
		next  int
	}
	for _, root := range append([]int{0}, roots...) {
		if color[root] != white {
			continue
		}
		color[root] = grey
		stack := []frame{{pc: root, edges: g.edges(root, true)}}
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			if f.next == len(f.edges) {
				color[f.pc] = black
				stack = stack[:len(stack)-1]
				continue
			}
			t := f.edges[f.next]
			f.next++
			if t < 0 || t >= g.n || g.at[t] == nil {
				continue
			}
			switch color[t] {
			case grey:
				in := g.at[f.pc]
				switch {
				case in.Op == ebpf.OpGotox:
					return notImpl("loop closed by an indirect jump")
				case loops && (c.anyBackEdge() || isJumpEdge(in, f.pc, t)):
				case loops && isCondJump(in):
					// The edge to the next instruction of a conditional
					// jump may be a back-edge too.
				default:
					return &Error{Insn: f.pc, Msg: fmt.Sprintf("back-edge from insn %d to %d", f.pc, t), Kind: KindLoop}
				}
			case white:
				color[t] = grey
				stack = append(stack, frame{pc: t, edges: g.edges(t, true)})
			}
		}
	}
	for pc, in := range g.at {
		if in != nil && color[pc] == white {
			if len(g.jumpEdges) > 0 {
				// Linux 6.19 to 7.2 count the instruction after a gotox
				// as reached, and what Linux 7.3 says about it is not
				// recorded.
				return notImpl("code that no jump table entry or jump reaches, in a program with gotox")
			}
			return &Error{Insn: pc, Msg: fmt.Sprintf("unreachable insn %d", pc), Kind: KindStructure}
		}
	}
	return nil
}

// isJumpEdge reports whether the edge from pc to t is the target edge of a
// jump, as against the edge to the next instruction.
func isJumpEdge(in *ebpf.Instruction, pc, t int) bool {
	if in == nil {
		return false
	}
	target, ok := jumpTarget(in, pc)
	return ok && target == t
}

// markPrune marks the jump targets, the instructions after a conditional
// jump or a call, and the subprogram entries.
func (g *graph) markPrune() {
	g.prune = make([]bool, g.n)
	for _, s := range g.starts {
		g.prune[s] = true
	}
	for pc, in := range g.at {
		if in == nil {
			continue
		}
		next := pc + in.Slots()
		if t, ok := jumpTarget(in, pc); ok && t < g.n {
			g.prune[t] = true
			if isCondJump(in) && next < g.n {
				g.prune[next] = true
			}
		}
		if in.Op == ebpf.OpCall && next < g.n {
			g.prune[next] = true
		}
		if in.Op == ebpf.OpGotox {
			for _, t := range g.jumpEdges[pc] {
				g.prune[t] = true
			}
		}
		if in.Op == ebpf.OpMayGoto || isCallbackSite(in) || in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc {
			g.prune[pc] = true
		}
	}
}

// computeLiveness finds, for every slot, the registers that some path from
// it to the end of its subprogram reads before writing.
func (g *graph) computeLiveness(c *config) {
	g.liveIn = make([]regMask, g.n)
	use := make([]regMask, g.n)
	def := make([]regMask, g.n)
	for pc, in := range g.at {
		if in != nil {
			use[pc], def[pc] = c.usesDefs(in)
		}
	}
	for changed := true; changed; {
		changed = false
		for pc := g.n - 1; pc >= 0; pc-- {
			in := g.at[pc]
			if in == nil {
				continue
			}
			var out regMask
			for _, t := range g.edges(pc, false) {
				if t >= 0 && t < g.n && g.at[t] != nil {
					out |= g.liveIn[t]
				}
			}
			live := use[pc] | out&^def[pc]
			if live != g.liveIn[pc] {
				g.liveIn[pc] = live
				changed = true
			}
		}
	}
}

// usesDefs returns the registers an instruction reads and the registers it
// overwrites. A read is counted when the instruction may read the register.
func (c *config) usesDefs(in *ebpf.Instruction) (use, def regMask) {
	switch in.Op.Class() {
	case ebpf.ClassLD:
		if in.Op == ebpf.OpLdImm64 {
			return 0, bit(in.Dst)
		}
		use = bit(ebpf.R6)
		if in.Op.Mode() == ebpf.ModeIND {
			use |= bit(in.Src)
		}
		return use, callerSaved
	case ebpf.ClassLDX:
		return bit(in.Src), bit(in.Dst)
	case ebpf.ClassST:
		return bit(in.Dst), 0
	case ebpf.ClassSTX:
		use = bit(in.Dst) | bit(in.Src)
		if in.Op.Mode() == ebpf.ModeATOMIC {
			switch op := ebpf.AtomicOp(in.Imm); {
			case op == ebpf.AtomicCmpXchg:
				use |= bit(ebpf.R0)
				def = bit(ebpf.R0)
			case op == ebpf.AtomicLoadAcq:
				return bit(in.Src), bit(in.Dst)
			case op == ebpf.AtomicStoreRel:
			case op&ebpf.AtomicFetch != 0:
				def = bit(in.Src)
			}
		}
		return use, def
	case ebpf.ClassALU, ebpf.ClassALU64:
		x := in.Op.Source() == ebpf.SourceX
		switch in.Op.ALUOp() {
		case ebpf.ALUMov:
			if x {
				use = bit(in.Src)
			}
			return use, bit(in.Dst)
		case ebpf.ALUNeg, ebpf.ALUEnd:
			return bit(in.Dst), bit(in.Dst)
		}
		use = bit(in.Dst)
		if x {
			use |= bit(in.Src)
		}
		return use, bit(in.Dst)
	}
	switch {
	case in.Op == ebpf.OpExit:
		return bit(ebpf.R0), 0
	case in.Op == ebpf.OpCall:
		use = bit(ebpf.R1) | bit(ebpf.R2) | bit(ebpf.R3) | bit(ebpf.R4) | bit(ebpf.R5)
		if in.Src == ebpf.CallHelper {
			if proto, ok := c.helper(in.Imm); ok {
				use = 0
				for i, a := range proto.Args {
					if a != ebpf.ArgNone {
						use |= bit(ebpf.Register(i + 1))
					}
				}
			}
		}
		return use, callerSaved
	case in.Op == ebpf.OpMayGoto:
		return 0, 0
	case in.Op == ebpf.OpGotox:
		return bit(in.Dst), 0
	case isCondJump(in):
		use = bit(in.Dst)
		if in.Op.Source() == ebpf.SourceX {
			use |= bit(in.Src)
		}
		return use, 0
	}
	return 0, 0
}

// lineFor returns the source line of slot, or nil.
func lineFor(lines []LineInfo, slot int) *LineInfo {
	i := sort.Search(len(lines), func(i int) bool { return lines[i].Insn > slot })
	if i == 0 {
		return nil
	}
	l := lines[i-1]
	return &l
}
