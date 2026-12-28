package verifier

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// errf builds a rejection. The instruction is filled in by the walk.
func errf(kind Kind, format string, args ...any) *Error {
	return &Error{Insn: -1, Msg: fmt.Sprintf(format, args...), Kind: kind}
}

// notImpl builds an error for something the verifier cannot judge yet.
func notImpl(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotImplemented, fmt.Sprintf(format, args...))
}

// annotate adds the source line to a rejection.
func (p *Program) annotate(err error) error {
	var e *Error
	if errors.As(err, &e) && e.Insn >= 0 && e.Line == nil {
		e.Line = lineFor(p.Lines, e.Insn)
	}
	return err
}

// stored is a state kept for pruning.
type stored struct {
	// st is the state, with the registers that no path from its
	// instruction reads cleared.
	st *verifierState

	// parent is the stored state that the path stored this one under.
	parent *stored

	// pc is the instruction the state is about to run.
	pc int

	// live counts the unfinished paths that descend from this state. Until
	// it drops to zero the state is still being explored and cannot prune.
	live int

	// open is set when a path from this state ended at a state that was still
	// being explored. What matters to this state is not known before all
	// paths from that one have ended, and those from its own open state.
	open *stored

	// hits counts the paths that ended because this state covers them.
	hits int

	// fp is the fingerprint of st: identical states have equal ones.
	fp uint64

	// regFP is the fingerprint of the registers of st: states whose
	// registers sameRegs matches have equal ones.
	regFP uint64
}

// pending returns the state that has to be explored to the end before it is
// known what matters to s, or nil when that is known.
func (s *stored) pending() *stored {
	p := s
	for p != nil && p.live == 0 {
		p = p.open
	}
	if s.live == 0 {
		s.open = p
	}
	return p
}

// waitFor records that a path from s ended at a state that needs open to be
// explored to the end. As open is still being explored, s descends from it. A
// state that waits for another already keeps that one: it lies on the way to
// open or above it, so it ends up waiting for open or ends later.
func (s *stored) waitFor(open *stored) {
	for ; s != nil && s != open; s = s.parent {
		if s.open != nil {
			s.open = s.open.pending()
		}
		if s.open == nil {
			s.open = open
		}
	}
}

// branch is a path that waits for its turn.
type branch struct {
	st *verifierState

	// anc is the stored state nearest to the path's start.
	anc *stored
}

// walker holds the state of one verification.
type walker struct {
	p   *Program
	c   *config
	g   *graph
	lim limits
	ctx ctxRules
	log io.Writer

	// trace is the attach target of a tracing or LSM program.
	trace *traceTarget

	processed int
	nextID    uint32
	scratch   []byte

	// ctxEnd is the end of the furthest access to a syscall program's
	// context on any path, Result.CtxSize.
	ctxEnd int

	// states are the stored states by instruction, nstates and nframes the
	// numbers of states and of call frames in them.
	states  [][]*stored
	nstates int
	nframes int

	// nextSweep is the number of processed instructions before which the
	// stored states are not swept again.
	nextSweep int

	// allStates counts every state stored so far, peakStates the most that
	// were stored at once.
	allStates  int
	peakStates int

	// compares counts the full comparisons of two states, the work that
	// grows with the number of stored states.
	compares int

	// deferred holds the rejections of instructions that the kernel
	// reports only when a path reaches them, by slot.
	deferred map[int]*Error

	// depth is the deepest stack use seen in each subprogram, and ran marks
	// the subprograms that a path ran.
	depth []int
	ran   []bool

	// funcLoads are the loads of the address of a subprogram that a path
	// reached, by slot.
	funcLoads []int

	// btfFuncs is what kernelHasFuncs found, nil before it looked.
	btfFuncs *bool

	// globals are the global functions by first slot, globalQueue the ones
	// still to walk, and root the one being walked, nil for the main
	// program.
	globals     map[int]*globalFunc
	globalQueue []*globalFunc
	root        *globalFunc

	// timers are the timer callbacks that were set, of which the first
	// timersDone have had their walk, and timerSets is how often one was
	// set. inTimer is true during the walk of a callback, and timerCost is
	// the number of instructions of those walks.
	timers     []timerCallback
	timersDone int
	timerSets  int
	timerCost  int
	inTimer    bool

	// nestedLoops is set when loops may lie in one another: a callback that
	// calls bpf_loop, or bpf_loop in a program with may_goto. Which values the
	// kernel then keeps from one iteration to the next depends on the order of
	// its walk, which this walk does not follow closely enough. So it keeps
	// none that changed, and leaves open a program that fails after that.
	nestedLoops bool

	// spawn is the path into a callback that the last helper call
	// started, callbacks the number of those paths.
	spawn     *verifierState
	callbacks int

	// condVisits counts the visits of each conditional jump, mapCutVisits
	// those where a null check of a map pointer took one branch only, and
	// mapCuts the branch it left out.
	condVisits   map[int]int
	mapCutVisits map[int]int
	mapCuts      map[int]int

	// more are the paths that the last instruction started besides the one
	// it returned, such as the other targets of a gotox.
	more []*verifierState

	// iterPrev is the state of the previous iteration of the iterator or
	// may_goto loop whose next instruction the path is at, iterLoops the
	// number of iterations of iterator loops walked.
	iterPrev  *verifierState
	iterLoops int

	// counted are the loops whose counters get ranges, nil for none: the
	// walk follows the iterations.
	counted *countedInfo
}

// walkStats are the work counts of one walk, kept whether it accepts or
// rejects. Tests bound them instead of timing the walk.
type walkStats struct {
	processed int
	compares  int
}

// withStats makes Verify store the work counts of its walk in s.
func withStats(s *walkStats) Option {
	return func(c *config) { c.stats = s }
}

func (w *walker) newID() uint32 {
	w.nextID++
	return w.nextID
}

// verify is the path walk.
func verify(p *Program, c *config) (*Result, error) {
	deferred, err := structure(p, c)
	if err != nil {
		return nil, p.annotate(err)
	}
	lim := c.limits()
	lim.stack = c.stackBudget(p, lim.stack)
	g, err := buildGraph(p, c, lim)
	if err != nil {
		return nil, p.annotate(missingHelper(err, deferred))
	}
	w, err := newWalker(p, c, g, lim, deferred)
	if err != nil {
		return nil, p.annotate(err)
	}
	if err := w.checkLeaves(); err != nil {
		return nil, p.annotate(err)
	}
	err = w.run()
	var e *Error
	if (w.callbacks > 0 || w.timerSets > 0) && errors.As(err, &e) && e.Kind == KindComplexity {
		// Linux leaves out the scalars whose bounds no safety check
		// used when it compares callback iterations, so its walk ends
		// where this one, which compares every bound, may run on.
		err = notImpl("callback iterations that do not converge")
	}
	if w.iterLoops > 0 && errors.As(err, &e) && e.Kind == KindComplexity {
		// The same holds for the iterations of an iterator loop.
		err = notImpl("iterator loops that do not converge")
	}
	if c.stats != nil {
		*c.stats = walkStats{processed: w.processed, compares: w.compares}
	}
	if err != nil {
		return nil, p.annotate(missingHelper(err, deferred))
	}
	if err := w.checkFuncLoads(); err != nil {
		return nil, p.annotate(err)
	}
	if err := checkCounted(w, deferred); err != nil {
		return nil, p.annotate(err)
	}
	if err := w.checkStackDepth(); err != nil {
		return nil, p.annotate(err)
	}
	for _, e := range deferred {
		if e.Kind == KindStructure {
			// No path reached the malformed instruction. Whether the
			// kernel's bounds tracking of that release proves the code
			// dead the way this walk does is not known, so the verdict is
			// left open, unless only the null checks of map pointers cut
			// the paths to it. A call of a missing helper that no path
			// reaches is accepted: the kernel never looks it up, and it
			// never runs.
			if !w.reachableWithoutCuts(e.Insn) {
				continue
			}
			return nil, notImpl("a malformed instruction sits in code that no path reaches")
		}
	}
	return &Result{
		Processed:  w.processed,
		States:     w.allStates,
		PeakStates: w.peakStates,
		StackDepth: slices.Clone(w.depth),
		CtxSize:    w.ctxEnd,
	}, nil
}

// reachableWithoutCuts reports whether the instruction at slot target is
// reachable in the control flow graph once the branches that every visit of
// a null check of a map pointer left out are removed. An instruction that is
// not reachable lies behind those checks alone, whose branches the oracle
// shows the kernel to cut as well.
func (w *walker) reachableWithoutCuts(target int) bool {
	seen := make([]bool, w.g.n)
	work := slices.Clone(w.g.starts)
	for len(work) > 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		if pc < 0 || pc >= w.g.n || seen[pc] || w.g.at[pc] == nil {
			continue
		}
		seen[pc] = true
		cut, isCut := w.mapCuts[pc]
		isCut = isCut && w.mapCutVisits[pc] == w.condVisits[pc]
		for _, t := range w.g.edges(pc, true) {
			if !isCut || t != cut {
				work = append(work, t)
			}
		}
	}
	return seen[target]
}

// missingHelper turns a verdict the walk left open into the rejection of the
// first call of a helper the kernel lacks, when the program has one. The
// walk stopped before it could tell whether a path reaches the call, and
// almost always one does.
func missingHelper(err error, deferred map[int]*Error) error {
	if !errors.Is(err, ErrNotImplemented) {
		return err
	}
	var first *Error
	for _, e := range deferred {
		if e.Kind != KindStructure && (first == nil || e.Insn < first.Insn) {
			first = e
		}
	}
	if first == nil {
		return err
	}
	return first
}

// run explores every path of the main program and then of the global
// functions, depth first.
// newWalker returns a walk of p that has not started.
func newWalker(p *Program, c *config, g *graph, lim limits, deferred map[int]*Error) (*walker, error) {
	w := &walker{
		p: p, c: c, g: g, lim: lim, log: c.log, deferred: deferred,
		states: make([][]*stored, g.n),
		depth:  make([]int, len(g.starts)),
		ran:    make([]bool, len(g.starts)),

		nestedLoops: g.nestsLoops(),
	}
	w.ctx = contextFor(p, c)
	if isTraceType(p.Type) {
		t, err := resolveTarget(p, c)
		if err != nil {
			return nil, err
		}
		w.trace, w.ctx = t, tracingContext{t: t, c: c}
	}
	var err error
	if w.globals, err = globalsOf(p, c, g); err != nil {
		return nil, err
	}
	return w, nil
}

// checkCounted walks p a second time when Linux 7.4 may give the counters of
// a loop a range, which the walk w did not. A program that fails that walk is
// left open: the kernel may refuse it.
func checkCounted(w *walker, deferred map[int]*Error) error {
	if !w.c.since(7, 4) || !w.c.privileged {
		return nil
	}
	loops := w.countedLoops()
	if loops == nil {
		return nil
	}
	quiet := *w.c
	quiet.log = nil
	second, err := newWalker(w.p, &quiet, w.g, w.lim, deferred)
	if err != nil {
		return err
	}
	for _, l := range loops.loops {
		w.g.prune[l.header] = true
	}
	second.counted = loops
	err = second.run()
	if err == nil {
		err = second.checkStackDepth()
	}
	if err != nil {
		return notImpl("a counted loop whose counter Linux 7.4 gives the range of one exit test: %v", err)
	}
	return nil
}

func (w *walker) run() error {
	init := newVerifierState(w.lim.stack, !w.c.privileged)
	init.cur().Regs[1] = newPtr(PtrToCtx, 0)
	if err := w.walkFrom(init); err != nil {
		return err
	}
	// A global function may set a timer callback, and a callback may call a
	// global function that nothing else calls.
	for {
		if err := w.runGlobals(); err != nil {
			return err
		}
		if w.timersDone == len(w.timers) {
			return w.checkTimerCost()
		}
		if err := w.runTimers(); err != nil {
			return err
		}
	}
}

// walkFrom explores every path from the state init.
func (w *walker) walkFrom(init *verifierState) error {
	cur := branch{st: init}
	var pending []branch
	for {
		if err := w.path(&cur, &pending); err != nil {
			return err
		}
		w.settle(cur.anc, -1)
		if len(pending) == 0 {
			return nil
		}
		cur = pending[len(pending)-1]
		pending = pending[:len(pending)-1]
	}
}

// settle adds delta to the unfinished-path count of s and all its ancestors.
func (w *walker) settle(s *stored, delta int) {
	for ; s != nil; s = s.parent {
		s.live += delta
	}
}

// path runs one path until it exits or is pruned.
func (w *walker) path(cur *branch, pending *[]branch) error {
	for {
		st := cur.st
		pc := st.InsnIdx
		if w.counted != nil {
			w.enterLoops(st, pc)
		}
		if w.g.prune[pc] && w.c.pruning != pruneNever {
			hit, err := w.prune(cur, pc)
			if err != nil {
				return extraPath(st, err)
			}
			if hit {
				return nil
			}
		}
		w.processed++
		w.ran[w.g.sub[pc]] = true
		if w.processed > w.lim.complexity {
			return &Error{Insn: pc, Msg: fmt.Sprintf("BPF program is too large. Processed %d insn", w.processed), Kind: KindComplexity}
		}
		w.logInsn(pc, st)
		alt, done, err := w.step(st, pc)
		if err != nil {
			err = extraPath(st, err)
			var e *Error
			switch {
			case errors.As(err, &e):
				if e.Insn < 0 {
					e.Insn = pc
				}
			case errors.Is(err, ErrNotImplemented):
				return fmt.Errorf("%w (insn %d)", err, pc)
			}
			return err
		}
		if alt != nil {
			if len(*pending) >= maxJmpSeq {
				return &Error{Insn: pc, Msg: fmt.Sprintf("The sequence of %d jumps is too complex.", len(*pending)), Kind: KindComplexity}
			}
			w.settle(cur.anc, 1)
			*pending = append(*pending, branch{st: alt, anc: cur.anc})
		}
		for _, m := range w.more {
			if len(*pending) >= maxJmpSeq {
				return &Error{Insn: pc, Msg: fmt.Sprintf("The sequence of %d jumps is too complex.", len(*pending)), Kind: KindComplexity}
			}
			w.settle(cur.anc, 1)
			*pending = append(*pending, branch{st: m, anc: cur.anc})
		}
		w.more = nil
		if done {
			return nil
		}
	}
}

// extraPath leaves the verdict open when the walk rejects a path that the
// kernel does not take.
func extraPath(st *verifierState, err error) error {
	switch {
	case !st.Extra && !st.Forgot, errors.Is(err, ErrNotImplemented):
		return err
	case st.Forgot:
		return notImpl("a value that changed in a loop inside a loop, which the kernel may forget: %v", err)
	}
	return notImpl("a callback that is safe to run exactly once, before Linux 6.6: %v", err)
}

// prune compares the state at a prune point with the states stored there. It
// reports whether the path can stop, and fails on an infinite loop.
func (w *walker) prune(cur *branch, pc int) (bool, error) {
	st := cur.st
	list := w.states[pc]
	mayGoto := w.g.at[pc].Op == ebpf.OpMayGoto
	callback := isCallbackSite(w.g.at[pc])
	iterNext := w.isIterNext(pc)
	if callback && st.cur().CallbackDepth > 0 {
		// The path comes back from the callback. What changed since the call
		// that ran it is unknown from here on, after the loop too.
		if prev := prevIteration(cur.anc, pc); prev != nil {
			st.Extra = widen(prev, st, true) && w.c.callbackOnce() || st.Extra
			if w.nestedLoops && widen(prev, st, false) {
				st.Forgot = true
			}
		}
	}
	for i := len(list) - 1; i >= 0; i-- {
		s := list[i]
		// At a call that runs a callback, a state still being explored also
		// covers: the callback iterations have converged. So it does in a
		// may_goto loop, whose counter ends it. A state identical to one
		// still being explored never gets to the loop check below.
		// A loop with ranges ends, so a state of the same entry into it
		// that is still being explored covers too.
		ends := false
		if w.counted != nil {
			e := innerLoop(st)
			ends = e != nil && e.count != 0 && innerLoop(s.st) == e
		}
		if s.live != 0 && !callback && !iterNext && !ends && (!mayGoto || s.st.MayGotoDepth == st.MayGotoDepth) {
			continue
		}
		w.compares++
		open := s.pending()
		if !s.st.covers(st, open != nil || w.c.pruning == pruneExact) {
			continue
		}
		if w.counted != nil && !sameLoops(s.st, st) {
			continue
		}
		// At the call that runs a callback the paths may differ in the
		// iteration before, or the iterations would not converge.
		if !callback && !sameIterations(s, cur.anc, st) {
			continue
		}
		st.endAt(s.st, open == nil)
		if open != nil {
			cur.anc.waitFor(open)
		}
		s.hits++
		return true, nil
	}
	snap := w.snapshot(st, pc)
	w.unlink(st, snap)
	fp, regFP := w.fingerprint(snap)
	if iterNext || mayGoto {
		// The state of the previous iteration tells the instruction which
		// scalars to widen.
		w.iterPrev = prevIteration(cur.anc, pc)
	}
	for _, s := range list {
		// An iterator ends its loop, so the kernel does not look for an
		// infinite one at its next call, nor between iterations.
		// A loop with ranges ends, so it does not go on forever in there.
		if ends := w.counted != nil && inCountedLoop(st) && inLoop(s.st); !ends && s.live > 0 &&
			s.st.MayGotoDepth == snap.MayGotoDepth && w.sameLoopState(s, snap, fp, regFP) &&
			!itersDiffer(s.st, snap) {
			return false, &Error{Insn: pc, Msg: fmt.Sprintf("infinite loop detected at insn %d", pc), Kind: KindLoop}
		}
	}
	list = w.evict(list)
	w.states[pc] = list
	if w.nframes >= maxStoredFrames && w.processed >= w.nextSweep {
		w.sweep()
		w.nextSweep = w.processed + sweepInterval
		list = w.states[pc]
	}
	if w.nframes < maxStoredFrames && len(list) < maxStatesPerInsn {
		trackOrigins(st, snap, w.c.rel.neededOnly)
		s := &stored{st: snap, parent: cur.anc, pc: pc, live: 1, fp: fp, regFP: regFP}
		w.states[pc] = append(list, s)
		w.nframes += len(snap.Frames)
		w.nstates++
		w.allStates++
		w.peakStates = max(w.peakStates, w.nstates)
		cur.anc = s
	}
	return false, nil
}

// evict makes room in list, the states stored at one instruction. When it holds
// too many whose paths have all ended, the one that pruned the fewest paths
// goes, the oldest of those.
func (w *walker) evict(list []*stored) []*stored {
	drop, ended := -1, 0
	for i, s := range list {
		if s.live != 0 {
			continue
		}
		ended++
		if drop < 0 || s.hits < list[drop].hits {
			drop = i
		}
	}
	if ended < maxEndedPerInsn {
		return list
	}
	w.nstates--
	w.nframes -= len(list[drop].st.Frames)
	return slices.Delete(list, drop, drop+1)
}

// sweep makes room for more states by dropping all whose paths have ended and
// that never pruned a path.
func (w *walker) sweep() {
	for pc, list := range w.states {
		w.states[pc] = slices.DeleteFunc(list, func(s *stored) bool {
			if s.live != 0 || s.hits != 0 {
				return false
			}
			w.nstates--
			w.nframes -= len(s.st.Frames)
			return true
		})
	}
}

// sameLoopState reports whether the state s that is still being explored at
// this instruction shows that the path came around to where it was. Linux
// 6.12 on compares exactly; older kernels take a state whose registers match
// the earlier ones exactly and whose stack lies within the earlier one.
func (w *walker) sameLoopState(s *stored, snap *verifierState, fp, regFP uint64) bool {
	if w.c.rel.exactLoops {
		if s.fp != fp {
			return false
		}
		w.compares++
		return identical(s.st, snap, w.c.rel.anyFrame)
	}
	if s.regFP != regFP {
		return false
	}
	w.compares++
	return sameRegs(s.st, snap) && s.st.covers(snap, true)
}

// snapshot copies st for the pruning cache and clears the registers that no
// path from pc reads before it writes them.
func (w *walker) snapshot(st *verifierState, pc int) *verifierState {
	c := st.clone()
	live := w.g.liveIn[pc]
	f := c.Frames[c.Cur]
	for r := 0; r < 10; r++ {
		if live&bit(ebpf.Register(r)) == 0 {
			f.Regs[r] = notInit()
		}
	}
	for i := 0; i < c.Cur; i++ {
		ret := c.Frames[i+1].CallSite + 1
		keep := w.g.liveIn[ret] & calleeSaved
		for r := 0; r < 10; r++ {
			if keep&bit(ebpf.Register(r)) == 0 {
				c.Frames[i].Regs[r] = notInit()
			}
		}
	}
	c.clearSingularIDs()
	return c
}

// sameRegs reports whether a and b have the same frames holding the same
// registers, IDs mapped one to one. Stack slots are not compared.
func sameRegs(a, b *verifierState) bool {
	if len(a.Frames) != len(b.Frames) || a.Cur != b.Cur {
		return false
	}
	ids := map[uint32]uint32{}
	back := map[uint32]uint32{}
	for i, af := range a.Frames {
		bf := b.Frames[i]
		if !sameFrame(af, bf) {
			return false
		}
		for r := range af.Regs {
			if !regIdentical(&af.Regs[r], &bf.Regs[r], ids, back) {
				return false
			}
		}
	}
	return true
}

// identical reports whether two states hold the same values in every
// register and stack byte, up to a renaming of IDs. With anyFrame, stack
// pointers into different frames count as the same.
func identical(a, b *verifierState, anyFrame bool) bool {
	if len(a.Frames) != len(b.Frames) || a.Cur != b.Cur || len(a.Refs) != len(b.Refs) {
		return false
	}
	ids := map[uint32]uint32{}
	back := map[uint32]uint32{}
	for i, af := range a.Frames {
		bf := b.Frames[i]
		if !sameFrame(af, bf) {
			return false
		}
		for r := range af.Regs {
			ar, br := af.Regs[r], bf.Regs[r]
			if anyFrame && ar.Type == PtrToStack && br.Type == PtrToStack {
				br.Frame = ar.Frame
			}
			if !regIdentical(&ar, &br, ids, back) {
				return false
			}
		}
		if af.Stack.limit != bf.Stack.limit || !bytes.Equal(af.Stack.kinds, bf.Stack.kinds) ||
			!bytes.Equal(af.Stack.sizes, bf.Stack.sizes) {
			return false
		}
		for s, ar := range af.Stack.spills {
			br := bf.Stack.spills[s]
			if (ar == nil) != (br == nil) || ar != nil && !regIdentical(ar, br, ids, back) {
				return false
			}
			// The depths of iterators tell iterations apart; prune
			// compares them on its own.
			ai, bi := af.Stack.obj(s), bf.Stack.obj(s)
			if ai.Drained != bi.Drained || ai.Iter != bi.Iter || ai.Dyn != bi.Dyn || ai.First != bi.First ||
				!sameID(ai.Ref, bi.Ref, ids, back) || !sameID(ai.DID, bi.DID, ids, back) {
				return false
			}
		}
	}
	for i, r := range a.Refs {
		if !sameID(r.ID, b.Refs[i].ID, ids, back) {
			return false
		}
	}
	return a.Lock.Map == b.Lock.Map && sameID(a.Lock.ID, b.Lock.ID, ids, back)
}

// sameFrame reports whether two frames run the same call of the same
// subprogram.
func sameFrame(a, b *funcState) bool {
	return a.CallSite == b.CallSite && a.Subprog == b.Subprog && a.Frame == b.Frame &&
		a.CallbackDepth == b.CallbackDepth
}

// fingerprintSeed seeds the fingerprints of one process.
var fingerprintSeed = maphash.MakeSeed()

// fingerprint hashes what identical compares, so that states that differ
// are told apart without comparing every stack byte. IDs are left out, as
// identical matches them up to a renaming. regs covers the frames and
// their registers alone, what sameRegs compares.
func (w *walker) fingerprint(s *verifierState) (full, regs uint64) {
	var h, hr maphash.Hash
	h.SetSeed(fingerprintSeed)
	hr.SetSeed(fingerprintSeed)
	buf := w.scratch[:0]
	var locked uint64
	if s.Lock.Map != nil {
		locked = 1 << 63
	}
	buf = binary.LittleEndian.AppendUint64(buf, locked|uint64(len(s.Frames))<<32|uint64(s.Cur)<<16|uint64(len(s.Refs)))
	for _, f := range s.Frames {
		buf = binary.LittleEndian.AppendUint64(buf, uint64(f.CallSite+1)<<32|uint64(f.Subprog)<<16|uint64(f.Frame))
		buf = binary.LittleEndian.AppendUint64(buf, uint64(f.CallbackDepth))
		for i := range f.Regs {
			buf = appendReg(buf, &f.Regs[i])
		}
		_, _ = h.Write(buf)
		_, _ = hr.Write(buf)
		buf = buf[:0]
		_, _ = h.Write(f.Stack.kinds)
		for _, r := range f.Stack.spills {
			if r != nil {
				buf = appendReg(buf, r)
			}
		}
		_, _ = h.Write(buf)
		buf = buf[:0]
	}
	w.scratch = buf
	return h.Sum64(), hr.Sum64()
}

// appendReg appends the fields of r that identical compares.
func appendReg(buf []byte, r *regState) []byte {
	buf = append(buf, byte(r.Type))
	if r.Type == NotInit {
		return buf
	}
	if r.Ref != 0 {
		buf = append(buf, 1)
	}
	v := &r.Var
	for _, x := range [...]uint64{v.Var.Value, v.Var.Mask, uint64(v.SMin), uint64(v.SMax), v.UMin, v.UMax,
		uint64(v.S32Min)<<32 | uint64(uint32(v.S32Max)), uint64(v.U32Min)<<32 | uint64(v.U32Max)} {
		buf = binary.LittleEndian.AppendUint64(buf, x)
	}
	return buf
}

func regIdentical(a, b *regState, ids, back map[uint32]uint32) bool {
	if a.Type != b.Type {
		return false
	}
	if a.Type == NotInit {
		return true
	}
	if a.Var != b.Var {
		return false
	}
	if a.Type == Scalar {
		return a.Cut == b.Cut
	}
	if a.Off != b.Off || a.Range != b.Range || a.PktOff != b.PktOff || a.PktRange != b.PktRange || a.MemSize != b.MemSize || a.ReadOnly != b.ReadOnly || a.Alloc != b.Alloc || a.DynPkt != b.DynPkt || a.BTFID != b.BTFID ||
		a.BTFKernel != b.BTFKernel || a.BTFWalked != b.BTFWalked || a.BTFTrusted != b.BTFTrusted || a.BTFUntrusted != b.BTFUntrusted || a.BTFGuarded != b.BTFGuarded || a.BTFPercpu != b.BTFPercpu || a.BTFCopy != b.BTFCopy || a.BTFWeak != b.BTFWeak ||
		a.Frame != b.Frame || !sameMap(a.Map, b.Map) {
		return false
	}
	return sameID(a.ID, b.ID, ids, back) && sameID(a.Ref, b.Ref, ids, back) && sameID(a.Dyn, b.Dyn, ids, back)
}

// sameID reports whether ID a of one state is ID b of the other under the
// renaming in ids and back, which it extends. Zero matches only zero.
func sameID(a, b uint32, ids, back map[uint32]uint32) bool {
	if a == 0 || b == 0 {
		return a == b
	}
	if m, ok := ids[a]; ok {
		return m == b
	}
	if _, ok := back[b]; ok {
		return false
	}
	ids[a], back[b] = b, a
	return true
}

// step runs the instruction at pc on st, and leaves st at the next
// instruction. A conditional jump with two possible outcomes returns the
// state of the branch not taken by st. done reports the end of the path.
func (w *walker) step(st *verifierState, pc int) (alt *verifierState, done bool, err error) {
	in := w.g.at[pc]
	if e := w.deferred[pc]; e != nil {
		return nil, false, e
	}
	st.cur().Stack.opts = w.stackOpts()
	if in.Op.Class() == ebpf.ClassSTX && in.Op.Mode() == ebpf.ModeMEM {
		w.assignSpillID(st, in)
	}
	next := pc + in.Slots()
	switch in.Op.Class() {
	case ebpf.ClassALU, ebpf.ClassALU64:
		err = w.alu(st, in)
	case ebpf.ClassLDX:
		err = w.ldx(st, in)
	case ebpf.ClassST, ebpf.ClassSTX:
		err = w.stx(st, in)
	case ebpf.ClassLD:
		if in.Op == ebpf.OpLdImm64 {
			err = w.ldImm64(st, in, pc)
		} else if err = w.legacyLoad(st, in); err == nil {
			alt, err = w.implicitExit(st)
		}
	default:
		return w.jumpInsn(st, in, pc)
	}
	if err != nil {
		return nil, false, err
	}
	st.InsnIdx = next
	return alt, false, nil
}

// jumpInsn runs an instruction of the jump classes.
func (w *walker) jumpInsn(st *verifierState, in *ebpf.Instruction, pc int) (alt *verifierState, done bool, err error) {
	next := pc + 1
	switch in.Op {
	case ebpf.OpExit:
		done, err = w.exit(st)
		return nil, done, err
	case ebpf.OpCall:
		err = w.call(st, in, pc)
		if err != nil || in.Src == ebpf.CallPseudo {
			w.spawn = nil
			return nil, false, err
		}
		st.InsnIdx = next
		if w.spawn != nil {
			alt, w.spawn = w.spawn, nil
			return alt, false, nil
		}
		if in.Src == ebpf.CallHelper && in.Imm == helperTailCall && st.Cur > 0 && w.c.since(6, 18) {
			// A tail call that succeeds ends the subprogram: the caller
			// resumes with what the program it jumped to returns. Linux
			// 6.18.67 follows that path too, 6.12 does not.
			alt = st.clone()
			alt.cur().Regs[0] = unknownScalar()
			if _, err := w.exit(alt); err != nil {
				return nil, false, err
			}
			return alt, false, nil
		}
		return nil, false, nil
	case ebpf.OpJA:
		st.InsnIdx = pc + 1 + int(in.Off)
		return nil, false, nil
	case ebpf.OpGotol:
		st.InsnIdx = pc + 1 + int(in.Imm)
		return nil, false, nil
	case ebpf.OpMayGoto:
		if in.Off == 0 && !w.c.since(6, 14) {
			// Linux 6.14 drops a may_goto that jumps to the next
			// instruction; older releases refuse it.
			return nil, false, errf(KindStructure, "invalid may_goto off %d imm %d", in.Off, in.Imm)
		}
		// The kernel follows the jump first and the loop body later. The
		// body forgets what changed since the iteration before, as far as no
		// check relied on it so far.
		body := st.clone()
		body.InsnIdx = next
		body.MayGotoDepth++
		if w.iterPrev != nil {
			widen(w.iterPrev, body, true)
			if w.nestedLoops && widen(w.iterPrev, body, false) {
				body.Forgot = true
			}
			w.iterPrev = nil
		}
		st.InsnIdx = pc + 1 + int(in.Off)
		return body, false, nil
	case ebpf.OpGotox:
		alt, err = w.gotox(st, in, pc)
		return alt, false, err
	case ebpf.OpCall | ebpf.Opcode(ebpf.SourceX):
		return nil, false, errf(KindStructure, "invalid BPF_CALL: indirect calls are not supported")
	}
	alt, err = w.condJump(st, in, pc)
	return alt, false, err
}

// ldImm64 runs a 64-bit immediate load.
func (w *walker) ldImm64(st *verifierState, in *ebpf.Instruction, pc int) error {
	f := st.cur()
	d := in.Dst
	switch in.Src {
	case 0:
		f.Regs[d] = constScalar(in.Imm64)
	case ebpf.PseudoMapFD, ebpf.PseudoMapIdx:
		m, err := w.mapAt(int(in.Imm))
		if err != nil {
			return err
		}
		if m.Type == maps.TypeInsnArray {
			return notImpl("jump table map loaded as a map")
		}
		r := newPtr(ConstPtrToMap, 0)
		r.Map = m
		f.Regs[d] = r
	case ebpf.PseudoMapValue, ebpf.PseudoMapIdxValue:
		m, err := w.mapAt(int(in.Imm))
		if err != nil {
			return err
		}
		off := int64(int32(in.Imm64 >> 32))
		if m.Type == maps.TypeInsnArray {
			return w.jumpTableValue(st, in, m, off)
		}
		// checkValueLoads has checked the offset.
		if m.Type != maps.TypeArray {
			return errf(KindOther, "no direct value access support for this map type")
		}
		r := newPtr(PtrToMapValue, int32(off))
		r.Map = m
		f.Regs[d] = r
	case ebpf.PseudoFunc:
		target := pc + 1 + int(in.Imm)
		if len(w.p.FuncInfo) == 0 {
			return errf(KindOther, "missing btf func_info")
		}
		if w.globals[target] != nil {
			return errf(KindOther, "callback function not static")
		}
		if !slices.Contains(w.funcLoads, pc) {
			w.funcLoads = append(w.funcLoads, pc)
		}
		// Off holds the first instruction of the subprogram.
		f.Regs[d] = newPtr(PtrToFunc, int32(target))
	case ebpf.PseudoBTFID:
		r, err := w.ksymAddr(int(in.Imm))
		if err != nil {
			return err
		}
		f.Regs[d] = r
	default:
		return errf(KindStructure, "unrecognized bpf_ld_imm64 pseudo source %d", in.Src)
	}
	return nil
}

// mapAt returns the map that an LD_IMM64 names by index.
func (w *walker) mapAt(i int) (*MapSpec, error) {
	if i < 0 || i >= len(w.p.Maps) {
		return nil, errf(KindOther, "fd %d is not pointing to valid bpf_map", i)
	}
	return &w.p.Maps[i], nil
}

// tailCallStackMax is the stack that the callers of a subprogram may use
// together when the subprogram makes a tail call.
const tailCallStackMax = 256

// checkStackDepth applies the limit on the stack of a whole call chain, which
// the kernel checks after the walk from the stack use of each subprogram. The
// chains follow every subprogram that the code names, also where no path gets
// to and where it only loads the address. A timer callback starts a chain of
// its own instead, unless it is called. A function that gets a private stack
// does not count towards the limit.
func (w *walker) checkStackDepth() error {
	// A program that makes tail calls has no private stacks.
	private := w.c.privateStack(w.p.Type) && !slices.Contains(w.g.tailCalls, true)
	timer := make([]bool, len(w.g.starts))
	for _, cb := range w.timers {
		timer[w.g.sub[cb.start]] = true
	}
	type place struct{ sub, frames int }
	type size struct{ full, jit int }
	seen := map[place]size{}
	var open error
	// full counts every function in units of 32 bytes, as the interpreter
	// needs. jit is what is left with private stacks and with the units of 16
	// bytes that Linux 6.12 uses for the JIT and 6.6 does not.
	var visit func(sub, full, jit, frames, site int, inTimer bool) error
	visit = func(sub, full, jit, frames, site int, inTimer bool) error {
		if frames > w.lim.frames {
			return &Error{Insn: site, Msg: fmt.Sprintf("the call stack of %d frames is too deep", frames), Kind: KindLimit}
		}
		inTimer = inTimer || timer[sub]
		d := (max(w.depth[sub], 1) + 31) / 32 * 32
		own := private && d >= privateStackMin
		if !own || len(w.timers) > 0 {
			full += d
		}
		if w.c.since(6, 7) {
			d = (w.depth[sub] + 15) / 16 * 16
		}
		if !own {
			jit += d
		}
		if full > w.lim.stack {
			switch {
			case inTimer && !w.c.since(6, 1):
				// Linux 5.15 leaves callbacks out of every chain.
				return notImpl("combined stack size of a timer callback before Linux 6.1")
			case jit <= w.lim.stack:
				// A longer chain may still be too large either way.
				open = notImpl("combined stack size that fits only with the JIT")
			default:
				return &Error{Insn: site, Msg: fmt.Sprintf("combined stack size of %d calls is %d. Too large", frames, full), Kind: KindLimit}
			}
		}
		at := place{sub, frames}
		most, ok := seen[at]
		if ok && full <= most.full && jit <= most.jit {
			return nil
		}
		seen[at] = size{max(full, most.full), max(jit, most.jit)}
		for _, r := range w.g.refs[sub] {
			if r.load && timer[r.sub] {
				continue
			}
			if w.g.leaves[r.sub]&leaveTailCall != 0 && full >= tailCallStackMax {
				// The programs of a chain of tail calls each add their
				// stack to what the callers of this function use.
				if jit < tailCallStackMax {
					open = notImpl("tail call below %d bytes of stack that fit only with the JIT", full)
				} else {
					return &Error{Insn: r.pc, Msg: fmt.Sprintf("tail_calls are not allowed when call stack of previous frames is %d bytes. Too large", full), Kind: KindLimit}
				}
			}
			if err := visit(r.sub, full, jit, frames+1, r.pc, inTimer); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(0, 0, 0, 1, -1, false); err != nil {
		return err
	}
	for _, cb := range w.timers {
		if err := visit(w.g.sub[cb.start], 0, 0, 1, -1, true); err != nil {
			return err
		}
	}
	return open
}

// checkFuncLoads rejects a path that loads the address of a subprogram that no
// path runs. The kernel drops the code of the subprogram, and then finds no
// function at the address when it compiles the others. A program whose main
// function is all that runs has no others. Linux 7.4 keeps a subprogram
// whose address is taken, with a trap for its code.
func (w *walker) checkFuncLoads() error {
	live := 0
	for _, ran := range w.ran {
		if ran {
			live++
		}
	}
	if live < 2 || w.c.since(7, 4) {
		return nil
	}
	for _, pc := range w.funcLoads {
		if t := pc + 1 + int(w.g.at[pc].Imm); !w.ran[w.g.sub[t]] {
			return &Error{Insn: pc, Msg: "address of a function that never runs", Kind: KindOther}
		}
	}
	return nil
}

// logInsn writes one line of the verifier log.
func (w *walker) logInsn(pc int, st *verifierState) {
	if w.log == nil {
		return
	}
	in := w.g.at[pc]
	line := fmt.Sprintf("%d: (%02x) %s ;", pc, uint8(in.Op), in)
	f := st.cur()
	for i, r := range f.Regs {
		if r.Type != NotInit {
			line += fmt.Sprintf(" R%d=%s", i, r)
		}
	}
	_, _ = fmt.Fprintln(w.log, line)
}
