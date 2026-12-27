package verifier

// iterKind is a kind of open-coded iterator.
type iterKind uint8

const (
	// iterNum is struct bpf_iter_num, over a range of numbers.
	iterNum iterKind = iota

	// iterTaskVMA is struct bpf_iter_task_vma, over the memory areas of a
	// task.
	iterTaskVMA
)

func (k iterKind) String() string {
	if k == iterTaskVMA {
		return "iter_task_vma"
	}
	return "iter_num"
}

// stackObj is what a stack slot holds besides data: an open-coded iterator,
// such as struct bpf_iter_num, or part of a dynptr, struct bpf_dynptr. The
// kernel tracks an iterator as a reference that its destroy function must
// end on every path, and a ring buffer dynptr as one that the submit or
// discard of the dynptr must end.
type stackObj struct {
	// Ref is the reference the object holds; zero for a slot without an
	// iterator and for a local dynptr.
	Ref uint32

	// Iter is the kind of the iterator.
	Iter iterKind

	// Dyn is the type of the dynptr the slot is part of; zero for a slot
	// without one.
	Dyn dynptrType

	// First marks the slot of a dynptr at the lower address.
	First bool

	// DID identifies the dynptr: its slices carry it in [regState.Dyn]. A
	// clone has an ID of its own and shares the reference of its original.
	DID uint32

	// Drained marks an iterator whose next call returned NULL: further
	// calls return NULL too.
	Drained bool

	// Depth counts the next calls that returned an element. It tells the
	// iterations of a loop apart, and pruning does not compare it.
	Depth int
}

// iterSize is the size of an iterator of either kind.
const iterSize = slotSize

// iterSlot checks that Rregno points to the stack slot of an iterator, at a
// constant 8-byte aligned offset in the running frame, and returns the
// slot. With init the slot must hold an iterator of the kind, else it must
// hold none.
func (w *walker) iterSlot(st *verifierState, regno int, init bool, kind iterKind) (int, error) {
	f := st.cur()
	r := &f.Regs[regno]
	if r.Type != PtrToStack {
		return 0, errf(KindHelper, "arg#0 expected pointer to an iterator on stack")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return 0, errf(KindHelper, "arg#0 expected pointer to an iterator on stack")
	}
	if r.Frame != st.Cur {
		return 0, notImpl("iterator in the stack of another frame")
	}
	off := int(r.Off) + int(int64(c))
	s := &f.Stack
	if err := s.check(regno, off, iterSize, true); err != nil {
		return 0, err
	}
	if off%slotSize != 0 {
		return 0, errf(KindHelper, "arg#0 expected pointer to an iterator on stack")
	}
	w.noteDepth(f, -off)
	slot := s.slotOf(off)
	o := s.obj(slot)
	if o.Dyn != 0 {
		return 0, notImpl("iterator over a dynptr")
	}
	has := o.Ref != 0
	switch {
	case init && (!has || o.Iter != kind):
		return 0, errf(KindHelper, "expected an initialized %s as arg #0", kind)
	case !init && has:
		return 0, errf(KindHelper, "expected uninitialized %s as arg #0", kind)
	}
	return slot, nil
}

// iterNumNew runs bpf_iter_num_new(it, start, end). The iterator holds a
// reference from then on, whether the call succeeds or not.
func (w *walker) iterNumNew(st *verifierState, pc int) error {
	if err := kfuncArgsSet(st, 3); err != nil {
		return err
	}
	slot, err := w.iterSlot(st, 1, false, iterNum)
	if err != nil {
		return err
	}
	for regno := 2; regno <= 3; regno++ {
		if err := scalarArg(st, regno); err != nil {
			return err
		}
	}
	w.iterStart(st, slot, iterNum, pc)
	return nil
}

// iterStart puts an iterator of the kind in slot and ends the call of its new
// function at pc.
func (w *walker) iterStart(st *verifierState, slot int, kind iterKind, pc int) {
	id := w.newID()
	st.acquire(id, pc)
	s := &st.cur().Stack
	s.spills[slot], s.sizes[slot] = nil, 0
	base := slot * slotSize
	for i := base; i < base+slotSize; i++ {
		s.kinds[i] = byteIter
	}
	s.setObj(slot, stackObj{Ref: id, Iter: kind})
	kfuncResult(st, unknownScalar())
}

// iterNumNext runs bpf_iter_num_next(it), which returns a pointer to the
// 4-byte int of the next element, or NULL.
func (w *walker) iterNumNext(st *verifierState, pc int) error {
	elem := newPtr(PtrToMem, 0)
	elem.MemSize, elem.ReadOnly = 4, true
	return w.iterNext(st, iterNum, elem, pc)
}

// iterNext runs the next function of an iterator of the kind. The path splits:
// on one the iterator is drained and R0 is NULL, on the other, which w.spawn
// takes, R0 is elem. A drained iterator only returns NULL.
func (w *walker) iterNext(st *verifierState, kind iterKind, elem regState, pc int) error {
	if err := kfuncArgsSet(st, 1); err != nil {
		return err
	}
	slot, err := w.iterSlot(st, 1, true, kind)
	if err != nil {
		return err
	}
	if !st.cur().Stack.obj(slot).Drained {
		alt := st.clone()
		it := &alt.cur().Stack.objs[slot]
		it.Depth++
		kfuncResult(alt, elem)
		if prev := w.iterPrev; prev != nil {
			widen(prev, alt, false)
		}
		alt.InsnIdx = pc + 1
		w.spawn = alt
		w.iterLoops++
	}
	w.iterPrev = nil
	st.cur().Stack.objs[slot].Drained = true
	kfuncResult(st, constScalar(0))
	return nil
}

// iterNumDestroy runs bpf_iter_num_destroy(it).
func (w *walker) iterNumDestroy(st *verifierState, _ int) error {
	return w.iterDestroy(st, iterNum)
}

// iterDestroy runs the destroy function of an iterator of the kind, which ends
// the iterator's reference and leaves its slot unwritten.
func (w *walker) iterDestroy(st *verifierState, kind iterKind) error {
	if err := kfuncArgsSet(st, 1); err != nil {
		return err
	}
	slot, err := w.iterSlot(st, 1, true, kind)
	if err != nil {
		return err
	}
	s := &st.cur().Stack
	st.release(s.obj(slot).Ref, w.c.privileged)
	s.setObj(slot, stackObj{})
	base := slot * slotSize
	for i := base; i < base+slotSize; i++ {
		s.kinds[i] = byteInvalid
	}
	kfuncResult(st, notInit())
	return nil
}

// prevIteration returns the state that the path stored at the iterator
// next call at pc on its previous iteration, or nil.
func prevIteration(anc *stored, pc int) *verifierState {
	for s := anc; s != nil; s = s.parent {
		if s.pc == pc {
			return s.st
		}
	}
	return nil
}

// widen makes the scalars of cur that differ from those of prev, the state
// of the previous iteration of a loop, unknown: in registers and in spilled
// slots. Without that a loop that counts would never come back to a state it
// has seen. With keepExact it leaves out the scalars that are exact, as the
// kernel does. An iterator loop widens those too, which may reject a program
// the kernel takes but never accepts one it should not. It reports whether
// it changed cur.
func widen(prev, cur *verifierState, keepExact bool) (changed bool) {
	if len(prev.Frames) != len(cur.Frames) || prev.Cur != cur.Cur {
		return false
	}
	ids := map[uint32]uint32{}
	back := map[uint32]uint32{}
	for i, pf := range prev.Frames {
		cf := cur.Frames[i]
		for r := range pf.Regs {
			if (!keepExact || !pf.Regs[r].isExact()) && forgettable(&pf.Regs[r], &cf.Regs[r], ids, back) {
				cf.Regs[r], changed = unknownScalar(), true
			}
		}
		ps, cs := &pf.Stack, &cf.Stack
		if ps.limit != cs.limit {
			continue
		}
		for slot, pr := range ps.spills {
			cr := cs.spills[slot]
			if pr == nil || cr == nil || keepExact && pr.isExact() || !forgettable(pr, cr, ids, back) {
				continue
			}
			// Not even the size of a narrow spill bounds the value any more: the
			// kernel reads it back as a scalar about which nothing is known.
			v := unknownScalar()
			cs.spills[slot], changed = &v, true
		}
	}
	return changed
}

// differ reports whether two scalars hold different values.
func differ(a, b *regState, ids, back map[uint32]uint32) bool {
	return a.Type == Scalar && b.Type == Scalar && !regIdentical(a, b, ids, back)
}

// forgettable reports whether a loop may forget the scalar b, which was a in
// the iteration before: their values differ, or only one of them is linked to
// another scalar.
func forgettable(a, b *regState, ids, back map[uint32]uint32) bool {
	return differ(a, b, ids, back) || a.Type == Scalar && b.Type == Scalar && !sameID(a.ID, b.ID, ids, back)
}

// itersDiffer reports whether an iterator has a different depth in a and b,
// which makes them different iterations of a loop rather than a loop that
// came back to where it was.
func itersDiffer(a, b *verifierState) bool {
	// An iterator holds a reference, so a state without one has none.
	if len(a.Refs) == 0 || len(b.Refs) == 0 || len(a.Frames) != len(b.Frames) {
		return false
	}
	for i, af := range a.Frames {
		bi := b.Frames[i].Stack.objs
		for slot, it := range af.Stack.objs {
			if slot < len(bi) && it.Ref != 0 && bi[slot].Ref != 0 && it.Depth != bi[slot].Depth {
				return true
			}
		}
	}
	return false
}
