package verifier

import (
	"github.com/tehmaze/bpf/ebpf/maps"
)

// dynptrType is the type of a dynptr, struct bpf_dynptr.
type dynptrType uint8

const (
	// dynptrLocal is a dynptr over memory the program has, from
	// bpf_dynptr_from_mem.
	dynptrLocal dynptrType = iota + 1

	// dynptrRingbuf is a dynptr over a ring buffer sample, from
	// bpf_ringbuf_reserve_dynptr.
	dynptrRingbuf
)

// dynptrSize is the size of struct bpf_dynptr.
const dynptrSize = 2 * slotSize

// The dynptr helpers.
const (
	helperDynptrFromMem        = 197
	helperRingbufReserveDynptr = 198
	helperRingbufSubmitDynptr  = 199
	helperRingbufDiscardDynptr = 200
	helperDynptrRead           = 201
	helperDynptrWrite          = 202
	helperDynptrData           = 203
)

// dynptrSlot checks that Rregno points to the stack slots of a dynptr, at a
// constant 8-byte aligned offset in the running frame, and returns the slot
// at the lower address. With init the slots must hold a dynptr, else they
// must hold neither a dynptr nor an iterator.
func (w *walker) dynptrSlot(st *verifierState, regno int, init bool) (int, error) {
	f := st.cur()
	r := &f.Regs[regno]
	if r.Type != PtrToStack {
		return 0, typeMismatch(regno, r, "fp, dynptr_ptr")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		if !w.c.since(6, 6) {
			// Linux 6.1 takes a dynptr at a variable offset, which the
			// walk cannot follow.
			return 0, notImpl("dynptr at a variable stack offset")
		}
		return 0, errf(KindHelper, "dynptr has to be at a constant offset")
	}
	if r.Frame != st.Cur {
		return 0, notImpl("dynptr in the stack of another frame")
	}
	off := int(r.Off) + int(int64(c))
	s := &f.Stack
	if err := s.check(regno, off, dynptrSize, true); err != nil {
		return 0, err
	}
	if off%slotSize != 0 {
		return 0, errf(KindHelper, "cannot pass in dynptr at an offset=%d", off)
	}
	w.noteDepth(f, -off)
	slot := s.slotOf(off)
	if !init {
		if s.holdsObj(off, off+dynptrSize) {
			return 0, notImpl("dynptr over an iterator or a dynptr")
		}
		return slot, nil
	}
	// The slots of a dynptr are set and cleared together, so the slot
	// above the lower one holds the rest of it.
	if !s.obj(slot).First {
		return 0, errf(KindHelper, "Expected an initialized dynptr as arg #%d", regno)
	}
	return slot, nil
}

// setDynptr makes the two slots from slot, at the lower address, a dynptr
// of type t that holds reference ref.
func setDynptr(s *stackState, slot int, t dynptrType, ref uint32) {
	for i, sl := range []int{slot, slot - 1} {
		s.spills[sl], s.sizes[sl] = nil, 0
		base := sl * slotSize
		for j := base; j < base+slotSize; j++ {
			s.kinds[j] = byteDynptr
		}
		s.setObj(sl, stackObj{Ref: ref, Dyn: t, First: i == 0})
	}
}

// clearDynptr makes the two slots of the dynptr at slot invalid.
func clearDynptr(s *stackState, slot int) {
	for _, sl := range []int{slot, slot - 1} {
		base := sl * slotSize
		for j := base; j < base+slotSize; j++ {
			s.kinds[j] = byteInvalid
		}
		s.setObj(sl, stackObj{})
	}
}

// dynptrHelper runs the dynptr helpers, whose prototypes package ebpf does
// not have. The bool reports whether the call was one of them.
func (w *walker) dynptrHelper(st *verifierState, id int32) (bool, error) {
	var args int
	switch id {
	case helperDynptrFromMem, helperRingbufReserveDynptr:
		args = 4
	case helperRingbufSubmitDynptr, helperRingbufDiscardDynptr:
		args = 2
	case helperDynptrRead, helperDynptrWrite:
		args = 5
	case helperDynptrData:
		args = 3
	default:
		return false, nil
	}
	if !w.c.privileged {
		return true, notImpl("dynptr helper %s in an unprivileged program", helperLabel(id))
	}
	for regno := 1; regno <= args; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return true, err
		}
	}
	f := st.cur()
	ret := unknownScalar()
	switch id {
	case helperDynptrFromMem:
		// The memory must be writable: the helper takes it as memory
		// it may fill.
		if f.Regs[1].Type != PtrToMapValue {
			return true, notImpl("dynptr over memory of type %s", typeName(&f.Regs[1]))
		}
		if err := w.sizeArg(st, 2, true, 1, true, nil); err != nil {
			return true, err
		}
		if err := scalarArg(st, 3); err != nil {
			return true, err
		}
		slot, err := w.dynptrSlot(st, 4, false)
		if err != nil {
			return true, err
		}
		// A failed call leaves a NULL dynptr, which still counts as set.
		setDynptr(&f.Stack, slot, dynptrLocal, 0)
	case helperRingbufReserveDynptr:
		r := &f.Regs[1]
		if r.Type != ConstPtrToMap {
			return true, typeMismatch(1, r, "map_ptr")
		}
		if r.Map == nil {
			return true, notImpl("ring buffer of R1 without a map")
		}
		if r.Map.Type != maps.TypeRingBuf {
			return true, errf(KindHelper, "cannot pass map_type %d into func %s", r.Map.Type, helperLabel(id))
		}
		for regno := 2; regno <= 3; regno++ {
			if err := scalarArg(st, regno); err != nil {
				return true, err
			}
		}
		slot, err := w.dynptrSlot(st, 4, false)
		if err != nil {
			return true, err
		}
		// A failed reservation leaves a NULL dynptr that the program
		// must still submit or discard.
		ref := w.newID()
		st.acquire(ref, st.InsnIdx)
		setDynptr(&f.Stack, slot, dynptrRingbuf, ref)
	case helperRingbufSubmitDynptr, helperRingbufDiscardDynptr:
		slot, err := w.dynptrSlot(st, 1, true)
		if err != nil {
			return true, err
		}
		if err := scalarArg(st, 2); err != nil {
			return true, err
		}
		o := f.Stack.obj(slot)
		if o.Dyn != dynptrRingbuf {
			return true, errf(KindHelper, "arg 1 is an unacquired reference")
		}
		clearDynptr(&f.Stack, slot)
		st.release(o.Ref, w.c.privileged)
		ret = notInit()
	case helperDynptrRead:
		if err := w.sizeArg(st, 2, true, 1, true, nil); err != nil {
			return true, err
		}
		if _, err := w.dynptrSlot(st, 3, true); err != nil {
			return true, err
		}
		for regno := 4; regno <= 5; regno++ {
			if err := scalarArg(st, regno); err != nil {
				return true, err
			}
		}
	case helperDynptrWrite:
		if _, err := w.dynptrSlot(st, 1, true); err != nil {
			return true, err
		}
		if err := scalarArg(st, 2); err != nil {
			return true, err
		}
		if err := w.sizeArg(st, 4, true, 3, false, nil); err != nil {
			return true, err
		}
		if err := scalarArg(st, 5); err != nil {
			return true, err
		}
	case helperDynptrData:
		slot, err := w.dynptrSlot(st, 1, true)
		if err != nil {
			return true, err
		}
		if err := scalarArg(st, 2); err != nil {
			return true, err
		}
		var size int
		if err := w.sizeArg(st, 3, true, 0, false, &size); err != nil {
			return true, err
		}
		// The memory of a ring buffer dynptr goes with its reference.
		ret = newPtr(PtrToMemOrNull, 0)
		ret.ID = w.newID()
		ret.MemSize = size
		ret.Ref = f.Stack.obj(slot).Ref
	}
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	f.Regs[0] = ret
	return true, nil
}
