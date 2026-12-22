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

	// dynptrSkb is a dynptr over the data of a socket buffer, from
	// bpf_dynptr_from_skb.
	dynptrSkb

	// dynptrXdp is a dynptr over the data of an XDP packet, from
	// bpf_dynptr_from_xdp.
	dynptrXdp

	// dynptrSkbMeta is a dynptr over the metadata area of a socket buffer,
	// from bpf_dynptr_from_skb_meta.
	dynptrSkbMeta
)

// packet reports whether the dynptr is over packet data, whose slices a
// change of the packet invalidates.
func (t dynptrType) packet() bool {
	return t == dynptrSkb || t == dynptrXdp || t == dynptrSkbMeta
}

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

// dynptrAt is a dynptr's place: the frame whose stack holds it and the slot at
// the lower address.
type dynptrAt struct {
	f    *funcState
	slot int
}

// obj returns what the slot holds.
func (d dynptrAt) obj() stackObj { return d.f.Stack.obj(d.slot) }

// stack returns the stack that holds the dynptr.
func (d dynptrAt) stack() *stackState { return &d.f.Stack }

// dynptrSlot checks that Rregno points to the stack slots of a dynptr, at a
// constant 8-byte aligned offset, in the stack of the running frame or of a
// frame that called it, and returns the place of the slot at the lower
// address. With init the slots must hold a dynptr, else a dynptr they hold is
// destroyed, and they must hold no iterator.
func (w *walker) dynptrSlot(st *verifierState, regno int, init bool) (dynptrAt, error) {
	r := &st.cur().Regs[regno]
	if r.Type != PtrToStack {
		return dynptrAt{}, typeMismatch(regno, r, "fp, dynptr_ptr")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		if !w.c.since(6, 6) {
			// Linux 6.1 takes a dynptr at a variable offset, which the
			// walk cannot follow.
			return dynptrAt{}, notImpl("dynptr at a variable stack offset")
		}
		return dynptrAt{}, errf(KindHelper, "dynptr has to be at a constant offset")
	}
	if r.Frame < 0 || r.Frame >= len(st.Frames) {
		return dynptrAt{}, errf(KindMemAccess, "R%d stack frame %d is gone", regno, r.Frame)
	}
	f := st.Frames[r.Frame]
	off := int(r.Off) + int(int64(c))
	s := &f.Stack
	if err := s.check(regno, off, dynptrSize, true); err != nil {
		return dynptrAt{}, err
	}
	if off%slotSize != 0 {
		return dynptrAt{}, errf(KindHelper, "cannot pass in dynptr at an offset=%d", off)
	}
	w.noteDepth(f, -off)
	slot := s.slotOf(off)
	if !init {
		if s.holdsKind(off, off+dynptrSize, byteIter) {
			return dynptrAt{}, notImpl("dynptr over an iterator")
		}
		if err := w.destroyOver(st, f, off, off+dynptrSize, true); err != nil {
			return dynptrAt{}, err
		}
		return dynptrAt{f, slot}, nil
	}
	// The slots of a dynptr are set and cleared together, so the slot
	// above the lower one holds the rest of it.
	if !s.obj(slot).First {
		return dynptrAt{}, errf(KindHelper, "Expected an initialized dynptr as arg #%d", regno)
	}
	return dynptrAt{f, slot}, nil
}

// setDynptr makes the two slots from slot, at the lower address, a dynptr
// of type t that holds reference ref, and returns its ID.
func (w *walker) setDynptr(s *stackState, slot int, t dynptrType, ref uint32) uint32 {
	did := w.newID()
	for i, sl := range []int{slot, slot - 1} {
		s.spills[sl], s.sizes[sl] = nil, 0
		base := sl * slotSize
		for j := base; j < base+slotSize; j++ {
			s.kinds[j] = byteDynptr
		}
		s.setObj(sl, stackObj{Ref: ref, Dyn: t, First: i == 0, DID: did})
	}
	return did
}

// clearDynptr makes the two slots of the dynptr at slot invalid.
func clearDynptr(s *stackState, slot int) {
	s.clearSlot(slot)
	s.clearSlot(slot - 1)
}

// clearSlot makes a slot invalid.
func (s *stackState) clearSlot(slot int) {
	base := slot * slotSize
	for j := base; j < base+slotSize; j++ {
		s.kinds[j] = byteInvalid
	}
	s.setObj(slot, stackObj{})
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
	writesPacket := false
	switch id {
	case helperDynptrFromMem:
		// The memory must be writable: the helper takes it as memory
		// it may fill.
		if r := &f.Regs[1]; r.Type == PtrToStack || r.Type == PtrToMem {
			return true, errf(KindHelper, "Unsupported reg type %s for bpf_dynptr_from_mem data", typeName(r))
		} else if r.Type != PtrToMapValue {
			return true, notImpl("dynptr over memory of type %s", typeName(r))
		}
		if err := w.sizeArg(st, 2, true, 1, true, nil); err != nil {
			return true, err
		}
		if err := scalarArg(st, 3); err != nil {
			return true, err
		}
		d, err := w.dynptrSlot(st, 4, false)
		if err != nil {
			return true, err
		}
		// A failed call leaves a NULL dynptr, which still counts as set.
		w.setDynptr(d.stack(), d.slot, dynptrLocal, 0)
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
		d, err := w.dynptrSlot(st, 4, false)
		if err != nil {
			return true, err
		}
		// A failed reservation leaves a NULL dynptr that the program
		// must still submit or discard.
		ref := w.newID()
		st.acquire(ref, st.InsnIdx)
		w.setDynptr(d.stack(), d.slot, dynptrRingbuf, ref)
	case helperRingbufSubmitDynptr, helperRingbufDiscardDynptr:
		d, err := w.dynptrSlot(st, 1, true)
		if err != nil {
			return true, err
		}
		if err := scalarArg(st, 2); err != nil {
			return true, err
		}
		o := d.obj()
		if o.Dyn != dynptrRingbuf {
			return true, errf(KindHelper, "arg 1 is an unacquired reference")
		}
		clearDynptr(d.stack(), d.slot)
		st.release(o.Ref, w.c.privileged)
		ret = notInit()
	case helperDynptrRead:
		if err := packetArg("dynptr_read", &f.Regs[1]); err != nil {
			return true, err
		}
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
		d, err := w.dynptrSlot(st, 1, true)
		if err != nil {
			return true, err
		}
		// A write into a dynptr over packet data may move the packet,
		// which the kernel treats as any helper that changes it.
		writesPacket = d.obj().Dyn.packet()
		if err := scalarArg(st, 2); err != nil {
			return true, err
		}
		if err := packetArg("dynptr_write", &f.Regs[3]); err != nil {
			return true, err
		}
		if err := w.sizeArg(st, 4, true, 3, false, nil); err != nil {
			return true, err
		}
		if err := scalarArg(st, 5); err != nil {
			return true, err
		}
	case helperDynptrData:
		d, err := w.dynptrSlot(st, 1, true)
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
		// The memory of a ring buffer dynptr goes with its reference, and
		// that of any dynptr with the dynptr.
		o := d.obj()
		ret = newPtr(PtrToMemOrNull, 0)
		ret.ID = w.newID()
		ret.MemSize = size
		ret.Ref = o.Ref
		ret.Dyn, ret.DynPkt = o.DID, o.Dyn.packet()
	}
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	f.Regs[0] = ret
	if writesPacket {
		clearPacketPointers(st)
	}
	return true, nil
}

// dynptrHolders returns how many dynptrs of the path hold reference ref: an
// original and its clones share one.
func (s *verifierState) dynptrHolders(ref uint32) int {
	n := 0
	for _, f := range s.Frames {
		for _, o := range f.Stack.objs {
			if o.Dyn != 0 && o.First && o.Ref == ref {
				n++
			}
		}
	}
	return n
}

// invalidateSlices makes every slice of the dynptr with ID did unusable.
func (s *verifierState) invalidateSlices(did uint32, privileged bool) {
	s.eachReg(func(r *regState) bool {
		if r.Dyn != did || !r.isPtr() {
			return false
		}
		if privileged {
			*r = unknownScalar()
		} else {
			*r = notInit()
		}
		return true
	})
}

// destroyDynptr ends the dynptr of which slot is one of the two slots. The
// kernel refuses it for a dynptr that holds a reference, unless another dynptr
// holds the same one (Linux 7.1 on). From Linux 6.3 it makes the slices of the
// dynptr unusable; before that they stayed valid.
func (w *walker) destroyDynptr(st *verifierState, f *funcState, slot int) error {
	s := &f.Stack
	o := s.obj(slot)
	lo := slot
	if !o.First {
		lo = slot + 1
	}
	if o.Ref != 0 && !w.c.since(6, 3) {
		// Linux 6.1 prunes states with a dynptr slot wrongly, and takes
		// programs that overwrite a referenced dynptr.
		return notImpl("overwrite of a referenced dynptr before Linux 6.3")
	}
	if o.Ref != 0 && (!w.c.since(7, 1) || st.dynptrHolders(o.Ref) <= 1) {
		return errf(KindMemAccess, "cannot overwrite referenced dynptr")
	}
	clearDynptr(s, lo)
	if w.c.since(6, 3) {
		st.invalidateSlices(o.DID, w.c.privileged)
	}
	return nil
}

// destroyOver destroys the dynptrs that overlap the stack bytes from lo to
// hi, which a write or the making of a new dynptr is about to take. Before
// Linux 6.3 the kernel refused to make a dynptr over another one.
func (w *walker) destroyOver(st *verifierState, f *funcState, lo, hi int, reinit bool) error {
	s := &f.Stack
	if !s.holdsKind(lo, hi, byteDynptr) {
		return nil
	}
	if reinit && !w.c.since(6, 3) {
		return errf(KindHelper, "Dynptr has to be an uninitialized dynptr")
	}
	for a := lo; a < hi; a++ {
		if i := -a - 1; i >= 0 && i < len(s.kinds) && s.kinds[i] == byteDynptr {
			if err := w.destroyDynptr(st, f, s.slotOf(a)); err != nil {
				return err
			}
		}
	}
	return nil
}

// holdsKind reports whether any of the bytes from lo to end is of kind k.
func (s *stackState) holdsKind(lo, end int, k byteKind) bool {
	for a := lo; a < end; a++ {
		if i := -a - 1; i >= 0 && i < len(s.kinds) && s.kinds[i] == k {
			return true
		}
	}
	return false
}

// storeOver runs a store of size bytes at off over stack bytes that hold an
// iterator or a dynptr. A dynptr is destroyed; the store then writes the
// bytes as it would any others.
func (w *walker) storeOver(st *verifierState, f *funcState, off, size int) error {
	if f.Stack.holdsKind(off, off+size, byteIter) {
		return notImpl("store to the stack slot of an iterator")
	}
	return w.destroyOver(st, f, off, off+size, false)
}

// varStoreOver judges a variable-offset store that may touch the bytes from
// lo to end, some of which hold an iterator or a dynptr. The kernel refuses
// it when it may overwrite a dynptr that holds a reference; the others are
// not judged.
func (w *walker) varStoreOver(st *verifierState, f *funcState, lo, end int) error {
	s := &f.Stack
	if !s.holdsKind(lo, end, byteIter) {
		for a := lo; a < end; a++ {
			i := -a - 1
			if i < 0 || i >= len(s.kinds) || s.kinds[i] != byteDynptr {
				continue
			}
			if o := s.obj(s.slotOf(a)); o.Ref != 0 && (!w.c.since(7, 1) || st.dynptrHolders(o.Ref) <= 1) {
				return errf(KindMemAccess, "cannot overwrite referenced dynptr")
			}
		}
	}
	return notImpl("variable-offset access that may touch an iterator or a dynptr")
}

// helperOver judges a helper's access to the stack bytes from lo to end,
// some of which hold an iterator or a dynptr. A read of a dynptr is refused.
// A write over one that holds a reference is refused too; a write over the
// others is not judged.
func (w *walker) helperOver(st *verifierState, f *funcState, regno, lo, end int, write bool) error {
	s := &f.Stack
	if s.holdsKind(lo, end, byteIter) {
		return notImpl("helper access to the stack slot of an iterator")
	}
	if !write {
		for a := lo; a < end; a++ {
			if i := -a - 1; i >= 0 && i < len(s.kinds) && s.kinds[i] == byteDynptr {
				return errf(KindUninit, "invalid indirect read from stack R%d off %d+%d size %d", regno, lo, a-lo, end-lo)
			}
		}
		return nil
	}
	for a := lo; a < end; a++ {
		i := -a - 1
		if i < 0 || i >= len(s.kinds) || s.kinds[i] != byteDynptr {
			continue
		}
		o := s.obj(s.slotOf(a))
		if o.Ref == 0 {
			return notImpl("helper write over a dynptr")
		}
		if w.c.since(7, 1) && st.dynptrHolders(o.Ref) > 1 {
			return notImpl("helper write over a dynptr that shares its reference")
		}
		return errf(KindMemAccess, "cannot overwrite referenced dynptr")
	}
	return nil
}
