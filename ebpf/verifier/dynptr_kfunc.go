package verifier

import (
	"github.com/tehmaze/bpf/ebpf/progs"
)

// dynptrKfunc runs the checks that every dynptr kfunc starts with: only a
// privileged program calls them, and every argument register up to n holds
// something.
func (w *walker) dynptrKfunc(st *verifierState, n int) error {
	if !w.c.privileged {
		return notImpl("dynptr kfunc in an unprivileged program")
	}
	return kfuncArgsSet(st, n)
}

// notAllowed is the refusal of a kfunc that the kernel does not offer to the
// type of the program.
func (w *walker) notAllowed(name string) error {
	return errf(KindHelper, "calling kernel function %s is not allowed", name)
}

// dynptrFromSkb runs bpf_dynptr_from_skb(skb, flags, ptr__uninit), which the
// kernel offers to some of the programs that have a socket buffer as context.
func (w *walker) dynptrFromSkb(st *verifierState, pc int) error {
	switch w.p.Type {
	case progs.TypeSchedCLS, progs.TypeCgroupSKB:
	case progs.TypeXDP, progs.TypeRawTracepoint:
		return w.notAllowed("bpf_dynptr_from_skb")
	default:
		return notImpl("bpf_dynptr_from_skb in %v programs", w.p.Type)
	}
	return w.dynptrFromCtx(st, dynptrSkb)
}

// dynptrFromSkbMeta runs bpf_dynptr_from_skb_meta(skb, flags, ptr__uninit),
// which the kernel offers to the same programs.
func (w *walker) dynptrFromSkbMeta(st *verifierState, pc int) error {
	switch w.p.Type {
	case progs.TypeSchedCLS:
	case progs.TypeXDP, progs.TypeRawTracepoint:
		return w.notAllowed("bpf_dynptr_from_skb_meta")
	default:
		return notImpl("bpf_dynptr_from_skb_meta in %v programs", w.p.Type)
	}
	return w.dynptrFromCtx(st, dynptrSkbMeta)
}

// dynptrFromXdp runs bpf_dynptr_from_xdp(xdp, flags, ptr__uninit), which the
// kernel offers to XDP programs.
func (w *walker) dynptrFromXdp(st *verifierState, pc int) error {
	switch w.p.Type {
	case progs.TypeXDP:
	case progs.TypeRawTracepoint:
		return w.notAllowed("bpf_dynptr_from_xdp")
	default:
		return notImpl("bpf_dynptr_from_xdp in %v programs", w.p.Type)
	}
	return w.dynptrFromCtx(st, dynptrXdp)
}

// dynptrFromCtx makes a dynptr of type t over the context in R1. The dynptr
// is set whether the call succeeds or not.
func (w *walker) dynptrFromCtx(st *verifierState, t dynptrType) error {
	if err := w.dynptrKfunc(st, 3); err != nil {
		return err
	}
	f := st.cur()
	if r := &f.Regs[1]; r.Type != PtrToCtx || r.Off != 0 || !isZeroVar(r) {
		return notImpl("dynptr over R1 of type %s", typeName(r))
	}
	if err := scalarArg(st, 2); err != nil {
		return err
	}
	d, err := w.dynptrSlot(st, 3, false)
	if err != nil {
		return err
	}
	w.setDynptr(d.stack(), d.slot, t, 0)
	kfuncResult(st, unknownScalar())
	return nil
}

// isZeroVar reports whether the variable part of the pointer r is zero.
func isZeroVar(r *regState) bool {
	c, ok := r.Var.IsConst()
	return ok && c == 0
}

// dynptrSlice runs bpf_dynptr_slice(p, offset, buffer__opt, buffer__szk),
// which returns a read-only view of size buffer__szk bytes or NULL.
func (w *walker) dynptrSlice(st *verifierState, _ int) error { return w.slice(st, true) }

// dynptrSliceRdwr runs bpf_dynptr_slice_rdwr, which returns a view that the
// program may write, and which only a program that may write packets calls.
func (w *walker) dynptrSliceRdwr(st *verifierState, _ int) error { return w.slice(st, false) }

// slice runs one of the slice kfuncs. The buffer is optional: a NULL one has
// the kfunc return NULL where it would have returned the buffer. The size
// has to be a constant, since it is the size of the memory the result
// points to.
func (w *walker) slice(st *verifierState, readOnly bool) error {
	if err := w.dynptrKfunc(st, 4); err != nil {
		return err
	}
	f := st.cur()
	d, err := w.dynptrSlot(st, 1, true)
	if err != nil {
		return err
	}
	if !readOnly && !packetWritable(w.p.Type) {
		if w.p.Type != progs.TypeCgroupSKB {
			return notImpl("bpf_dynptr_slice_rdwr in %v programs", w.p.Type)
		}
		return errf(KindHelper, "the prog does not allow writes to packet data")
	}
	if err := scalarArg(st, 2); err != nil {
		return err
	}
	var size int
	if buf := &f.Regs[3]; buf.Type == Scalar && isZeroVar(buf) {
		// The buffer is NULL.
		if err := w.sizeArg(st, 4, true, 0, false, &size); err != nil {
			return err
		}
	} else {
		if buf.Type == Scalar && !w.c.since(7, 3) {
			// Linux 7.3 rejects a buffer that is a scalar but not NULL;
			// the releases before it take one.
			return notImpl("a non-NULL scalar as the buffer of a slice before Linux 7.3")
		}
		// The kernel checks the buffer both as a read and as a write.
		if err := w.sizeArg(st, 4, true, 3, false, nil); err != nil {
			return err
		}
		if err := w.sizeArg(st, 4, true, 3, true, nil); err != nil {
			return err
		}
		c, ok := f.Regs[4].Var.IsConst()
		if !ok {
			return errf(KindHelper, "R4 must be a known constant")
		}
		size = int(c)
	}
	o := d.obj()
	ret := newPtr(PtrToMemOrNull, 0)
	ret.ID = w.newID()
	ret.MemSize, ret.ReadOnly = size, readOnly
	ret.Ref = o.Ref
	ret.Dyn, ret.DynPkt = o.DID, o.Dyn.packet()
	kfuncResult(st, ret)
	return nil
}

// dynptrQuery runs the kfuncs that take a dynptr and return a number:
// bpf_dynptr_is_null, bpf_dynptr_is_rdonly and bpf_dynptr_size.
func (w *walker) dynptrQuery(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 1); err != nil {
		return err
	}
	if _, err := w.dynptrSlot(st, 1, true); err != nil {
		return err
	}
	kfuncResult(st, unknownScalar())
	return nil
}

// dynptrAdjust runs bpf_dynptr_adjust(p, start, end), which narrows the
// dynptr. The slices it gave before keep the size they had.
func (w *walker) dynptrAdjust(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 3); err != nil {
		return err
	}
	if _, err := w.dynptrSlot(st, 1, true); err != nil {
		return err
	}
	for regno := 2; regno <= 3; regno++ {
		if err := scalarArg(st, regno); err != nil {
			return err
		}
	}
	kfuncResult(st, unknownScalar())
	return nil
}

// dynptrClone runs bpf_dynptr_clone(p, clone__uninit). The clone has the type
// of the original and shares its reference: ending either ends both.
func (w *walker) dynptrClone(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 2); err != nil {
		return err
	}
	orig, err := w.dynptrSlot(st, 1, true)
	if err != nil {
		return err
	}
	o := orig.obj()
	clone, err := w.dynptrSlot(st, 2, false)
	if err != nil {
		return err
	}
	// A clone made over its original, or over part of it, is not judged.
	if now := orig.obj(); !now.First || now.DID != o.DID {
		return notImpl("dynptr clone over its original")
	}
	w.setDynptr(clone.stack(), clone.slot, o.Dyn, o.Ref)
	kfuncResult(st, unknownScalar())
	return nil
}

// dynptrMemset runs bpf_dynptr_memset(p, offset, size, val). It writes into
// the dynptr, which a dynptr over packet data counts as a change of the
// packet.
func (w *walker) dynptrMemset(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 4); err != nil {
		return err
	}
	d, err := w.dynptrSlot(st, 1, true)
	if err != nil {
		return err
	}
	for regno := 2; regno <= 4; regno++ {
		if err := scalarArg(st, regno); err != nil {
			return err
		}
	}
	packet := d.obj().Dyn.packet()
	kfuncResult(st, unknownScalar())
	if packet {
		clearPacketPointers(st)
	}
	return nil
}

// dynptrCopy runs bpf_dynptr_copy(dst, dst_off, src, src_off, size).
func (w *walker) dynptrCopy(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 5); err != nil {
		return err
	}
	d, err := w.dynptrSlot(st, 1, true)
	if err != nil {
		return err
	}
	if err := scalarArg(st, 2); err != nil {
		return err
	}
	if _, err := w.dynptrSlot(st, 3, true); err != nil {
		return err
	}
	for _, regno := range []int{4, 5} {
		if err := scalarArg(st, regno); err != nil {
			return err
		}
	}
	packet := d.obj().Dyn.packet()
	kfuncResult(st, unknownScalar())
	if packet {
		clearPacketPointers(st)
	}
	return nil
}

// dynptrProbeRead runs bpf_probe_read_user_dynptr, bpf_probe_read_kernel_dynptr
// and their string variants, (dptr, off, size, unsafe_ptr__ign). They write
// into the dynptr and read the address as the kernel reads unsafe memory.
func (w *walker) dynptrProbeRead(st *verifierState, _ int) error {
	if err := w.dynptrKfunc(st, 4); err != nil {
		return err
	}
	d, err := w.dynptrSlot(st, 1, true)
	if err != nil {
		return err
	}
	for regno := 2; regno <= 3; regno++ {
		if err := scalarArg(st, regno); err != nil {
			return err
		}
	}
	packet := d.obj().Dyn.packet()
	kfuncResult(st, unknownScalar())
	if packet {
		clearPacketPointers(st)
	}
	return nil
}
