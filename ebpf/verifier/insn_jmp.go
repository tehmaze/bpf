package verifier

import (
	"math"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// maxPacketOff is MAX_PACKET_OFF: the largest packet offset a bounds check
// can prove.
const maxPacketOff = 0xffff

// eachReg calls fn on every register of every frame and on every spilled
// register of every stack. fn reports whether it changed the register. A
// spilled register is copied before it changes, since stack snapshots share
// them.
func (s *verifierState) eachReg(fn func(r *regState) bool) {
	for _, f := range s.Frames {
		for i := range f.Regs {
			fn(&f.Regs[i])
		}
		for slot, sp := range f.Stack.spills {
			if sp == nil {
				continue
			}
			c := *sp
			if fn(&c) {
				f.Stack.spills[slot] = &c
			}
		}
	}
}

// resolveNull settles the pointers that share id: on the null path they
// become the scalar zero, on the other the pointer type without null.
func (s *verifierState) resolveNull(id uint32, isNull bool) {
	s.eachReg(func(r *regState) bool {
		if r.ID != id || !isOrNull(r.Type) {
			return false
		}
		if isNull {
			if r.Ref == id {
				// A lookup that found nothing holds no reference.
				s.dropRef(id)
			}
			*r = constScalar(0)
			return true
		}
		switch r.Type {
		case PtrToMapValueOrNull:
			r.Type = PtrToMapValue
			if isMapOfMaps(r.Map) {
				// The lookup in a map of maps finds an inner map.
				r.Type, r.Map, r.ID, r.Inner = ConstPtrToMap, r.Map.Inner, 0, true
			}
		case PtrToMemOrNull:
			r.Type = PtrToMem
		case PtrToBTFIDOrNull:
			r.Type = PtrToBTFID
			r.BTFWeak = false
		case PtrToSockCommonOrNull:
			r.Type = PtrToSockCommon
		case PtrToSocketOrNull:
			r.Type = PtrToSocket
		case PtrToTCPSockOrNull:
			r.Type = PtrToTCPSock
		}
		return true
	})
}

// proof says how much a pointer comparison proved about the packet.
type proof uint8

const (
	// proofNone proves nothing.
	proofNone proof = iota

	// proofClosed proves pkt+off <= end: off bytes are valid.
	proofClosed

	// proofOpen proves pkt+off < end: off+1 bytes are valid.
	proofOpen
)

// initialPacketPtr reports whether r is the unmodified packet pointer that a
// context load yields.
func initialPacketPtr(r *regState) bool {
	c, ok := r.Var.IsConst()
	return r.Type == PtrToPacket && r.ID == 0 && r.Off == 0 && ok && c == 0
}

// packetCompare decides what the comparison "dst op src" proves when it is
// taken and when it falls through, and for which pointer. The pointer is
// compared with its bound: pkt_end for a packet pointer, the packet start
// for a metadata pointer.
func packetCompare(op ebpf.JumpOp, dst, src *regState) (ptr *regState, taken, fall proof) {
	switch {
	case dst.Type == PtrToPacket && src.Type == PtrToPacketEnd,
		dst.Type == PtrToPacketMeta && initialPacketPtr(src):
		switch op {
		case ebpf.JumpGT:
			return dst, proofNone, proofClosed
		case ebpf.JumpGE:
			return dst, proofNone, proofOpen
		case ebpf.JumpLT:
			return dst, proofOpen, proofNone
		case ebpf.JumpLE:
			return dst, proofClosed, proofNone
		}
	case dst.Type == PtrToPacketEnd && src.Type == PtrToPacket,
		initialPacketPtr(dst) && src.Type == PtrToPacketMeta:
		switch op {
		case ebpf.JumpGT:
			return src, proofOpen, proofNone
		case ebpf.JumpGE:
			return src, proofClosed, proofNone
		case ebpf.JumpLT:
			return src, proofNone, proofClosed
		case ebpf.JumpLE:
			return src, proofNone, proofOpen
		}
	}
	return nil, proofNone, proofNone
}

// low32Known reports whether v's 64-bit bounds also bound its low 32 bits:
// v fits in 32 bits, or both ends share the high half and the low one.
func low32Known(v scalar.Scalar) bool {
	if v.UMax <= math.MaxUint32 {
		return true
	}
	return v.UMin>>32 == v.UMax>>32 && uint32(v.UMin) == uint32(v.UMax)
}

// grantRange records that p bytes beyond the packet pointer ptr are valid, on
// every pointer derived from the same base.
func (s *verifierState) grantRange(ptr regState, p proof, byUMax bool) {
	if byUMax {
		s.grantPktRange(ptr, p)
	}
	if p == proofNone || ptr.Off < 0 {
		return
	}
	n := int(ptr.Off)
	if p == proofOpen {
		if n == 0 {
			return
		}
		n++
	}
	if ptr.Var.UMax > maxPacketOff || int64(ptr.Var.UMax)+int64(ptr.Off) > maxPacketOff {
		return
	}
	s.eachReg(func(r *regState) bool {
		if r.Type != ptr.Type || r.ID != ptr.ID || r.Range >= n {
			return false
		}
		r.Range = n
		return true
	})
}

// grantPktRange is grantRange as Linux 7.1 and 7.2 compute it, for
// [regState.PktRange].
func (s *verifierState) grantPktRange(ptr regState, p proof) {
	n := ptr.PktOff.UMax
	if p == proofNone || n > maxPacketOff || n == 0 && p == proofOpen {
		return
	}
	if p == proofOpen {
		n++
	}
	s.eachReg(func(r *regState) bool {
		if r.Type != ptr.Type || r.ID != ptr.ID || r.PktRange >= n {
			return false
		}
		r.PktRange = n
		return true
	})
}

// isNotNull reports whether a pointer type is never null.
func isNotNull(t ValueType) bool {
	switch t {
	case PtrToMapValue, PtrToMapKey, PtrToMem, ConstPtrToMap:
		return true
	}
	return false
}

// isMapOfMaps reports whether m is a map whose values are maps.
func isMapOfMaps(m *MapSpec) bool {
	return m != nil && (m.Type == maps.TypeArrayOfMaps || m.Type == maps.TypeHashOfMaps)
}

// isSockPtr reports whether t points to a socket and is not null. From
// Linux 5.10 a comparison of such a pointer with zero takes one branch only.
func isSockPtr(t ValueType) bool {
	switch t {
	case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		return true
	}
	return false
}

// isZero reports whether r is the scalar zero.
func isZero(r *regState) bool {
	c, ok := r.Var.IsConst()
	return r.Type == Scalar && ok && c == 0
}

// condJump runs a conditional jump at pc. When both outcomes can happen it
// returns the state of the taken branch and leaves st on the fall-through.
func (w *walker) condJump(st *verifierState, in *ebpf.Instruction, pc int) (*verifierState, error) {
	f := st.cur()
	d := int(in.Dst)
	if w.condVisits == nil {
		w.condVisits = map[int]int{}
	}
	w.condVisits[pc]++
	if err := st.checkRegRead(d); err != nil {
		return nil, err
	}
	x := in.Op.Source() == ebpf.SourceX
	var src regState
	if x {
		if err := st.checkRegRead(int(in.Src)); err != nil {
			return nil, err
		}
		src = f.Regs[in.Src]
	} else {
		src = constScalar(uint64(int64(in.Imm)))
	}
	dst := f.Regs[d]
	if dst.Type == PtrToInsn || src.Type == PtrToInsn {
		return nil, notImpl("comparison of a jump table entry")
	}
	op := in.Op.JumpOp()
	is32 := in.Op.Class() == ebpf.ClassJMP32
	target := pc + 1 + int(in.Off)
	fall := pc + in.Slots()

	if dst.Type == Scalar && src.Type == Scalar {
		if _, c := dst.Var.IsConst(); x && in.Src == in.Dst && op != ebpf.JumpEQ && op != ebpf.JumpSET && !c && w.c.since(6, 12) && !w.c.since(6, 18) {
			// Linux 6.12 can trip over its own register invariants on the
			// branch of such a comparison that cannot be taken.
			return nil, notImpl("comparison of R%d with itself", d)
		}
		ta, tb, fa, fb, taken, fell := scalar.BranchWith(op, dst.Var, src.Var, is32, w.c.rel.quirks())
		// Each operand narrows the other.
		both := join(dst.Origin, src.Origin)
		set := func(s *verifierState, a, b scalar.Scalar, next int) {
			sf := s.cur()
			sf.Regs[d].Origin = both
			if x {
				sf.Regs[in.Src].Origin = both
			}
			sf.Regs[d].Var = a
			if x && in.Src != in.Dst {
				sf.Regs[in.Src].Var = b
			}
			s.syncLinked(d, w.c.linksAnyOffset())
			if x && in.Src != in.Dst {
				s.syncLinked(int(in.Src), w.c.linksAnyOffset())
			}
			s.InsnIdx = next
		}
		if is32 && taken != fell && !w.c.since(5, 7) && (!low32Known(dst.Var) || !low32Known(src.Var)) {
			// Before Linux 5.7 a 32-bit jump judges the low halves by the
			// 64-bit bounds alone, so it follows both branches unless
			// those bounds pin the halves down. The branch it cannot rule
			// out keeps the registers unrefined.
			if taken {
				fa, fb = dst.Var, src.Var
			} else {
				ta, tb = dst.Var, src.Var
			}
			taken, fell = true, true
		}
		if taken != fell {
			// The values decided which code is left out.
			both.needExact()
		}
		switch {
		case taken && fell:
			alt := st.clone()
			set(alt, ta, tb, target)
			set(st, fa, fb, fall)
			return alt, nil
		case taken:
			set(st, ta, tb, target)
		default:
			set(st, fa, fb, fall)
		}
		return nil, nil
	}

	src.need()
	dst.need()
	nullForm := !is32 && (op == ebpf.JumpEQ || op == ebpf.JumpNE) && isZero(&src) &&
		(!x || w.c.rel.nullByReg)
	switch {
	case nullForm && isOrNull(dst.Type):
		alt := st.clone()
		takenNull := op == ebpf.JumpEQ
		if dst.ID != 0 {
			alt.resolveNull(dst.ID, takenNull)
			st.resolveNull(dst.ID, !takenNull)
		}
		alt.InsnIdx, st.InsnIdx = target, fall
		return alt, nil
	case nullForm && dst.Type == PtrToBTFID && dst.Ref != 0:
		// A reference that is not null. If the kernel knows that, it cuts
		// the path where it is, on which the reference would leak; no
		// oracle run shows from which release it does.
		return nil, notImpl("null check of a reference to a kernel object that is not null")
	case nullForm && dst.Type == ConstPtrToMap && !w.c.since(6, 6) && !w.c.privileged:
		return nil, notImpl("null check of a map pointer in an unprivileged program")
	case nullForm && (isNotNull(dst.Type) && (dst.Type != ConstPtrToMap && dst.Type != PtrToMem || w.c.since(6, 6)) || isSockPtr(dst.Type) && w.c.since(5, 10)):
		cut := target
		if op == ebpf.JumpEQ {
			st.InsnIdx = fall
		} else {
			st.InsnIdx, cut = target, fall
		}
		if dst.Type == ConstPtrToMap {
			if w.mapCuts == nil {
				w.mapCuts, w.mapCutVisits = map[int]int{}, map[int]int{}
			}
			w.mapCuts[pc] = cut
			w.mapCutVisits[pc]++
		}
		return nil, nil
	}
	if !is32 {
		if ptr, tp, fp := packetCompare(op, &dst, &src); ptr != nil {
			pr := *ptr
			alt := st.clone()
			alt.grantRange(pr, tp, w.c.rangeByUMax())
			st.grantRange(pr, fp, w.c.rangeByUMax())
			alt.InsnIdx, st.InsnIdx = target, fall
			return alt, nil
		}
	}
	if !w.c.privileged && (dst.isPtr() || src.isPtr()) {
		r := d
		if !dst.isPtr() {
			r = int(in.Src)
		}
		return nil, errf(KindPointerArith, "R%d pointer comparison prohibited", r)
	}
	alt := st.clone()
	alt.InsnIdx, st.InsnIdx = target, fall
	if x && !is32 && (op == ebpf.JumpEQ || op == ebpf.JumpNE) && w.c.infersNotNull() {
		// Where two pointers are equal and one of them is known to be
		// non-null, the other is not null either.
		if id, ok := nonNullPeer(&dst, &src); ok {
			if op == ebpf.JumpEQ {
				alt.resolveNull(id, false)
			} else {
				st.resolveNull(id, false)
			}
		}
	}
	return alt, nil
}

// nonNullPeer returns the ID of the maybe-null pointer among a and b when the
// other one is a non-null pointer of the matching type with a bounded offset.
func nonNullPeer(a, b *regState) (uint32, bool) {
	if isOrNull(b.Type) {
		a, b = b, a
	}
	// Now a may be null, if either is.
	if !isOrNull(a.Type) || isOrNull(b.Type) || a.ID == 0 || b.Var.UMax >= maxVarOff {
		return 0, false
	}
	switch {
	case a.Type == PtrToMapValueOrNull && b.Type == PtrToMapValue:
		return a.ID, sameMap(a.Map, b.Map)
	case a.Type == PtrToMemOrNull && b.Type == PtrToMem,
		a.Type == PtrToSockCommonOrNull && b.Type == PtrToSockCommon,
		a.Type == PtrToSocketOrNull && b.Type == PtrToSocket,
		a.Type == PtrToTCPSockOrNull && b.Type == PtrToTCPSock:
		return a.ID, true
	}
	return 0, false
}

// exit runs EXIT. It reports whether the program ended.
func (w *walker) exit(st *verifierState) (bool, error) {
	f := st.cur()
	if st.Cur == 0 && w.inTimer {
		return true, w.exitTimer(st)
	}
	if st.Cur == 0 && w.root != nil {
		if len(st.Refs) > 0 {
			return false, notImpl("global function returns with references held")
		}
		return true, w.exitGlobal(st)
	}
	ret := f.Regs[0]
	if st.Lock.Map != nil {
		if st.Cur > 0 || w.root != nil {
			// Linux 6.6 lets a static subprogram run under a lock;
			// older releases refuse the call.
			return false, notImpl("return from a subprogram with a spin lock held")
		}
		return false, errf(KindHelper, "bpf_spin_unlock is missing")
	}
	if f.Callback {
		return false, w.exitCallback(st)
	}
	if st.Cur > 0 && len(st.Refs) > 0 {
		return false, notImpl("return from a subprogram with references held")
	}
	if st.Cur == 0 {
		if len(st.Refs) > 0 {
			r := st.Refs[0]
			return false, errf(KindHelper, "Unreleased reference id=%d alloc_insn=%d", r.ID, r.Insn)
		}
		if w.p.Type == progs.TypeLSM && w.trace != nil && w.trace.ret == 0 {
			// The hook returns nothing, so nothing looks at R0.
			return true, nil
		}
		if err := st.checkRegRead(0); err != nil {
			return false, err
		}
		if ret.isPtr() && !w.c.privileged {
			return false, errf(KindReturn, "R0 leaks addr as return value")
		}
		ret.need()
		return true, w.checkReturn(&ret)
	}
	if ret.Type == PtrToStack && ret.Frame == st.Cur {
		return false, errf(KindMemAccess, "cannot return stack pointer to the caller")
	}
	caller := st.Frames[st.Cur-1]
	if ret.Type == Scalar && w.g.tailCalls[f.Subprog] && w.c.since(6, 13) && !w.c.since(6, 18) {
		// A tail call replaces the frame of the subprogram, so the caller
		// gets what the program it jumped to returns.
		ret = unknownScalar()
	}
	caller.Regs[0] = ret
	for r := 1; r <= 5; r++ {
		caller.Regs[r] = notInit()
	}
	st.InsnIdx = f.CallSite + 1
	st.Frames = st.Frames[:st.Cur]
	st.Cur--
	return false, nil
}
