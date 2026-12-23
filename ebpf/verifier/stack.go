package verifier

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// slotSize is the size of one stack slot, the unit of a register spill.
const slotSize = 8

// byteKind is what the verifier knows about one stack byte.
type byteKind = uint8

const (
	// byteInvalid was never written.
	byteInvalid byteKind = iota

	// byteMisc was written with something that is not a pointer; its
	// value is unknown.
	byteMisc

	// byteZero is known to hold zero.
	byteZero

	// byteSpill is part of a spilled register. All eight bytes of a slot
	// are spill or none are.
	byteSpill

	// byteIter is part of an open-coded iterator. All eight bytes of a
	// slot are iterator or none are, and the slot's stackObj describes
	// it.
	byteIter

	// byteDynptr is part of a dynptr, which takes two slots. All eight
	// bytes of a slot are dynptr or none are, and the slot's stackObj
	// describes it.
	byteDynptr
)

// stackState is the stack of one frame. Address a (a negative offset from
// the frame pointer) is byte -a-1 of the arrays, so slot k holds the
// addresses -8*(k+1) to -8*k-1.
//
// Alignment: with strict set an access whose offset is not a multiple of
// its size (for power-of-two sizes) is rejected; without it unaligned
// accesses are allowed, as for a privileged program. A pointer can only be
// spilled by an aligned 8-byte write either way. Whether a scalar of fewer
// than 8 bytes, or a zero, is recorded as a spill or as misc or zero bytes
// depends on the target kernel.
type stackState struct {
	kinds  []byteKind
	spills []*regState // per slot, set while the slot is spilled
	sizes  []uint8     // per slot, the bytes the spill covers, from the lowest address
	objs   []stackObj  // per slot, the iterator or dynptr it holds; nil until one does
	slots  []*origin   // per slot, the stored states whose contents of the slot are still there
	limit  int
	strict bool
	deep   int // deepest byte touched, as a positive distance from fp
	opts   stackOpts
}

// stackOpts are the behaviours that depend on the target kernel.
type stackOpts struct {
	// boundSpill keeps a scalar written at the start of a slot when something
	// is known about its value. Before Linux 5.10 only a constant that fills
	// the slot stays known.
	boundSpill bool

	// unknownSpill keeps an 8 byte spill of a scalar about which nothing is
	// known, so that it stays linked to its copies. Linux 5.10 to 6.6 only
	// remember that the slot holds data.
	unknownSpill bool

	// forgetZeros makes the zeros of a slot unknown when a scalar is stored in
	// 1, 2 or 4 bytes at its start. Linux 5.10 to 6.1 keep them next to a
	// value about which nothing is known. That cannot be followed: a state
	// with such a value covers one with a known value, for which the kernel
	// refuses a program that relies on the zeros.
	forgetZeros bool

	// narrowSpill keeps any scalar written by a 1, 2 or 4 byte store, and
	// the ID it has.
	narrowSpill bool

	// wideFill lets a read that is narrower than a spill return the low part
	// of the spilled value.
	wideFill bool

	// mixedZero lets a read that covers the bytes of a zero spill and other
	// bytes count the spilled ones as zero. Linux 6.6 to 7.2 count them as
	// unknown.
	mixedZero bool

	// keepZero keeps the zero bytes next to a narrow spill when another
	// narrow spill replaces it. Without it they become misc.
	keepZero bool

	// bufferSpill keeps a pointer to a tracepoint buffer stored on the
	// stack as a spill. Before Linux 7.3 its bytes become plain data.
	bufferSpill bool

	// insnSpill keeps a jump table entry stored on the stack as a spill.
	// Before Linux 7.3 its bytes become plain data, and the register that
	// reads them back holds an unknown scalar.
	insnSpill bool
}

// newStack returns an empty stack of limit bytes, rounded up to a slot.
func newStack(limit int, strict bool) stackState {
	limit = (limit + slotSize - 1) / slotSize * slotSize
	return stackState{
		kinds:  make([]byteKind, limit),
		spills: make([]*regState, limit/slotSize),
		sizes:  make([]uint8, limit/slotSize),
		slots:  make([]*origin, limit/slotSize),
		limit:  limit,
		strict: strict,
	}
}

// clone returns an independent copy. Spilled registers are never mutated
// in place, so the copy shares them.
func (s stackState) clone() stackState {
	c := s
	c.kinds = append([]byteKind(nil), s.kinds...)
	c.spills = append([]*regState(nil), s.spills...)
	c.sizes = append([]uint8(nil), s.sizes...)
	c.objs = append([]stackObj(nil), s.objs...)
	c.slots = append([]*origin(nil), s.slots...)
	return c
}

// depth returns the deepest stack byte any access touched, as a distance
// from the frame pointer.
func (s *stackState) depth() int { return s.deep }

func (s *stackState) slotOf(addr int) int { return (-addr - 1) / slotSize }

// check validates the range of an access and records its depth.
func (s *stackState) check(reg, off, size int, write bool) error {
	verb := "read from"
	if write {
		verb = "write to"
	}
	if size <= 0 || off >= 0 || off+size > 0 || off < -s.limit {
		return &Error{
			Insn: -1,
			Msg:  fmt.Sprintf("invalid %s stack R%d off=%d size=%d", verb, reg, off, size),
			Kind: KindMemAccess,
		}
	}
	if s.strict && bits.OnesCount(uint(size)) == 1 && off%size != 0 {
		return &Error{
			Insn: -1,
			Msg:  fmt.Sprintf("misaligned stack access off %d+0 size %d", off, size),
			Kind: KindMemAccess,
		}
	}
	s.deep = max(s.deep, -off)
	return nil
}

// byteZeroKnown reports whether the byte at idx is known to be zero.
func (s *stackState) byteZeroKnown(idx int) bool {
	switch s.kinds[idx] {
	case byteZero:
		return true
	case byteSpill:
		r := s.spills[idx/slotSize]
		if r.Type != Scalar {
			return false
		}
		// The kernel knows the bytes of a spill to be zero only when the
		// whole spilled value is zero, not the zero bytes of another
		// constant.
		v, ok := r.Var.IsConst()
		return ok && v == 0
	}
	return false
}

// mixesSpill reports whether the size bytes at off hold both spilled bytes
// and bytes of another kind.
func (s *stackState) mixesSpill(off, size int) bool {
	spill, other := false, false
	for k := range size {
		if s.kinds[-(off+k)-1] == byteSpill {
			spill = true
		} else {
			other = true
		}
	}
	return spill && other
}

// demote turns a slot that holds a spill into plain bytes. Nothing is known
// about them afterwards, not even about zeros stored next to a narrow spill.
func (s *stackState) demote(slot int) {
	if s.spills[slot] == nil {
		return
	}
	s.forget(slot)
	s.spills[slot] = nil
	s.sizes[slot] = 0
}

// unspill makes the bytes of a spill misc and keeps the zeros next to it.
func (s *stackState) unspill(slot int) {
	base := slot * slotSize
	for i := base; i < base+slotSize; i++ {
		if s.kinds[i] == byteSpill {
			s.kinds[i] = byteMisc
		}
	}
	s.spills[slot] = nil
	s.sizes[slot] = 0
}

// forget makes the spilled and the zero bytes of a slot misc.
func (s *stackState) forget(slot int) {
	base := slot * slotSize
	for i := base; i < base+slotSize; i++ {
		if k := s.kinds[i]; k == byteSpill || k == byteZero {
			s.kinds[i] = byteMisc
		}
	}
}

// clobber drops what is known about the bytes from lo to end, without making
// bytes readable that were never written.
func (s *stackState) clobber(lo, end int) {
	for a := lo; a < end; a++ {
		s.demote(s.slotOf(a))
		if i := -a - 1; s.kinds[i] == byteZero {
			s.kinds[i] = byteMisc
		}
	}
}

// write stores val of size bytes at off, on behalf of register reg. zero
// states that the target kernel records val, the constant zero, as zero
// bytes instead of a spill.
func (s *stackState) write(reg, off, size int, val regState, zero bool) error {
	if err := s.check(reg, off, size, true); err != nil {
		return err
	}
	if val.Type == NotInit {
		return &Error{Insn: -1, Msg: fmt.Sprintf("R%d !read_ok", reg), Kind: KindUninit}
	}
	if s.holdsObj(off, off+size) {
		return notImpl("store to the stack slot of an iterator or a dynptr")
	}
	s.replace(off, size)
	aligned8 := size == slotSize && off%slotSize == 0
	spillable := val.isPtr() && (val.Type != PtrToTPBuffer || s.opts.bufferSpill) &&
		(val.Type != PtrToInsn || s.opts.insnSpill)
	if spillable && !aligned8 {
		return &Error{Insn: -1, Msg: "invalid size of register spill", Kind: KindMemAccess}
	}
	narrow := !zero && val.Type == Scalar && off%slotSize == 0 && size < slotSize && s.narrowAllowed(&val)
	if narrow && s.opts.keepZero {
		s.unspill(s.slotOf(off))
	} else {
		for a := off; a < off+size; a++ {
			s.demote(s.slotOf(a))
		}
	}
	if aligned8 && !zero && (spillable || !val.isPtr() && s.slotAllowed(&val)) {
		slot := s.slotOf(off)
		r := val
		s.spills[slot] = &r
		s.sizes[slot] = slotSize
		base := slot * slotSize
		for i := base; i < base+slotSize; i++ {
			s.kinds[i] = byteSpill
		}
		return nil
	}
	if narrow {
		slot := s.slotOf(off)
		if !s.opts.narrowSpill {
			// Linux 5.10 to 6.1 forget the zeros next to the spill.
			s.forget(slot)
			val.ID = 0
		}
		r := narrowSpilled(val, size)
		r.Cut = r.Var != val.Var
		s.spills[slot] = &r
		s.sizes[slot] = uint8(size)
		base := slot * slotSize
		for i := base + slotSize - size; i < base+slotSize; i++ {
			s.kinds[i] = byteSpill
		}
		return nil
	}
	if !zero && off%slotSize == 0 && size < slotSize && s.opts.forgetZeros && val.Type == Scalar {
		s.forget(s.slotOf(off))
	}
	k := byteMisc
	if v, ok := val.Var.IsConst(); zero || val.Type == Scalar && ok && v == 0 {
		// The value moves into the kind of the bytes, which always counts.
		val.need()
		k = byteZero
	}
	for a := off; a < off+size; a++ {
		s.kinds[-a-1] = k
	}
	return nil
}

// zeroWord reports whether the four bytes at off are known to be zero, for a
// helper that reads them.
func (s *stackState) zeroWord(off int) bool {
	if off > -4 || -off > s.limit {
		return false
	}
	for a := off; a < off+4; a++ {
		if !s.byteZeroKnown(-a - 1) {
			return false
		}
	}
	s.needSpills(off, 4)
	return true
}

// slotAllowed reports whether an 8 byte write of the scalar v is kept as a
// spill.
func (s *stackState) slotAllowed(v *regState) bool {
	_, ok := v.Var.IsConst()
	return ok || s.opts.unknownSpill || s.opts.boundSpill && v.Var != unknownScalar().Var
}

// use records that the program relies on the contents of the size bytes at
// off: it reads them, or what it may do depends on them.
func (s *stackState) use(off, size int) {
	if size <= 0 {
		return
	}
	for slot := s.slotOf(off + size - 1); slot <= s.slotOf(off); slot++ {
		s.slots[slot].need()
	}
}

// replace records that the size bytes at off are overwritten, after which the
// earlier contents of the slots they fill can no longer be read.
func (s *stackState) replace(off, size int) {
	for slot := s.slotOf(off + size - 1); slot <= s.slotOf(off); slot++ {
		if lo := -(slot + 1) * slotSize; off <= lo && lo+slotSize <= off+size {
			s.slots[slot] = nil
		}
	}
}

// written reports whether any byte of slot was ever written.
func (s *stackState) written(slot int) bool {
	return binary.NativeEndian.Uint64(s.kinds[slot*slotSize:]) != 0
}

// unused reports whether nothing read the contents that slot has in the
// stored state s.
func (s *stackState) unused(slot int) bool {
	return s.slots[slot] != nil && !s.slots[slot].needed && s.obj(slot) == stackObj{}
}

// isData reports whether slot was written as a whole and holds no pointer,
// iterator or dynptr.
func (s *stackState) isData(slot int) bool {
	for _, k := range s.kinds[slot*slotSize : (slot+1)*slotSize] {
		switch k {
		case byteInvalid, byteIter, byteDynptr:
			return false
		}
	}
	return s.spills[slot] == nil || s.spills[slot].Type == Scalar
}

// needSpills records that a check relied on the scalars spilled in the size
// bytes at off.
func (s *stackState) needSpills(off, size int) {
	for slot := s.slotOf(off + size - 1); slot <= s.slotOf(off); slot++ {
		if r := s.spills[slot]; r != nil {
			r.need()
		}
	}
}

// hasZero reports whether slot has bytes that are known to be zero without
// being spilled.
func (s *stackState) hasZero(slot int) bool {
	return bytes.IndexByte(s.kinds[slot*slotSize:(slot+1)*slotSize], byteZero) >= 0
}

// narrowAllowed reports whether a 1, 2 or 4 byte write of the scalar v is
// kept as a spill.
func (s *stackState) narrowAllowed(v *regState) bool {
	if s.opts.narrowSpill {
		return true
	}
	return s.opts.boundSpill && v.Var != unknownScalar().Var
}

// narrowSpilled is the register that a write of its low size bytes leaves in
// a slot: the value zero-extended from size bytes. It keeps the ID of v when
// that loses nothing.
func narrowSpilled(v regState, size int) regState {
	mask := uint64(1)<<(8*uint(size)) - 1
	if v.Var.UMax <= mask {
		return v
	}
	return regState{Type: Scalar, Var: scalar.ALU(ebpf.ALUAnd, v.Var, scalar.Const(mask), true), Origin: v.Origin}
}

// read loads size bytes at off on behalf of register reg.
//
// A full aligned read of a spilled register returns it. Any other read of
// a spilled pointer fails with "invalid size of register fill". A narrow
// read inside a spilled scalar yields the truncated constant when the
// spill is a constant, else an unknown scalar of that size. Misc bytes read
// as an unknown scalar of the load size, known zero bytes as constant 0.
// A byte that was never written fails with "invalid read from stack off
// %d+%d size %d", where the second number is the index of the first
// unwritten byte within the access.
func (s *stackState) read(reg, off, size int) (regState, error) {
	if err := s.check(reg, off, size, false); err != nil {
		return regState{}, err
	}
	s.use(off, size)
	if off%slotSize == 0 {
		slot := s.slotOf(off)
		if r := s.spills[slot]; r != nil {
			switch m := int(s.sizes[slot]); {
			case size == m:
				v := *r
				v.Cut = false
				return v, nil
			case size < m && s.opts.wideFill && r.Type == Scalar:
				v := narrowSpilled(*r, size)
				v.Cut = false
				return v, nil
			}
		}
	}
	allZero := true
	mixed := !s.opts.mixedZero && s.mixesSpill(off, size)
	for k := range size {
		idx := -(off + k) - 1
		if b := s.kinds[idx]; b == byteInvalid || b == byteIter || b == byteDynptr {
			return regState{}, &Error{
				Insn: -1,
				Msg:  fmt.Sprintf("invalid read from stack off %d+%d size %d", off, k, size),
				Kind: KindUninit,
			}
		}
		if s.kinds[idx] == byteSpill && s.spills[idx/slotSize].isPtr() {
			return regState{}, &Error{Insn: -1, Msg: "invalid size of register fill", Kind: KindMemAccess}
		}
		if !s.byteZeroKnown(idx) || mixed && s.kinds[idx] == byteSpill {
			allZero = false
		}
	}
	if allZero {
		s.needSpills(off, size)
		return constScalar(0), nil
	}
	r := unknownScalar()
	r.Var = sizedUnknown(size)
	return r, nil
}

// covers reports whether every stack cur may hold is explored from old. Unless
// exact is set, the slots that no path from old read do not count.
func (old *stackState) covers(cur *stackState, ids map[uint32]uint32, exact bool) bool {
	if old.limit != cur.limit {
		return false
	}
	for slot, or := range old.spills {
		if !exact && old.unused(slot) && cur.obj(slot) == (stackObj{}) {
			continue
		}
		if !exact && or != nil && or.replaceable(or) && old.sizes[slot] == slotSize && cur.isData(slot) {
			// Data in place of a scalar whose value nothing relied on.
			continue
		}
		if oi, ci := old.obj(slot), cur.obj(slot); oi.Ref != 0 &&
			(oi.Drained != ci.Drained || oi.Iter != ci.Iter || !idCovers(oi.Ref, ci.Ref, ids)) ||
			oi.Dyn != 0 && (oi.Dyn != ci.Dyn || oi.First != ci.First || !idCovers(oi.DID, ci.DID, ids)) {
			return false
		}
		if or != nil {
			cr := cur.spills[slot]
			if cr == nil || cur.sizes[slot] != old.sizes[slot] ||
				(exact || !or.replaceable(cr)) && !regCovers(or, cr, ids) {
				return false
			}
		}
		base := slot * slotSize
		for i := base; i < base+slotSize; i++ {
			if k := cur.kinds[i]; (k == byteIter || k == byteDynptr) && old.kinds[i] != k {
				// A path from old may read these bytes as data, which
				// a program may not do with an iterator or a dynptr.
				return false
			}
			switch old.kinds[i] {
			case byteInvalid:
			case byteMisc:
				if cur.kinds[i] == byteInvalid ||
					(cur.kinds[i] == byteSpill && cur.spills[slot].isPtr()) {
					return false
				}
			case byteZero:
				// A load of a spilled zero and the zeros next to it
				// together gives an unknown value on some releases.
				if !cur.byteZeroKnown(i) || !cur.opts.mixedZero && cur.kinds[i] == byteSpill && cur.mixesSpill(-base-slotSize, slotSize) {
					return false
				}
			}
		}
	}
	return true
}

// obj returns the object in slot, the zero stackObj when there is none.
func (s *stackState) obj(slot int) stackObj {
	if s.objs == nil {
		return stackObj{}
	}
	return s.objs[slot]
}

// setObj puts the object it in slot.
func (s *stackState) setObj(slot int, it stackObj) {
	if s.objs == nil {
		s.objs = make([]stackObj, len(s.spills))
	}
	s.objs[slot] = it
}

// holdsObj reports whether any of the bytes from lo to end belongs to an
// iterator or a dynptr.
func (s *stackState) holdsObj(lo, end int) bool {
	for a := lo; a < end; a++ {
		if i := -a - 1; i >= 0 && i < len(s.kinds) && (s.kinds[i] == byteIter || s.kinds[i] == byteDynptr) {
			return true
		}
	}
	return false
}
