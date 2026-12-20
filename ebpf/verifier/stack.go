package verifier

import (
	"fmt"
	"math/bits"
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
)

// stackState is the stack of one frame. Address a (a negative offset from
// the frame pointer) is byte -a-1 of the arrays, so slot k holds the
// addresses -8*(k+1) to -8*k-1.
//
// Alignment: with strict set an access whose offset is not a multiple of
// its size (for power-of-two sizes) is rejected; without it unaligned
// accesses are allowed, as for a privileged program. A pointer can only be
// spilled by an aligned 8-byte write either way. Writing a scalar of fewer
// than 8 bytes makes its bytes misc, or zero when the value is the
// constant zero; it does not record a narrow spill.
type stackState struct {
	kinds  []byteKind
	spills []*regState // per slot, set while the slot is spilled
	limit  int
	strict bool
	deep   int // deepest byte touched, as a positive distance from fp
}

// newStack returns an empty stack of limit bytes, rounded up to a slot.
func newStack(limit int, strict bool) stackState {
	limit = (limit + slotSize - 1) / slotSize * slotSize
	return stackState{
		kinds:  make([]byteKind, limit),
		spills: make([]*regState, limit/slotSize),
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
		v, ok := r.Var.IsConst()
		return ok && (v>>(8*uint(idx%slotSize)))&0xff == 0
	}
	return false
}

// demote turns a spilled slot into plain bytes, keeping known zeros.
func (s *stackState) demote(slot int) {
	if s.spills[slot] == nil {
		return
	}
	base := slot * slotSize
	for i := base; i < base+slotSize; i++ {
		if s.byteZeroKnown(i) {
			s.kinds[i] = byteZero
		} else {
			s.kinds[i] = byteMisc
		}
	}
	s.spills[slot] = nil
}

// write stores val of size bytes at off, on behalf of register reg. zero
// states that val is the constant zero, which a narrow scalar write
// records as known zero bytes.
func (s *stackState) write(reg, off, size int, val regState, zero bool) error {
	if err := s.check(reg, off, size, true); err != nil {
		return err
	}
	if val.Type == NotInit {
		return &Error{Insn: -1, Msg: fmt.Sprintf("R%d !read_ok", reg), Kind: KindUninit}
	}
	aligned8 := size == slotSize && off%slotSize == 0
	if val.isPtr() && !aligned8 {
		return &Error{Insn: -1, Msg: "invalid size of register spill", Kind: KindMemAccess}
	}
	for a := off; a < off+size; a++ {
		s.demote(s.slotOf(a))
	}
	if aligned8 {
		slot := s.slotOf(off)
		r := val
		s.spills[slot] = &r
		base := slot * slotSize
		for i := base; i < base+slotSize; i++ {
			s.kinds[i] = byteSpill
		}
		return nil
	}
	k := byteMisc
	if zero {
		k = byteZero
	}
	for a := off; a < off+size; a++ {
		s.kinds[-a-1] = k
	}
	return nil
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
	if size == slotSize && off%slotSize == 0 {
		if r := s.spills[s.slotOf(off)]; r != nil {
			return *r, nil
		}
	}
	allZero := true
	for k := range size {
		idx := -(off + k) - 1
		if s.kinds[idx] == byteInvalid {
			return regState{}, &Error{
				Insn: -1,
				Msg:  fmt.Sprintf("invalid read from stack off %d+%d size %d", off, k, size),
				Kind: KindUninit,
			}
		}
		if s.kinds[idx] == byteSpill && s.spills[idx/slotSize].isPtr() {
			return regState{}, &Error{Insn: -1, Msg: "invalid size of register fill", Kind: KindMemAccess}
		}
		if !s.byteZeroKnown(idx) {
			allZero = false
		}
	}
	if allZero {
		return constScalar(0), nil
	}
	first, last := s.slotOf(off), s.slotOf(off+size-1)
	if first == last && s.spills[first] != nil {
		if v, ok := s.spills[first].Var.IsConst(); ok {
			shift := uint(off + (first+1)*slotSize)
			v >>= 8 * shift
			if size < slotSize {
				v &= uint64(1)<<(8*uint(size)) - 1
			}
			return constScalar(v), nil
		}
	}
	r := unknownScalar()
	r.Var = sizedUnknown(size)
	return r, nil
}

// covers reports whether every stack cur may hold is explored from old.
func (old *stackState) covers(cur *stackState, ids map[uint32]uint32) bool {
	if old.limit != cur.limit {
		return false
	}
	for slot, or := range old.spills {
		if or != nil {
			cr := cur.spills[slot]
			if cr == nil || !regCovers(or, cr, ids) {
				return false
			}
			continue
		}
		base := slot * slotSize
		for i := base; i < base+slotSize; i++ {
			switch old.kinds[i] {
			case byteInvalid:
			case byteMisc:
				if cur.kinds[i] == byteInvalid ||
					(cur.kinds[i] == byteSpill && cur.spills[slot].isPtr()) {
					return false
				}
			case byteZero:
				if !cur.byteZeroKnown(i) {
					return false
				}
			}
		}
	}
	return true
}
