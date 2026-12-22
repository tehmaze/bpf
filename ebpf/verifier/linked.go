package verifier

import (
	"math"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// linkKind is how a scalar relates to the base value that its ID names.
// Scalars that share an ID are all derived from one value, so a branch that
// narrows one of them narrows the others.
type linkKind uint8

const (
	// linkEqual means the scalar equals the base.
	linkEqual linkKind = iota

	// linkAdd64 means the scalar is the base plus Off.
	linkAdd64

	// linkAdd32 means the scalar is the low 32 bits of the base plus Off,
	// zero-extended, which is what a 32-bit addition makes.
	linkAdd32
)

// linkAfterALU decides what ID and link a scalar keeps after dst op= src.
// dst is the register as it was before the operation. A constant addition or
// subtraction on a linked scalar keeps the link and records the constant, the
// first time only; anything else ends it.
func (w *walker) linkAfterALU(dst, src *regState, op ebpf.ALUOp, is64 bool) (id uint32, link linkKind, off int32) {
	if dst.ID == 0 || dst.Link != linkEqual || (op != ebpf.ALUAdd && op != ebpf.ALUSub) || !w.c.linksScalars() {
		return 0, linkEqual, 0
	}
	c, ok := src.Var.IsConst()
	if !ok || src.Type != Scalar {
		return 0, linkEqual, 0
	}
	var v int64
	if is64 {
		v = int64(c)
	} else {
		v = int64(int32(uint32(c)))
	}
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, linkEqual, 0
	}
	if op == ebpf.ALUSub {
		if v == math.MinInt32 {
			return 0, linkEqual, 0
		}
		v = -v
	}
	switch {
	case w.c.linksAnyOffset():
	case w.c.linksOffsets() && is64 && op == ebpf.ALUAdd && v > 0:
	default:
		return 0, linkEqual, 0
	}
	if is64 {
		return dst.ID, linkAdd64, int32(v)
	}
	return dst.ID, linkAdd32, int32(v)
}

// relate returns what the known scalar k says about t, which shares its ID:
// t's value limited to what follows from k. ok is false when k tells
// nothing, or when the relation would give an impossible value.
func relate(k, t *regState) (scalar.Scalar, bool) {
	var derived scalar.Scalar
	switch {
	case k.Link == linkEqual && t.Link == linkEqual:
		derived = k.Var
	case k.Link == linkEqual && t.Link == linkAdd64:
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(int64(t.Off))), true)
	case k.Link == linkAdd64 && t.Link == linkEqual:
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(-int64(k.Off))), true)
	case k.Link == linkAdd64 && t.Link == linkAdd64:
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(int64(t.Off)-int64(k.Off))), true)
	case k.Link == linkEqual && t.Link == linkAdd32:
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(int64(t.Off))), false)
	case k.Link == linkAdd32 && t.Link == linkAdd32:
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(int64(t.Off)-int64(k.Off))), false)
	case k.Link == linkAdd32 && t.Link == linkEqual && t.Var.UMax <= math.MaxUint32:
		// k holds the low half of the base moved by Off, and t, which has
		// no upper half, is that base.
		derived = scalar.ALU(ebpf.ALUAdd, k.Var, scalar.Const(uint64(-int64(k.Off))), false)
	default:
		return t.Var, false
	}
	return t.Var.Meet(derived)
}

// syncLinked narrows every scalar that shares the ID of register r in the
// running frame to what the new bounds of r imply. A kernel that keeps no
// ID on the scalars it narrows through an offset (keepID false) separates
// them from the group.
func (s *verifierState) syncLinked(r int, keepID bool) {
	k := s.cur().Regs[r]
	if k.Type != Scalar || k.ID == 0 {
		return
	}
	s.eachReg(func(t *regState) bool {
		if t.Type != Scalar || t.ID != k.ID {
			return false
		}
		v, ok := relate(&k, t)
		if !ok || v == t.Var {
			return false
		}
		t.Var, t.Origin = v, join(t.Origin, k.Origin)
		if !keepID && (k.Link != linkEqual || t.Link != linkEqual) {
			t.ID, t.Link, t.Off = 0, linkEqual, 0
		}
		return true
	})
}

// unlink drops the scalar IDs of st that only one register or slot holds, as
// Linux 7.0 and later do whenever they store a state. A copy that is read back
// from the stack after that is no longer narrowed together with the slot. snap
// is st without the registers that are never read again, which Linux 7.1 and
// later do not count.
func (w *walker) unlink(st, snap *verifierState) {
	if !w.c.since(7, 0) {
		return
	}
	if !w.c.since(7, 1) {
		st.clearSingularIDs()
		return
	}
	held := map[uint32]bool{}
	snap.eachReg(func(r *regState) bool {
		if r.Type == Scalar {
			held[r.ID] = true
		}
		return false
	})
	st.eachReg(func(r *regState) bool {
		if r.Type != Scalar || r.ID == 0 || held[r.ID] {
			return false
		}
		r.ID, r.Link, r.Off = 0, linkEqual, 0
		return true
	})
}

// clearSingularIDs drops the scalar IDs that only one register or slot
// holds, which relate it to nothing.
func (s *verifierState) clearSingularIDs() {
	count := map[uint32]int{}
	s.eachReg(func(r *regState) bool {
		if r.Type == Scalar && r.ID != 0 {
			count[r.ID]++
		}
		return false
	})
	s.eachReg(func(r *regState) bool {
		if r.Type != Scalar || r.ID == 0 || count[r.ID] > 1 {
			return false
		}
		r.ID, r.Link, r.Off = 0, linkEqual, 0
		return true
	})
}
