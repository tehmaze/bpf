package scalar

import (
	"slices"
	"testing"
)

// gen builds an abstract scalar from fuzz input together with concrete values
// it is guaranteed to contain. kind picks the construction; v1 and v2 are the
// seed values and mask widens the known bits.
func gen(kind uint8, v1, v2, mask uint64) (Scalar, []uint64) {
	lo, hi := min(v1, v2), max(v1, v2)
	var s Scalar
	members := []uint64{v1, v2}
	switch kind % 9 {
	case 0:
		s, members = Const(v1), []uint64{v1}
	case 1:
		s = Const(v1).Join(Const(v2))
	case 2:
		s = Unknown()
		s.Var = Tnum{Value: v1 &^ mask, Mask: mask}
		members = []uint64{v1, v1 &^ mask, v1 | mask, v2&mask | v1&^mask}
	case 3:
		s = Unknown()
		s.UMin, s.UMax = lo, hi
	case 4:
		s = Unknown()
		s.SMin, s.SMax = min(int64(v1), int64(v2)), max(int64(v1), int64(v2))
	case 5:
		s = Unknown()
		s.U32Min, s.U32Max = min(uint32(v1), uint32(v2)), max(uint32(v1), uint32(v2))
	case 6:
		s = Unknown()
		s.S32Min, s.S32Max = min(int32(v1), int32(v2)), max(int32(v1), int32(v2))
	case 7:
		// A small bounded value, the common verifier case.
		m := mask&0xffff | 1
		s = Unknown()
		s.UMax = m
		members = []uint64{v1 & m, v2 & m, 0, m}
	case 8:
		// A small signed range around zero, as bounds checks on both
		// sides of a signed value leave behind.
		a, b := int64(int8(v1)), int64(int8(v2))
		s = Unknown()
		s.SMin, s.SMax = min(a, b), max(a, b)
		members = []uint64{uint64(a), uint64(b), 0, ^uint64(0)}
	}
	if n, ok := s.normalize(); ok {
		s = n
	}
	members = slices.DeleteFunc(members, func(v uint64) bool { return !s.Contains(v) })
	return s, members
}

// checkValid fails the test if s is not internally consistent.
func checkValid(t testing.TB, what string, s Scalar) {
	t.Helper()
	if !s.Valid() {
		t.Fatalf("%s is inconsistent: %+v", what, s)
	}
}

// pick returns members[i mod len], or fails the input when there are none.
func pick(t testing.TB, members []uint64, i uint8) uint64 {
	t.Helper()
	if len(members) == 0 {
		t.Skip("generator produced an empty set")
	}
	return members[int(i)%len(members)]
}
