package scalar

const (
	sign64 = uint64(1) << 63
	sign32 = uint32(1) << 31
	lo32   = uint64(0xffffffff)
)

// normalize propagates what each of the views of s knows into the others
// until nothing changes: the known bits bound the ranges, the ranges fix
// known bits, the signed and unsigned ranges narrow each other where they do
// not straddle the sign boundary, and the 64-bit and 32-bit views meet where
// the upper half is determined. ok is false when s holds no value.
func (s Scalar) normalize() (r Scalar, ok bool) {
	for range 4 {
		old := s

		// Known bits bound the 64-bit ranges.
		v, m := s.Var.Value, s.Var.Mask
		s.UMin = max(s.UMin, v)
		s.UMax = min(s.UMax, v|m)
		s.SMin = max(s.SMin, int64(v|m&sign64))
		s.SMax = min(s.SMax, int64((v|m)&^sign64|v&sign64))

		// Known bits bound the 32-bit ranges.
		v32, m32 := uint32(v), uint32(m)
		s.U32Min = max(s.U32Min, v32)
		s.U32Max = min(s.U32Max, v32|m32)
		s.S32Min = max(s.S32Min, int32(v32|m32&sign32))
		s.S32Max = min(s.S32Max, int32((v32|m32)&^sign32|v32&sign32))

		// Signed and unsigned ranges that do not straddle the sign boundary
		// order values the same way.
		if s.UMin>>63 == s.UMax>>63 {
			s.SMin = max(s.SMin, int64(s.UMin))
			s.SMax = min(s.SMax, int64(s.UMax))
		}
		if (s.SMin < 0) == (s.SMax < 0) {
			s.UMin = max(s.UMin, uint64(s.SMin))
			s.UMax = min(s.UMax, uint64(s.SMax))
		}
		if s.U32Min>>31 == s.U32Max>>31 {
			s.S32Min = max(s.S32Min, int32(s.U32Min))
			s.S32Max = min(s.S32Max, int32(s.U32Max))
		}
		if (s.S32Min < 0) == (s.S32Max < 0) {
			s.U32Min = max(s.U32Min, uint32(s.S32Min))
			s.U32Max = min(s.U32Max, uint32(s.S32Max))
		}

		// A 64-bit range whose bounds share their upper half bounds the
		// low half.
		if s.UMin>>32 == s.UMax>>32 {
			s.U32Min = max(s.U32Min, uint32(s.UMin))
			s.U32Max = min(s.U32Max, uint32(s.UMax))
		}
		if uint64(s.SMin)>>32 == uint64(s.SMax)>>32 && s.SMin <= s.SMax {
			s.U32Min = max(s.U32Min, uint32(s.SMin))
			s.U32Max = min(s.U32Max, uint32(s.SMax))
		}
		// A known upper half bounds the 64-bit range by the low half.
		if s.Var.Mask>>32 == 0 {
			hi := s.Var.Value &^ lo32
			s.UMin = max(s.UMin, hi|uint64(s.U32Min))
			s.UMax = min(s.UMax, hi|uint64(s.U32Max))
		}

		// Ranges fix the bits they agree on.
		if s.UMin > s.UMax || s.SMin > s.SMax || s.U32Min > s.U32Max || s.S32Min > s.S32Max {
			return s, false
		}
		r64 := Range(s.UMin, s.UMax)
		r32 := Range(uint64(s.U32Min), uint64(s.U32Max))
		r32.Mask |= ^lo32
		for _, t := range [...]Tnum{r64, r32} {
			if s.Var.Disjoint(t) {
				return s, false
			}
			s.Var = s.Var.Intersect(t)
		}

		if s == old {
			break
		}
	}
	if s.UMin > s.UMax || s.SMin > s.SMax || s.U32Min > s.U32Max || s.S32Min > s.S32Max {
		return s, false
	}
	return s, true
}
