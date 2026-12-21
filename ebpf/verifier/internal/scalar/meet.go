package scalar

// Meet returns a scalar holding the values that both s and o hold. ok is
// false when there is none.
func (s Scalar) Meet(o Scalar) (r Scalar, ok bool) {
	if s.Var.Disjoint(o.Var) {
		return s, false
	}
	r = Scalar{
		Var:  s.Var.Intersect(o.Var),
		SMin: max(s.SMin, o.SMin), SMax: min(s.SMax, o.SMax),
		UMin: max(s.UMin, o.UMin), UMax: min(s.UMax, o.UMax),
		S32Min: max(s.S32Min, o.S32Min), S32Max: min(s.S32Max, o.S32Max),
		U32Min: max(s.U32Min, o.U32Min), U32Max: min(s.U32Max, o.U32Max),
	}
	return r.normalize()
}
