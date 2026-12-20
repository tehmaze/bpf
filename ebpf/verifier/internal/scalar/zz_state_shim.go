package scalar

// Within reports whether every value of s is also a value of o. It is
// conservative: it compares the tnum and all four ranges field by field.
func (s Scalar) Within(o Scalar) bool {
	return s.Var.Value&^o.Var.Mask == o.Var.Value &&
		s.Var.Mask&^o.Var.Mask == 0 &&
		s.SMin >= o.SMin && s.SMax <= o.SMax &&
		s.UMin >= o.UMin && s.UMax <= o.UMax &&
		s.S32Min >= o.S32Min && s.S32Max <= o.S32Max &&
		s.U32Min >= o.U32Min && s.U32Max <= o.U32Max
}

// IsConst returns the value of s and true when s holds exactly one value.
func (s Scalar) IsConst() (uint64, bool) {
	return s.Var.Value, s.Var.Mask == 0
}
