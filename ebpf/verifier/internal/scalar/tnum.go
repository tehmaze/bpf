package scalar

// Tnum is a tristate number: the bits set in Mask are unknown, every other
// bit equals the bit of Value. Value and Mask never share a set bit.
type Tnum struct {
	Value uint64
	Mask  uint64
}

// TnumConst returns the tnum of exactly v.
func TnumConst(v uint64) Tnum { return Tnum{Value: v} }

// TnumUnknown returns the tnum with every bit unknown.
func TnumUnknown() Tnum { return Tnum{Mask: ^uint64(0)} }

// Contains reports whether v is one of the values of t.
func (t Tnum) Contains(v uint64) bool { return v&^t.Mask == t.Value }
