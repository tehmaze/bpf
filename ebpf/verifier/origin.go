package verifier

// origin tells which stored states a scalar was computed from. A register
// that holds a scalar points to one, and so does each scalar in a stored
// state. When the value of a scalar decides whether the program is safe, need
// marks every stored scalar that it came from. The stored scalars left
// unmarked once all paths from their state have ended had no influence, so a
// later state may hold any scalar in their place and still be pruned.
//
// A stack slot has an origin of its own, which is needed once the program reads
// the slot. Overwriting the whole slot ends it.
//
// The origins form a graph that points back in time: a copy keeps the origin
// of its source, an operation on two scalars joins theirs, and a stored state
// puts a new origin between the value before and after it.
type origin struct {
	// from are the origins of the values this one was computed from. Either
	// may be nil.
	from [2]*origin

	// later is the origin of the same value in a path that ended at the stored
	// state this origin is in, while paths from that state were still open.
	later *origin

	// needed says that a safety check relied on the value, or for a stack
	// slot that the program read it.
	needed bool

	// exact says that the value went into the offset of a pointer or decided
	// which branch of a jump is left out. The kernel keeps track of such a
	// value from one iteration of a loop to the next.
	exact bool
}

// join returns the origin of a value computed from values with origins a and
// b. An origin that is exact already has nothing left to pass on.
func join(a, b *origin) *origin {
	switch {
	case a == b || b == nil || b.exact:
		return a
	case a == nil || a.exact:
		return b
	}
	return &origin{from: [2]*origin{a, b}}
}

// need records that a safety check relied on the value o belongs to, and so
// on every value it was computed from.
func (o *origin) need() {
	if o == nil || o.needed {
		return
	}
	o.needed = true
	todo := []*origin{o}
	for len(todo) > 0 {
		o := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, f := range [...]*origin{o.from[0], o.from[1], o.later} {
			if f != nil && !f.needed {
				f.needed = true
				todo = append(todo, f)
			}
		}
	}
}

// needExact records that the value o belongs to went into the offset of a
// pointer or decided a jump. It does not reach the paths that ended at a stored
// state before, as the kernel does not go back to those.
func (o *origin) needExact() {
	o.need()
	if o == nil || o.exact {
		return
	}
	o.exact = true
	todo := []*origin{o}
	for len(todo) > 0 {
		o := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, f := range o.from {
			if f != nil && !f.exact {
				f.exact = true
				todo = append(todo, f)
			}
		}
	}
}

// need records that a safety check relied on the value of r, if r is a
// scalar. The bounds of a pointer always count.
func (r *regState) need() {
	if r.Type == Scalar {
		r.Origin.need()
	}
}

// needExact records that r, if it is a scalar, went into the offset of a
// pointer or decided a jump.
func (r *regState) needExact() {
	if r.Type == Scalar {
		r.Origin.needExact()
	}
}

// isExact reports whether r is a scalar that needExact was called for.
func (r *regState) isExact() bool { return r.Origin != nil && r.Origin.exact }

// replaceable reports whether cur can stand in for r, a scalar of a stored
// state, whatever its value: nothing relied on r.
func (r *regState) replaceable(cur *regState) bool {
	return r.Type == Scalar && cur.Type == Scalar && r.Origin != nil && !r.Origin.needed
}

// needArgs records that a call relied on the scalars among its arguments.
func (f *funcState) needArgs() {
	for r := 1; r <= 5; r++ {
		f.Regs[r].need()
	}
}

// passTo makes later, the origin of a value in a path that ends at a stored
// state, needed as soon as o, the origin of that value in the stored state, is.
// final says that o will not become needed any more.
func (o *origin) passTo(later *origin, final bool) {
	switch {
	case o != nil && o.exact:
		later.needExact()
	case o == nil || o.needed:
		later.need()
	case !final && later != nil:
		o.later = join(o.later, later)
	}
}

// endAt records that the path of s ends at the stored state old, which covers
// it: what the paths from old rely on counts in s too. final says that all
// those paths are known. Otherwise what they turn out to rely on later on
// counts as well.
func (s *verifierState) endAt(old *verifierState, final bool) {
	for i, of := range old.Frames {
		f := s.Frames[i]
		for r := range of.Regs {
			if of.Regs[r].Type == Scalar && f.Regs[r].Type == Scalar {
				of.Regs[r].Origin.passTo(f.Regs[r].Origin, final)
			}
		}
		for slot, r := range f.Stack.spills {
			if !of.Stack.written(slot) {
				continue
			}
			use := of.Stack.slots[slot]
			use.passTo(f.Stack.slots[slot], final)
			if r == nil || r.Type != Scalar {
				continue
			}
			if of.Stack.hasZero(slot) {
				use.passTo(r.Origin, final)
			}
			if o := of.Stack.spills[slot]; o != nil && o.Type == Scalar && (!final || !of.Stack.unused(slot)) {
				o.Origin.passTo(r.Origin, final)
			}
		}
	}
}

// trackOrigins gives the stack slots of snap, the copy of st that is about to
// be stored, origins of their own, and makes st continue from them. With
// scalars set it does so for the scalars too.
func trackOrigins(st, snap *verifierState, scalars bool) {
	n := 0
	if scalars {
		snap.eachReg(func(r *regState) bool {
			if r.Type == Scalar {
				n++
			}
			return false
		})
	}
	for _, f := range snap.Frames {
		for slot := range f.Stack.slots {
			if f.Stack.written(slot) {
				n++
			}
		}
	}
	origins := make([]origin, n)
	next := func(from *origin) *origin {
		o := &origins[0]
		origins = origins[1:]
		o.from[0] = from
		return o
	}
	for i, f := range snap.Frames {
		sf := st.Frames[i]
		for slot := range f.Stack.slots {
			if f.Stack.written(slot) {
				o := next(sf.Stack.slots[slot])
				f.Stack.slots[slot], sf.Stack.slots[slot] = o, o
			}
		}
		if !scalars {
			continue
		}
		for r := range f.Regs {
			if f.Regs[r].Type == Scalar {
				o := next(sf.Regs[r].Origin)
				f.Regs[r].Origin, sf.Regs[r].Origin = o, o
			}
		}
		for slot, r := range f.Stack.spills {
			if r == nil || r.Type != Scalar {
				continue
			}
			// Snapshots share spilled registers, so they are copied.
			sr := sf.Stack.spills[slot]
			c := *r
			c.Origin = next(sr.Origin)
			f.Stack.spills[slot], sf.Stack.spills[slot] = &c, &c
			if r != sr {
				sc := *sr
				sc.Origin = c.Origin
				sf.Stack.spills[slot] = &sc
			}
		}
	}
}
