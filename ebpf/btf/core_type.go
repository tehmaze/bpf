package btf

import "fmt"

// maxCompatDepth bounds the recursion of the type comparisons, which follow
// pointers and function prototypes into types that can refer to themselves.
const maxCompatDepth = 32

// typesCompat reports whether the local type lid can stand for the target
// type tid: after stripping typedefs and qualifiers the kinds agree (ENUM
// and ENUM64 agree with each other), pointers have compatible pointees,
// arrays compatible elements, and function prototypes the same number of
// compatible parameters and a compatible return type. Integers, enums, floats
// and structs and unions only need the same kind: their size, layout and
// names are not compared, as a field of another size is a normal difference
// between kernel versions.
func typesCompat(lb *Spec, lid uint32, tb *Spec, tid uint32, depth int) bool {
	for ; depth > 0; depth-- {
		lt, tt := lb.Strip(lid), tb.Strip(tid)
		if lt == nil || tt == nil || !kindCompat(lt.Kind, tt.Kind) {
			return false
		}
		switch lt.Kind {
		case KindVoid, KindInt, KindEnum, KindEnum64, KindFwd, KindStruct, KindUnion, KindFloat:
			return true
		case KindPtr, KindArray:
			lid, tid = lt.Ref, tt.Ref
		case KindFuncProto:
			if len(lt.Params) != len(tt.Params) || !typesCompat(lb, lt.Ref, tb, tt.Ref, depth-1) {
				return false
			}
			for i := range lt.Params {
				if !typesCompat(lb, lt.Params[i].Type, tb, tt.Params[i].Type, depth-1) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return false
}

// typesMatch is the stricter comparison of [CORETypeMatches]: the target must
// have the shape of the local type. Named types must have the same essential
// name, every enumerator and member of the local type must exist in the target
// (which may have more) and, for members, with a matching type; integers
// match unless one is a deprecated bit-offset integer; pointers, arrays and
// function prototypes match component-wise. Behind a pointer, structs and
// unions are only compared by name, which keeps recursive types finite.
func typesMatch(lb *Spec, lid uint32, tb *Spec, tid uint32, behindPtr bool, depth int) bool {
	if depth == 0 {
		return false
	}
	lt, tt := lb.Strip(lid), tb.Strip(tid)
	if lt == nil || tt == nil || !kindCompat(lt.Kind, tt.Kind) {
		return false
	}
	namesMatch := essentialName(lt.Name) == essentialName(tt.Name)
	switch lt.Kind {
	case KindVoid, KindFloat:
		return true
	case KindInt:
		return lt.Offset == 0 && tt.Offset == 0
	case KindFwd:
		return namesMatch
	case KindEnum, KindEnum64:
		if !namesMatch {
			return false
		}
		for _, le := range lt.Enums {
			found := false
			for _, te := range tt.Enums {
				if essentialName(le.Name) == essentialName(te.Name) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case KindStruct, KindUnion:
		if !namesMatch {
			return false
		}
		if behindPtr {
			return true
		}
		if len(lt.Members) > len(tt.Members) {
			return false
		}
		for _, lm := range lt.Members {
			found := false
			for _, tm := range tt.Members {
				if essentialName(lm.Name) == essentialName(tm.Name) &&
					typesMatch(lb, lm.Type, tb, tm.Type, false, depth-1) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case KindPtr:
		return typesMatch(lb, lt.Ref, tb, tt.Ref, true, depth-1)
	case KindArray:
		return typesMatch(lb, lt.Ref, tb, tt.Ref, behindPtr, depth-1)
	case KindFuncProto:
		if len(lt.Params) != len(tt.Params) || !typesMatch(lb, lt.Ref, tb, tt.Ref, behindPtr, depth-1) {
			return false
		}
		for i := range lt.Params {
			if !typesMatch(lb, lt.Params[i].Type, tb, tt.Params[i].Type, behindPtr, depth-1) {
				return false
			}
		}
		return true
	}
	return false
}

func relocateType(relo CORERelo, idxs []uint32, local, target *Spec) (COREFixup, error) {
	if len(idxs) != 1 || idxs[0] != 0 {
		return COREFixup{}, fmt.Errorf("%w: access string of a type relocation must be \"0\"", ErrCOREInvalid)
	}
	lt := local.Type(relo.TypeID)
	var lv uint64
	switch relo.Kind {
	case CORETypeIDLocal:
		return COREFixup{Local: uint64(lt.ID), Target: uint64(lt.ID)}, nil
	case CORETypeIDTarget:
		lv = uint64(lt.ID)
	case CORETypeExists, CORETypeMatches:
		lv = 1
	case CORETypeSize:
		sz, err := local.Sizeof(lt.ID)
		if err != nil {
			return COREFixup{}, err
		}
		lv = uint64(sz)
	}
	if target == nil {
		return COREFixup{}, fmt.Errorf("%w: no target BTF", ErrCOREInvalid)
	}
	var a agree
	for _, c := range target.candidates(lt.Name, lt.Kind) {
		var v uint64
		if relo.Kind == CORETypeMatches {
			if !typesMatch(local, lt.ID, target, c.ID, false, maxCompatDepth) {
				continue
			}
			v = 1
		} else {
			if !typesCompat(local, lt.ID, target, c.ID, maxCompatDepth) {
				continue
			}
			switch relo.Kind {
			case CORETypeIDTarget:
				v = uint64(c.ID)
			case CORETypeExists:
				v = 1
			case CORETypeSize:
				sz, err := target.Sizeof(c.ID)
				if err != nil {
					return COREFixup{}, fmt.Errorf("candidate %d: %w", c.ID, err)
				}
				v = uint64(sz)
			}
		}
		r := result{value: v, id: c.ID}
		if relo.Kind == CORETypeIDTarget {
			r.dup = func(id uint32) bool { return sameShape(target.Type(id), c) }
		}
		a.add(r, fmt.Sprintf("%v %q", lt.Kind, lt.Name))
	}
	reason := fmt.Sprintf("the target has no %v %q compatible with the local one", lt.Kind, lt.Name)
	return a.fixup(lv, 0, false, relo.Kind, reason)
}

func relocateEnumval(relo CORERelo, idxs []uint32, local, target *Spec) (COREFixup, error) {
	if len(idxs) != 1 {
		return COREFixup{}, fmt.Errorf("%w: access string of an enumerator relocation must be the enumerator's index", ErrCOREInvalid)
	}
	le := local.Strip(relo.TypeID)
	if le == nil || !isEnum(le.Kind) {
		return COREFixup{}, fmt.Errorf("%w: type %d is not an enum", ErrCOREInvalid, relo.TypeID)
	}
	if int(idxs[0]) >= len(le.Enums) {
		return COREFixup{}, fmt.Errorf("%w: enumerator %d of %q, which has %d", ErrCOREInvalid, idxs[0], le.Name, len(le.Enums))
	}
	lval := le.Enums[idxs[0]]
	lv := uint64(1)
	if relo.Kind == COREEnumvalValue {
		lv = lval.Value
	}
	if target == nil {
		return COREFixup{}, fmt.Errorf("%w: no target BTF", ErrCOREInvalid)
	}
	want := essentialName(lval.Name)
	var a agree
	for _, c := range target.candidates(le.Name, le.Kind) {
		for _, te := range c.Enums {
			if essentialName(te.Name) != want {
				continue
			}
			v := uint64(1)
			if relo.Kind == COREEnumvalValue {
				v = te.Value
			}
			a.add(result{value: v, id: c.ID}, fmt.Sprintf("enumerator %q of enum %q", lval.Name, le.Name))
			break
		}
	}
	reason := fmt.Sprintf("no enum %q in the target has the enumerator %q", le.Name, lval.Name)
	return a.fixup(lv, 0, false, relo.Kind, reason)
}

// sameShape reports whether a and b are the same type written twice: same
// kind, name and size, and the same members or enumerators. Member types are
// compared by ID, so it is only a heuristic for types that a deduplication
// would have merged.
func sameShape(a, b *Type) bool {
	if a == nil || b == nil || a.Kind != b.Kind || a.Name != b.Name || a.Size != b.Size ||
		len(a.Members) != len(b.Members) || len(a.Enums) != len(b.Enums) {
		return false
	}
	for i, m := range a.Members {
		if n := b.Members[i]; m.Name != n.Name || m.Offset != n.Offset || m.BitfieldSize != n.BitfieldSize {
			return false
		}
	}
	for i, e := range a.Enums {
		if e != b.Enums[i] {
			return false
		}
	}
	return true
}
