package btf

import (
	"encoding/binary"
	"fmt"
)

// step is one accessor of a field path: a named member or an array element.
type step struct {
	// name is the member's name; empty for an array element.
	name string

	// idx is the element index of an array step.
	idx uint32

	// typ is the BTF type of the member or element.
	typ uint32

	// bitfield is the width in bits of a bitfield member, or 0.
	bitfield uint32
}

// path is a resolved access path: where it starts, the accessors it takes
// (anonymous members are crossed without a step) and the bit offset it
// reaches.
type path struct {
	b      *Spec
	root   uint32 // the struct or union the path starts at
	bitOff uint64
	steps  []step
}

// parsePath walks the access indices idxs from the struct or union under
// rootID: the first index scales the root's size (pointer arithmetic, 0 in
// practice), each further one selects a member or an array element.
func parsePath(b *Spec, rootID uint32, idxs []uint32) (*path, error) {
	root := b.Strip(rootID)
	if root == nil || (root.Kind != KindStruct && root.Kind != KindUnion) {
		return nil, fmt.Errorf("%w: root type %d is not a struct or union", ErrCOREInvalid, rootID)
	}
	p := &path{b: b, root: root.ID}
	if idxs[0] != 0 {
		sz, err := b.Sizeof(root.ID)
		if err != nil {
			return nil, err
		}
		p.bitOff = uint64(idxs[0]) * uint64(sz) * 8
	}
	cur := root.ID
	for _, i := range idxs[1:] {
		t := b.Strip(cur)
		if t == nil {
			return nil, fmt.Errorf("%w: type %d does not resolve", ErrMalformed, cur)
		}
		switch t.Kind {
		case KindStruct, KindUnion:
			if int(i) >= len(t.Members) {
				return nil, fmt.Errorf("%w: member %d of %v %q, which has %d", ErrCOREInvalid, i, t.Kind, t.Name, len(t.Members))
			}
			m := t.Members[i]
			p.bitOff += uint64(m.Offset)
			if m.Name != "" {
				p.steps = append(p.steps, step{name: m.Name, typ: m.Type, bitfield: m.BitfieldSize})
			}
			cur = m.Type
		case KindArray:
			if t.Nelems != 0 && i >= t.Nelems {
				return nil, fmt.Errorf("%w: index %d of an array of %d", ErrCOREInvalid, i, t.Nelems)
			}
			sz, err := b.Sizeof(t.Ref)
			if err != nil {
				return nil, err
			}
			p.bitOff += uint64(i) * uint64(sz) * 8
			p.steps = append(p.steps, step{idx: i, typ: t.Ref})
			cur = t.Ref
		default:
			return nil, fmt.Errorf("%w: cannot index into a %v", ErrCOREInvalid, t.Kind)
		}
	}
	if len(p.steps) == 0 {
		return nil, fmt.Errorf("%w: access path names no field", ErrCOREInvalid)
	}
	return p, nil
}

// findMember finds the member called name in t, looking into anonymous
// structs and unions, and returns it with its bit offset from the start of t.
func findMember(b *Spec, t *Type, name string, depth int) (Member, uint32, bool) {
	if depth == 0 {
		return Member{}, 0, false
	}
	for _, m := range t.Members {
		if m.Name == name {
			return m, m.Offset, true
		}
	}
	for _, m := range t.Members {
		if m.Name != "" {
			continue
		}
		at := b.Strip(m.Type)
		if at == nil || (at.Kind != KindStruct && at.Kind != KindUnion) {
			continue
		}
		if found, off, ok := findMember(b, at, name, depth-1); ok {
			return found, m.Offset + off, true
		}
	}
	return Member{}, 0, false
}

// match walks the local path in the target type cand, which must be a
// candidate for the local root, and reports whether every step exists there
// with a compatible type.
func (lp *path) match(target *Spec, cand uint32) (*path, bool, error) {
	root := target.Strip(cand)
	if root == nil || (root.Kind != KindStruct && root.Kind != KindUnion) {
		return nil, false, nil
	}
	tp := &path{b: target, root: root.ID}
	cur := root.ID
	for _, s := range lp.steps {
		t := target.Strip(cur)
		if t == nil {
			return nil, false, nil
		}
		if s.name == "" {
			if t.Kind != KindArray || (t.Nelems != 0 && s.idx >= t.Nelems) {
				return nil, false, nil
			}
			if !fieldCompat(lp.b, s.typ, target, t.Ref) {
				return nil, false, nil
			}
			sz, err := target.Sizeof(t.Ref)
			if err != nil {
				return nil, false, err
			}
			tp.bitOff += uint64(s.idx) * uint64(sz) * 8
			tp.steps = append(tp.steps, step{idx: s.idx, typ: t.Ref})
			cur = t.Ref
			continue
		}
		if t.Kind != KindStruct && t.Kind != KindUnion {
			return nil, false, nil
		}
		m, off, ok := findMember(target, t, s.name, maxCompatDepth)
		if !ok || !fieldCompat(lp.b, s.typ, target, m.Type) {
			return nil, false, nil
		}
		tp.bitOff += uint64(off)
		tp.steps = append(tp.steps, step{name: s.name, typ: m.Type, bitfield: m.BitfieldSize})
		cur = m.Type
	}
	return tp, true, nil
}

// fieldCompat reports whether a member or element of local type lid can
// stand for one of target type tid in a field relocation. A pointer agrees
// with any pointer, as in libbpf: an object often declares the pointee only
// as a forward declaration, or as a struct of its own, and the load of the
// pointer does not depend on what it points to. Arrays agree when their
// elements do. Other types are compared with typesCompat.
func fieldCompat(lb *Spec, lid uint32, tb *Spec, tid uint32) bool {
	for range maxCompatDepth {
		lt, tt := lb.Strip(lid), tb.Strip(tid)
		if lt == nil || tt == nil || lt.Kind != tt.Kind {
			break
		}
		switch lt.Kind {
		case KindPtr:
			return true
		case KindArray:
			lid, tid = lt.Ref, tt.Ref
			continue
		}
		break
	}
	return typesCompat(lb, lid, tb, tid, maxCompatDepth)
}

// field is what a path means for each field relocation kind.
type field struct {
	byteOff, byteSz uint64
	lshift, rshift  uint64
	signed          bool
	bitfield        bool
	final           *Type
}

// fieldInfo computes the byte offset, byte size, signedness and bitfield
// shifts of the field at the end of p.
//
// A plain member is read with a load of its own size at bitOff/8. A bitfield
// is read with the smallest naturally aligned load, of 1, 2, 4 or 8 bytes,
// that covers all its bits; the shifts then isolate it from a 64-bit
// register: left by the number of bits above the field in the load (on a big
// endian target, the bits before it, after the load is placed in the high
// bytes) and right by 64 minus the field's width.
func (p *path) fieldInfo() (field, error) {
	last := p.steps[len(p.steps)-1]
	final := p.b.Strip(last.typ)
	if final == nil {
		return field{}, fmt.Errorf("%w: type %d does not resolve", ErrMalformed, last.typ)
	}
	f := field{final: final}
	switch final.Kind {
	case KindInt:
		f.signed = final.Encoding&1 != 0
	case KindEnum, KindEnum64:
		f.signed = final.KindFlag
	}
	var bitSz uint64
	if last.bitfield != 0 {
		f.bitfield = true
		sz := uint64(final.Size)
		if sz == 0 || sz > 8 || sz&(sz-1) != 0 {
			return field{}, fmt.Errorf("%w: bitfield of a %d byte %v", ErrCOREInvalid, sz, final.Kind)
		}
		bitSz = uint64(last.bitfield)
		off := p.bitOff / 8 / sz * sz
		for p.bitOff+bitSz-off*8 > sz*8 {
			if sz >= 8 {
				return field{}, fmt.Errorf("%w: bitfield at bit %d of width %d does not fit a 64-bit load", ErrCOREInvalid, p.bitOff, bitSz)
			}
			sz *= 2
			off = p.bitOff / 8 / sz * sz
		}
		f.byteOff, f.byteSz = off, sz
	} else {
		sz, err := p.b.Sizeof(last.typ)
		if err != nil {
			return field{}, err
		}
		f.byteOff, f.byteSz = p.bitOff/8, uint64(sz)
		bitSz = uint64(sz) * 8
	}
	if bitSz <= 64 {
		if p.b.Order == binary.BigEndian {
			f.lshift = (8-f.byteSz)*8 + (p.bitOff - f.byteOff*8)
		} else {
			f.lshift = 64 - (p.bitOff + bitSz - f.byteOff*8)
		}
		f.rshift = 64 - bitSz
	}
	return f, nil
}

// value returns the field's value for the relocation kind k. The shifts are
// defined for fields of up to 8 bytes only.
func (f field) value(k COREKind) (uint64, error) {
	switch k {
	case COREFieldByteOffset:
		return f.byteOff, nil
	case COREFieldByteSize:
		return f.byteSz, nil
	case COREFieldExists:
		return 1, nil
	case COREFieldSigned:
		if f.signed {
			return 1, nil
		}
		return 0, nil
	case COREFieldLShiftU64, COREFieldRShiftU64:
		if f.byteSz > 8 {
			return 0, fmt.Errorf("%w: %v of a field of %d bytes", ErrCOREInvalid, k, f.byteSz)
		}
		if k == COREFieldLShiftU64 {
			return f.lshift, nil
		}
		return f.rshift, nil
	}
	return 0, fmt.Errorf("%w: %v is not a field relocation", ErrCOREInvalid, k)
}

// resizeSafe reports whether a load of the local field can become a load of
// the target field of another size without changing the value read.
func resizeSafe(local, target *Type) bool {
	switch {
	case local.Kind == KindPtr && target.Kind == KindPtr:
		return true
	case local.Kind == KindInt && target.Kind == KindInt:
		return local.Encoding&1 == 0 && target.Encoding&1 == 0
	}
	return false
}

func relocateField(relo CORERelo, idxs []uint32, local, target *Spec) (COREFixup, error) {
	lp, err := parsePath(local, relo.TypeID, idxs)
	if err != nil {
		return COREFixup{}, err
	}
	lf, err := lp.fieldInfo()
	if err != nil {
		return COREFixup{}, err
	}
	lv, err := lf.value(relo.Kind)
	if err != nil {
		return COREFixup{}, err
	}
	if target == nil {
		return COREFixup{}, fmt.Errorf("%w: no target BTF", ErrCOREInvalid)
	}
	lroot := local.Type(lp.root)
	var a agree
	for _, c := range target.candidates(lroot.Name, lroot.Kind) {
		tp, ok, err := lp.match(target, c.ID)
		if err != nil {
			return COREFixup{}, err
		}
		if !ok {
			continue
		}
		tf, err := tp.fieldInfo()
		if err != nil {
			return COREFixup{}, err
		}
		tv, err := tf.value(relo.Kind)
		if err != nil {
			return COREFixup{}, err
		}
		a.add(result{value: tv, id: c.ID, size: uint32(tf.byteSz), resize: resizeSafe(lf.final, tf.final)},
			fmt.Sprintf("field of %v %q", lroot.Kind, lroot.Name))
	}
	reason := fmt.Sprintf("no %v %q in the target has the field %s", lroot.Kind, lroot.Name, accessNames(lp))
	return a.fixup(lv, uint32(lf.byteSz), lf.bitfield, relo.Kind, reason)
}

// accessNames renders the member names of a path as "a.b[2].c".
func accessNames(p *path) string {
	var s string
	for _, st := range p.steps {
		if st.name == "" {
			s += fmt.Sprintf("[%d]", st.idx)
		} else if s == "" {
			s = st.name
		} else {
			s += "." + st.name
		}
	}
	return s
}
