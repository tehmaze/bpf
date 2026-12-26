package verifier

import (
	"github.com/tehmaze/bpf/ebpf/btf"
)

// walkKind is what a load through a BTF pointer yields.
type walkKind uint8

const (
	// walkUnsure is a load that the rules do not cover.
	walkUnsure walkKind = iota

	// walkScalar is a load that the kernel takes and that yields a
	// scalar.
	walkScalar

	// walkPointer is the load of a whole pointer member that points to a
	// struct or union.
	walkPointer

	// walkRefuse is a load that the kernel refuses.
	walkRefuse
)

// walkResult is the outcome of a load of size bytes at an offset into a
// struct.
type walkResult struct {
	kind walkKind

	// id is the type ID of the struct that a walkPointer points to.
	id uint32

	// why says what is not covered, for walkUnsure.
	why string
}

func unsure(why string) walkResult { return walkResult{kind: walkUnsure, why: why} }

// btfWalkDepth bounds the nesting of members that a walk follows.
const btfWalkDepth = 16

// btfWalk judges a load of size bytes at byte offset off of a struct or
// union of the kernel's BTF. The rule, from the oracle runs in
// testdata/oracle/probe_loads.tsv (a walked struct inode on the releases
// from 5.10 to 7.3), is that a load takes if it lies entirely inside one
// member that is not a pointer, looking into nested structs, unions and
// arrays, or if it is the 8-byte load of a whole pointer member. A load that
// reaches into a pointer member in part, or across two members, is refused,
// and so is every unaligned 8-byte load that the runs tried. Anything the
// runs did not try is unsure: the holes between members, bitfields,
// unaligned 8-byte loads inside a larger member, arrays of pointers, loads
// across the elements of an array, unions whose members disagree and
// pointers to anything but a struct, a union or void.
func btfWalk(spec *btf.Spec, id uint32, off, size int) walkResult {
	t := spec.Strip(id)
	if t == nil || (t.Kind != btf.KindStruct && t.Kind != btf.KindUnion) {
		return unsure("not a struct")
	}
	if off < 0 || size <= 0 {
		return unsure("negative offset")
	}
	if off+size > int(t.Size) {
		if n := len(t.Members); n > 0 {
			if last := spec.Strip(t.Members[n-1].Type); last != nil && last.Kind == btf.KindArray && last.Nelems == 0 {
				return unsure("access past a flexible array member")
			}
		}
		return walkResult{kind: walkRefuse}
	}
	r := btfWalkType(spec, id, off, size, 0)
	if (r.kind == walkScalar || r.kind == walkPointer) && size == 8 && off%8 != 0 {
		return unsure("unaligned 8-byte load")
	}
	return r
}

// btfWalkType is the walk inside one type: the load lies within it.
func btfWalkType(spec *btf.Spec, id uint32, off, size, depth int) walkResult {
	if depth > btfWalkDepth {
		return unsure("nests too deeply")
	}
	t := spec.Strip(id)
	if t == nil {
		return unsure("type does not resolve")
	}
	switch t.Kind {
	case btf.KindInt, btf.KindEnum, btf.KindEnum64:
		if off+size > int(t.Size) {
			return walkResult{kind: walkRefuse}
		}
		return walkResult{kind: walkScalar}
	case btf.KindPtr:
		return btfWalkPointer(spec, id, t, off, size)
	case btf.KindArray:
		elem, err := spec.Sizeof(t.Ref)
		if err != nil || elem == 0 || t.Nelems == 0 {
			return unsure("array without a size")
		}
		idx := off / int(elem)
		if idx >= int(t.Nelems) {
			return walkResult{kind: walkRefuse}
		}
		if (off+size-1)/int(elem) != idx {
			if et := spec.Strip(t.Ref); et != nil && et.Kind == btf.KindInt && off+size <= int(elem)*int(t.Nelems) {
				return walkResult{kind: walkScalar}
			}
			return unsure("load across the elements of an array")
		}
		return btfWalkType(spec, t.Ref, off%int(elem), size, depth+1)
	case btf.KindStruct, btf.KindUnion:
		return btfWalkMembers(spec, t, off, size, depth)
	}
	return unsure("member of kind " + t.Kind.String())
}

// btfWalkPointer is the load of size bytes at off of a pointer type: only
// the whole pointer is taken. id is the type of the pointer, with its
// qualifiers.
func btfWalkPointer(spec *btf.Spec, id uint32, t *btf.Type, off, size int) walkResult {
	if off != 0 || size != 8 {
		return walkResult{kind: walkRefuse}
	}
	// A type tag, such as __user, __percpu or __rcu, changes what the
	// pointer may be used for.
	for cur, n := id, 0; n < 64; n++ {
		ct := spec.Type(cur)
		if ct == nil {
			return unsure("type does not resolve")
		}
		if ct.Kind == btf.KindTypeTag {
			return unsure("pointer with a type tag")
		}
		if ct.Kind == btf.KindPtr {
			break
		}
		cur = ct.Ref
	}
	for cur, n := t.Ref, 0; cur != 0 && n < 64; n++ {
		ct := spec.Type(cur)
		if ct == nil {
			return unsure("type does not resolve")
		}
		switch ct.Kind {
		case btf.KindTypeTag:
			return unsure("pointer with a type tag")
		case btf.KindConst, btf.KindVolatile, btf.KindRestrict, btf.KindTypedef:
			cur = ct.Ref
			continue
		}
		break
	}
	if t.Ref == 0 {
		return walkResult{kind: walkScalar}
	}
	to := spec.Strip(t.Ref)
	switch {
	case to == nil:
		return unsure("pointer target does not resolve")
	case to.Kind == btf.KindVoid:
		return walkResult{kind: walkScalar}
	case to.Kind == btf.KindStruct || to.Kind == btf.KindUnion:
		return walkResult{kind: walkPointer, id: to.ID}
	}
	return unsure("pointer to " + to.Kind.String())
}

// btfWalkMembers is the walk inside a struct or union.
func btfWalkMembers(spec *btf.Spec, t *btf.Type, off, size, depth int) walkResult {
	var hits []walkResult
	touched := false
	for _, m := range t.Members {
		lo := int(m.Offset / 8)
		var hi int
		if m.BitfieldSize != 0 {
			hi = int((m.Offset + m.BitfieldSize + 7) / 8)
		} else {
			sz, err := spec.Sizeof(m.Type)
			if err != nil {
				return unsure("member without a size")
			}
			if m.Offset%8 != 0 {
				return unsure("member at a bit offset")
			}
			hi = lo + int(sz)
		}
		if hi == lo || hi <= off || lo >= off+size {
			continue
		}
		touched = true
		if m.BitfieldSize != 0 {
			return unsure("bitfield")
		}
		if lo > off || hi < off+size {
			// The load leaves the member.
			hits = append(hits, walkResult{kind: walkRefuse, why: "leaves"})
			continue
		}
		hits = append(hits, btfWalkType(spec, m.Type, off-lo, size, depth+1))
	}
	if !touched {
		return unsure("load in a hole between members")
	}
	if t.Kind == btf.KindStruct {
		if len(hits) != 1 {
			// The members are disjoint, so the load crosses them.
			return walkResult{kind: walkRefuse}
		}
		if hits[0].why == "leaves" {
			// The rest of the load is in a hole, which no run tried.
			return unsure("load into a hole after a member")
		}
		return hits[0]
	}
	// A union's members overlap, and the first one that the load touches
	// decides. That is judged where it takes the load as a number;
	// otherwise all of them have to agree.
	first := hits[0]
	if first.kind == walkScalar {
		return first
	}
	if first.why == "leaves" {
		return unsure("union members that disagree")
	}
	for _, h := range hits[1:] {
		if h.kind != first.kind || h.id != first.id || h.why != first.why {
			return unsure("union members that disagree")
		}
	}
	return first
}

// btfLoad judges a load through the BTF pointer in register regno, whose
// type is one of the kernel's BTF, and returns the value it reads.
func (w *walker) btfLoad(regno int, r *regState, insnOff, size int, signed bool) (regState, error) {
	if r.Type == PtrToBTFIDOrNull {
		if r.BTFWeak {
			return regState{}, notImpl("load through a BTF pointer before its null check")
		}
		return regState{}, errf(KindMemAccess, "R%d invalid mem access '%s'", regno, typeName(r))
	}
	spec := w.c.kernelBTF
	if spec == nil || w.trace == nil && !r.BTFTrusted && !r.BTFUntrusted && !r.BTFCopy && r.Ref == 0 {
		return regState{}, need(ErrNeedKernelBTF, "load through a BTF pointer without the kernel's BTF")
	}
	if w.trace == nil && !w.p.GPL && w.c.since(6, 6) {
		// Linux 6.1 takes the load.
		return regState{}, errf(KindMemAccess, "cannot access a kernel struct from a non-GPL compatible program")
	}
	if !w.c.since(5, 10) {
		return regState{}, notImpl("load through a BTF pointer before Linux 5.10")
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 {
		return regState{}, notImpl("load through a BTF pointer at a computed offset")
	}
	if r.Off != 0 && !r.movable() {
		return regState{}, notImpl("load through a BTF pointer that was moved")
	}
	insnOff += int(r.Off)
	if insnOff < 0 {
		return regState{}, errf(KindMemAccess, "R%d is %s invalid negative access: off=%d", regno, typeName(r), insnOff)
	}
	if signed && !w.c.since(6, 6) {
		return regState{}, notImpl("sign-extending load through a BTF pointer before Linux 6.6")
	}
	switch size {
	case 1, 2, 4, 8:
	default:
		return regState{}, notImpl("load of %d bytes through a BTF pointer", size)
	}
	res := btfWalk(spec, r.BTFID, insnOff, size)
	if !r.BTFUntrusted && !r.BTFCopy && w.trace == nil && res.kind != walkScalar {
		// The cells show scalar members only: a pointer member of a
		// trusted pointer, or a refused load, is not judged.
		return regState{}, notImpl("load through a trusted pointer that is not of a scalar member")
	}
	if r.BTFCopy && res.kind == walkPointer {
		return regState{}, notImpl("load of a pointer member of a per-CPU variable")
	}
	switch res.kind {
	case walkScalar:
		return loadedScalar(size, signed), nil
	case walkPointer:
		if signed {
			return regState{}, notImpl("sign-extending load of a pointer")
		}
		p := newPtr(PtrToBTFIDOrNull, 0)
		p.BTFID, p.BTFKernel, p.BTFWalked, p.BTFWeak, p.BTFUntrusted = res.id, true, true, true, r.BTFUntrusted
		p.BTFTrusted = w.vouches(r, insnOff)
		if p.BTFTrusted && w.trace.iter {
			// The kernels take a load through it without a null check.
			p.Type, p.BTFWeak = PtrToBTFID, false
			return p, nil
		}
		p.ID = w.newID()
		return p, nil
	case walkRefuse:
		name := ""
		if t := spec.Strip(r.BTFID); t != nil {
			name = t.Name
		}
		return regState{}, errf(KindMemAccess, "access beyond struct %s at off %d size %d", name, insnOff, size)
	}
	return regState{}, notImpl("load through a BTF pointer: %s", res.why)
}
