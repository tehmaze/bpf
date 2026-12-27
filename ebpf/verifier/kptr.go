package verifier

import (
	"slices"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// kptrFieldAt returns the kptr field that an access of size bytes at the map
// value pointer in r plus insnOff may touch, with its kind, or nil. A field
// that the oracle does not cover gives an error wrapping [ErrNotImplemented]:
// its runs are of Linux 6.1, where the referenced fields are left out as that
// kernel can release no object of its own, and of 6.6 and later.
func (w *walker) kptrFieldAt(r *regState, insnOff, size int) (*maps.KptrField, maps.KptrKind, error) {
	m := mapOf(r)
	off := int64(r.Off) + int64(insnOff)
	lo, hi := off+r.Var.SMin, off+int64(r.Var.UMax)+int64(size)
	for i := range m.Kptrs {
		f := &m.Kptrs[i]
		if lo >= int64(f.Offset)+maps.KptrSize || int64(f.Offset) >= hi {
			continue
		}
		kind, err := w.kptrKind(m, f)
		return f, kind, err
	}
	return nil, 0, nil
}

// kptrMapTypes are the types of the maps that the oracle ran.
var kptrMapTypes = map[maps.Type]bool{
	maps.TypeArray: true, maps.TypeHash: true, maps.TypeLRUHash: true, maps.TypePerCPUArray: true, maps.TypePerCPUHash: true,
}

// isInnerMap reports whether m is the template of an inner map.
func (w *walker) isInnerMap(m *MapSpec) bool {
	for i := range w.p.Maps {
		if w.p.Maps[i].Inner == m {
			return true
		}
	}
	return false
}

// kptrKind returns the kind of the field f of the map m in the release.
func (w *walker) kptrKind(m *MapSpec, f *maps.KptrField) (maps.KptrKind, error) {
	first := w.c.since(6, 1) && !w.c.since(6, 2)
	kind, known := f.Kind(w.c.features.Kernel())
	switch {
	case w.trace != nil:
		return 0, notImpl("kptr field of a map value in %v programs", w.p.Type)
	case !kptrMapTypes[m.Type] || w.isInnerMap(m):
		return 0, notImpl("kptr field of a value of this %v map", m.Type)
	case first && (m.Type == maps.TypePerCPUArray || m.Type == maps.TypePerCPUHash):
		return 0, notImpl("kptr field of a per-CPU map in this release")
	case !w.c.privileged:
		return 0, notImpl("kptr field of a map value without privilege")
	case !known, kind == maps.KptrPercpu:
		return 0, notImpl("field of a map value with the type tag %s", f.Tag)
	case !first && !w.c.since(6, 6), first && kind != maps.KptrUnreferenced:
		return 0, notImpl("%v kptr field of a map value in this release", kind)
	case m.Flags&(mapFlagRdonlyProg|mapFlagWronlyProg) != 0:
		return 0, notImpl("kptr field of a map that the program cannot both read and write")
	}
	return kind, nil
}

// kptrUntouched refuses an access that may touch a kptr field and is not a
// plain load or store: one by a helper, or an atomic one.
func (w *walker) kptrUntouched(r *regState, insnOff, size int, by string) error {
	f, _, err := w.kptrFieldAt(r, insnOff, size)
	if f == nil || err != nil {
		return err
	}
	return errf(KindMemAccess, "kptr at offset %d of the map value cannot be accessed by %s", f.Offset, by)
}

// kptrAccess judges a plain load or store that may touch a kptr field. ok is
// false when it touches none. A store writes val. A load gives a pointer to
// the object, which the program may read through once it is known not to be
// NULL, and which it does not own.
func (w *walker) kptrAccess(r *regState, insnOff, size int, write bool, val *regState) (v regState, ok bool, err error) {
	f, kind, err := w.kptrFieldAt(r, insnOff, size)
	if f == nil || err != nil {
		return regState{}, false, err
	}
	c, isConst := r.Var.IsConst()
	switch {
	case !isConst:
		return regState{}, false, errf(KindMemAccess, "kptr access cannot have variable offset")
	case int64(r.Off)+int64(c)+int64(insnOff) != int64(f.Offset):
		return regState{}, false, errf(KindMemAccess, "kptr access misaligned expected=%d off=%d", f.Offset, int64(r.Off)+int64(c)+int64(insnOff))
	case size != maps.KptrSize:
		return regState{}, false, errf(KindMemAccess, "kptr access size must be %d, not %d", maps.KptrSize, size)
	case write && kind == maps.KptrReferenced:
		return regState{}, false, errf(KindMemAccess, "store to referenced kptr disallowed")
	case write:
		return regState{}, true, w.kptrStore(f, val)
	}
	id, err := w.kernelStruct(f.Name)
	if err != nil {
		return regState{}, false, err
	}
	p := newPtr(PtrToBTFIDOrNull, 0)
	p.BTFID, p.BTFKernel, p.BTFUntrusted, p.ID = id, true, true, w.newID()
	p.BTFGuarded = kind == maps.KptrReferenced && !w.p.sleepable()
	return p, true, nil
}

// kptrStore judges a store of val into the unreferenced field f: NULL, or a
// pointer to an object of its struct. The program keeps what it owns.
func (w *walker) kptrStore(f *maps.KptrField, val *regState) error {
	if val.Type == Scalar {
		val.needExact()
		if isZero(val) {
			return nil
		}
		return errf(KindMemAccess, "invalid kptr access: a number for a pointer to struct %s", f.Name)
	}
	if val.Type != PtrToBTFID && val.Type != PtrToBTFIDOrNull {
		return errf(KindMemAccess, "invalid kptr access: %s for a pointer to struct %s", typeName(val), f.Name)
	}
	if !val.BTFKernel || val.BTFWalked || !val.BTFUntrusted && val.Ref == 0 {
		return notImpl("store of this kernel pointer into a kptr field")
	}
	return w.kptrMatch(f, val, false)
}

// kptrMatch checks that the kernel pointer in r is one to the struct of the
// field f. A referenced field wants that very struct; an unreferenced one
// may take a struct that begins with it, which is not judged.
func (w *walker) kptrMatch(f *maps.KptrField, r *regState, strict bool) error {
	id, err := w.kernelStruct(f.Name)
	if err != nil {
		return err
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 || r.Off != 0 {
		return notImpl("kernel pointer at an offset for a kptr field")
	}
	if r.BTFID == id {
		return nil
	}
	if !strict && !kptrObject(f.Name) {
		return notImpl("pointer to another struct for a kptr to struct %s", f.Name)
	}
	return errf(KindMemAccess, "invalid kptr access: the pointer is not to struct %s", f.Name)
}

// kptrObject reports whether name is one of the structs that the oracle runs
// used: no other struct begins with one, and no program may write to them.
func kptrObject(name string) bool { return name == "task_struct" || name == "cgroup" }

// kptrXchgTypes are the program types that the oracle ran bpf_kptr_xchg in.
var kptrXchgTypes = []progs.Type{
	progs.TypeSocketFilter, progs.TypeKprobe, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeTracepoint, progs.TypeXDP, progs.TypePerfEvent,
	progs.TypeCgroupSKB, progs.TypeCgroupSock, progs.TypeLWTIn, progs.TypeLWTXmit, progs.TypeSockOps, progs.TypeSKSKB, progs.TypeCgroupDevice, progs.TypeSKMsg,
	progs.TypeRawTracepoint, progs.TypeCgroupSysctl, progs.TypeRawTracepointWritable, progs.TypeFlowDissector, progs.TypeSyscall,
}

// kptrXchg runs bpf_kptr_xchg(field, ptr): the referenced field takes the
// reference in R2, or NULL, and the program owns what the field held. done
// is false for any other helper.
func (w *walker) kptrXchg(st *verifierState, id int32) (done bool, err error) {
	if id != ebpf.HelperKptrXchg {
		return false, nil
	}
	if !slices.Contains(kptrXchgTypes, w.p.Type) || !w.c.since(6, 6) {
		return true, notImpl("helper %s in %v programs of this release", helperLabel(id), w.p.Type)
	}
	for regno := 1; regno <= 2; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return true, err
		}
	}
	f := st.cur()
	field, err := w.kptrXchgField(&f.Regs[1])
	if err != nil {
		return true, err
	}
	if err := w.kptrXchgValue(st, field, &f.Regs[2]); err != nil {
		return true, err
	}
	old, err := w.kernelStruct(field.Name)
	if err != nil {
		return true, err
	}
	if ref := f.Regs[2].Ref; f.Regs[2].isPtr() {
		st.release(ref, w.c.privileged)
	}
	r0 := newPtr(PtrToBTFIDOrNull, 0)
	r0.BTFID, r0.BTFKernel, r0.ID = old, true, w.newID()
	r0.Ref = r0.ID
	st.acquire(r0.Ref, st.InsnIdx)
	f.Regs[0] = r0
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	return true, nil
}

// kptrXchgField returns the referenced field that r, the first argument of
// bpf_kptr_xchg, points to.
func (w *walker) kptrXchgField(r *regState) (*maps.KptrField, error) {
	switch r.Type {
	case PtrToMapValue:
	case PtrToBTFID, PtrToBTFIDOrNull, PtrToMem, PtrToMemOrNull:
		// Later releases take a field of an object that the program
		// allocated.
		return nil, notImpl("bpf_kptr_xchg on a field outside a map value")
	default:
		return nil, typeMismatch(1, r, "map_value")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return nil, errf(KindHelper, "R1 doesn't have constant offset. kptr has to be at the constant offset")
	}
	m, off := mapOf(r), int64(r.Off)+int64(c)
	for i := range m.Kptrs {
		f := &m.Kptrs[i]
		if int64(f.Offset) != off {
			continue
		}
		kind, err := w.kptrKind(m, f)
		if err != nil {
			return nil, err
		}
		if kind != maps.KptrReferenced {
			return nil, errf(KindHelper, "off=%d kptr isn't referenced kptr", off)
		}
		return f, nil
	}
	return nil, errf(KindHelper, "off=%d doesn't point to kptr", off)
}

// kptrXchgValue checks r, the pointer that bpf_kptr_xchg puts into field.
func (w *walker) kptrXchgValue(st *verifierState, field *maps.KptrField, r *regState) error {
	switch r.Type {
	case Scalar:
		r.needExact()
		if isZero(r) {
			return nil
		}
		return typeMismatch(2, r, "ptr_"+field.Name)
	case PtrToBTFID:
	case PtrToBTFIDOrNull:
		// Linux 7.4 takes a pointer that may be NULL, which puts NULL into
		// the field and gives up what the program held. It still wants the
		// pointer to be one that the program holds.
		if !w.c.since(7, 4) {
			return errf(KindHelper, "possibly NULL pointer passed to bpf_kptr_xchg")
		}
	case PtrToMem, PtrToMemOrNull:
		// An object that the program allocated is memory of its own BTF.
		return notImpl("bpf_kptr_xchg of allocated memory")
	default:
		return typeMismatch(2, r, "ptr_"+field.Name)
	}
	if !r.BTFKernel {
		return notImpl("bpf_kptr_xchg of a pointer that is not to a kernel struct")
	}
	if err := w.kptrMatch(field, r, true); err != nil {
		return err
	}
	if r.Ref == 0 || !st.holds(r.Ref) {
		return errf(KindHelper, "R2 must be referenced when passed to release function")
	}
	return nil
}

// kptrReadOnly reports whether r is a pointer to a kernel object that the
// oracle showed no program to write to.
func (w *walker) kptrReadOnly(r *regState) bool {
	if !r.BTFKernel || r.BTFWalked || !r.BTFUntrusted && r.Ref == 0 {
		return false
	}
	for _, name := range []string{"task_struct", "cgroup"} {
		if id, err := w.kernelStruct(name); err == nil && id == r.BTFID {
			return true
		}
	}
	return false
}
