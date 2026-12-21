package maps

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// KptrSize is the size of a kptr slot in a map value, one pointer.
const KptrSize = 8

// Raw BTF type tags that mark a kptr field. The kernel reads them from the
// BTF type tag in front of the pointee of a pointer member of the map value.
const (
	// TagKptr is "kptr": unreferenced up to the release that renamed the
	// tags, referenced after it.
	TagKptr = "kptr"

	// TagKptrRef is "kptr_ref": a referenced kptr, before the rename.
	TagKptrRef = "kptr_ref"

	// TagKptrUntrusted is "kptr_untrusted": an unreferenced kptr, after the
	// rename.
	TagKptrUntrusted = "kptr_untrusted"

	// TagPercpuKptr is "percpu_kptr": a referenced pointer to per-CPU
	// memory.
	TagPercpuKptr = "percpu_kptr"
)

// Releases that changed what the tags mean. Both are expectations that the
// loadcheck oracle (kptr_linux_test.go) measures per release; they are
// unverified until it has run.
var (
	// kptrRenameVersion is the first release where "kptr_untrusted" is
	// known and "kptr" means a referenced pointer.
	kptrRenameVersion = bpf.KernelVersion{Major: 6, Minor: 4}

	// kptrPercpuVersion is the first release that knows "percpu_kptr".
	kptrPercpuVersion = bpf.KernelVersion{Major: 6, Minor: 7}

	// kptrKeepVersion is the first release whose updates leave the
	// referenced kptrs of an element in place. The bpf-next series "Fix kptr
	// dtor deadlock" (June 2026) replaced the bpf_obj_free_fields call of
	// the update paths with a cancel of the timers and the other special
	// fields, so a user-space update no longer drops the reference stored
	// in a slot, and a later bpf_kptr_xchg takes the old pointer. Measured
	// on 7.1 to 7.3: an array update (any flag), a hash or LRU hash update
	// with BPF_EXIST. A hash or LRU hash update with BPF_ANY still frees
	// the old element and releases the reference; before 7.1 (measured on
	// 6.12 to 7.0) every update releases.
	//
	// A delete followed by a new element for the key is not modelled from
	// 7.1 on: the kernel may show the new element the old pointer, which
	// depends on how the allocator recycles the freed element. This package
	// releases on delete on every release, so the two differ there (a known
	// divergence). Close releases every reference on every release.
	kptrKeepVersion = bpf.KernelVersion{Major: 7, Minor: 1}
)

// KptrField is a pointer member of a map value that the kernel manages as a
// kptr, found from the BTF of the value.
type KptrField struct {
	// Offset is the byte offset of the 8-byte slot in the value.
	Offset uint32

	// Tag is the raw BTF type tag: "kptr", "kptr_ref", "kptr_untrusted" or
	// "percpu_kptr". [KptrField.Kind] says what it means in a release.
	Tag string

	// Type is the ID of the pointee in BTF, the BTF of the program. There
	// is no named ID type in package btf yet; it is [btf.Type].ID.
	Type uint32

	// BTF is the BTF that Type is an ID of.
	BTF *btf.Spec

	// Name is the name of the pointee struct, such as "task_struct".
	Name string
}

// KptrKind says how the kernel treats a kptr slot.
type KptrKind uint8

// Kinds of kptr slots.
const (
	// KptrUnreferenced is a slot that holds a pointer the program does not
	// own: it can be loaded and stored directly, and it is never released.
	KptrUnreferenced KptrKind = iota + 1

	// KptrReferenced is a slot that owns a reference to the object. Only
	// bpf_kptr_xchg changes it, and the kernel releases the reference when
	// the element goes away.
	KptrReferenced

	// KptrPercpu is a referenced slot that points to per-CPU memory.
	KptrPercpu
)

// String returns the name of the kind.
func (k KptrKind) String() string {
	switch k {
	case KptrUnreferenced:
		return "unreferenced"
	case KptrReferenced:
		return "referenced"
	case KptrPercpu:
		return "percpu"
	}
	return fmt.Sprintf("KptrKind(%d)", uint8(k))
}

// Kind resolves the tag for the release v. It reports false when that
// release does not know the tag, in which case the kernel treats the member
// as a plain pointer. A zero v means the newest release.
//
// The first kernels (5.19) know "kptr" for an unreferenced and "kptr_ref" for
// a referenced pointer. A later release renamed them: "kptr_untrusted" is
// unreferenced and "kptr" is referenced. "percpu_kptr" came after that. The
// releases of the rename and of percpu_kptr are expected from the kernel
// sources and checked by the oracle, not yet measured.
func (f KptrField) Kind(v bpf.KernelVersion) (KptrKind, bool) {
	renamed := v.IsZero() || v.AtLeast(kptrRenameVersion)
	switch f.Tag {
	case TagKptr:
		if renamed {
			return KptrReferenced, true
		}
		return KptrUnreferenced, true
	case TagKptrRef:
		if renamed {
			return 0, false
		}
		return KptrReferenced, true
	case TagKptrUntrusted:
		if renamed {
			return KptrUnreferenced, true
		}
	case TagPercpuKptr:
		if v.IsZero() || v.AtLeast(kptrPercpuVersion) {
			return KptrPercpu, true
		}
	}
	return 0, false
}

// KptrRef is the reference that a map holds for a kptr slot. The map calls
// Release once, when the reference leaves the map without bpf_kptr_xchg
// taking it: the element is deleted, evicted or overwritten, or the map is
// closed. The map calls it while holding its own lock, so it must not use
// the map.
type KptrRef interface {
	Release()
}

// KptrMap is implemented by the maps whose values can hold kptr slots that a
// program stores references in: [Array], [Hash] and [LRUHash] created with
// [WithKptrs] or a [Spec] with Kptrs. Other map types accept the fields but
// never hold a reference; a program cannot use bpf_kptr_xchg on them.
type KptrMap interface {
	Map

	// Kptrs returns the kptr fields of the values, sorted by offset.
	Kptrs() []KptrField

	// KptrOwns reports whether value is the storage of a live element of
	// the map, as returned by Lookup.
	KptrOwns(value []byte) bool

	// KptrSlot returns the field at byte offset off of value, and false
	// if value is not the storage of a live element or off is not a slot.
	KptrSlot(value []byte, off uint32) (KptrField, bool)

	// KptrXchg stores addr and ref (nil for NULL) in the slot at offset off
	// of the element whose storage is value and returns what the slot
	// held: the address, and the reference that the map held for it, nil if
	// it held none. It reports false, changing nothing, when KptrSlot would.
	KptrXchg(value []byte, off uint32, addr uint64, ref KptrRef) (oldAddr uint64, oldRef KptrRef, ok bool)

	// Close releases every reference the map holds and zeroes the slots.
	// The map stays usable.
	Close()
}

// WithKptrs tells the map that its values hold the kptr slots in fields,
// which the kernel learns from the BTF of the value. It panics if a slot is
// not 8-aligned, does not fit in the value, or overlaps another slot, the
// spin lock or the timer. Only [NewArray], [NewHash] and [NewLRUHash] track
// the references stored in them.
func WithKptrs(fields ...KptrField) Option {
	return func(s *specials) {
		s.kptrs = slices.Clone(fields)
		slices.SortFunc(s.kptrs, func(a, b KptrField) int { return int(int64(a.Offset) - int64(b.Offset)) })
	}
}

// checkKptrs reports kptr slots that are misplaced in a value of valueSize
// bytes: not 8-aligned, outside the value, or overlapping each other, the
// lock or the timer.
func (s specials) checkKptrs(valueSize uint32) error {
	for i, f := range s.kptrs {
		if f.Offset%KptrSize != 0 {
			return fmt.Errorf("maps: kptr at offset %d is not 8-byte aligned", f.Offset)
		}
		if uint64(f.Offset)+KptrSize > uint64(valueSize) {
			return fmt.Errorf("maps: kptr at offset %d does not fit in a value of %d bytes", f.Offset, valueSize)
		}
		if i > 0 && s.kptrs[i-1].Offset+KptrSize > f.Offset {
			return fmt.Errorf("maps: kptr at offset %d overlaps the kptr at offset %d", f.Offset, s.kptrs[i-1].Offset)
		}
		if s.lock.ok && s.lock.off < f.Offset+KptrSize && f.Offset < s.lock.off+spinLockSize {
			return fmt.Errorf("maps: kptr at offset %d overlaps the spin lock at offset %d", f.Offset, s.lock.off)
		}
		if s.timer.ok && s.timer.off < f.Offset+KptrSize && f.Offset < s.timer.off+TimerSize {
			return fmt.Errorf("maps: kptr at offset %d overlaps the timer at offset %d", f.Offset, s.timer.off)
		}
	}
	return nil
}

// kptrTable keeps the references that the elements of a map hold. The
// pointer values are in the element storage; the table adds the references
// behind them.
type kptrTable struct {
	fields []KptrField

	mu   sync.Mutex
	held map[*byte]*heldElem
}

// heldElem is the references of one element.
type heldElem struct {
	buf  []byte
	refs map[uint32]KptrRef
}

func newKptrTable(fields []KptrField) *kptrTable {
	return &kptrTable{fields: fields, held: map[*byte]*heldElem{}}
}

// slot returns the field at off.
func (t *kptrTable) slot(off uint32) (KptrField, bool) {
	i, ok := slices.BinarySearchFunc(t.fields, off, func(f KptrField, off uint32) int { return int(int64(f.Offset) - int64(off)) })
	if !ok {
		return KptrField{}, false
	}
	return t.fields[i], true
}

// xchg swaps the slot of the element at buf. The caller has checked that buf
// is a live element and off a slot.
func (t *kptrTable) xchg(buf []byte, off uint32, addr uint64, ref KptrRef) (uint64, KptrRef) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cell := buf[off : off+KptrSize]
	old := binary.LittleEndian.Uint64(cell)
	binary.LittleEndian.PutUint64(cell, addr)
	el := t.held[&buf[0]]
	var oldRef KptrRef
	if el != nil {
		oldRef = el.refs[off]
		delete(el.refs, off)
	}
	if ref != nil {
		if el == nil {
			el = &heldElem{buf: buf, refs: map[uint32]KptrRef{}}
			t.held[&buf[0]] = el
		}
		el.refs[off] = ref
	} else if el != nil && len(el.refs) == 0 {
		delete(t.held, &buf[0])
	}
	return old, oldRef
}

// drop releases the references of the element at buf and zeroes their slots.
func (t *kptrTable) drop(buf []byte) {
	if t == nil || len(buf) == 0 {
		return
	}
	t.mu.Lock()
	el := t.held[&buf[0]]
	delete(t.held, &buf[0])
	t.mu.Unlock()
	t.free(el)
}

// closeAll releases every reference.
func (t *kptrTable) closeAll() {
	t.mu.Lock()
	all := t.held
	t.held = map[*byte]*heldElem{}
	t.mu.Unlock()
	for _, el := range all {
		t.free(el)
	}
}

func (t *kptrTable) free(el *heldElem) {
	if el == nil {
		return
	}
	for _, off := range slices.Sorted(mapsKeys(el.refs)) {
		clear(el.buf[off : off+KptrSize])
		el.refs[off].Release()
	}
}

func mapsKeys(m map[uint32]KptrRef) func(func(uint32) bool) {
	return func(yield func(uint32) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// WithKptrKernel selects the release whose update semantics the kptr slots
// follow: from Linux 7.1 an update leaves the references in place (see
// [Spec.Kernel]). The zero version means the newest release.
func WithKptrKernel(v bpf.KernelVersion) Option {
	return func(s *specials) { s.kernel = v }
}

// keepsOnUpdate reports whether an update that overwrites an element in
// place leaves the references in its kptr slots, as Linux 7.1 and later do.
func (s specials) keepsOnUpdate() bool {
	return s.kernel == (bpf.KernelVersion{}) || s.kernel.AtLeast(kptrKeepVersion)
}

// freeValue tells the watchers and the kptr table that the map stops
// holding the element at v. With keep the element lives on, so its
// references stay: only the watchers hear of it.
func (s specials) freeValue(r *releaser, v []byte, keep bool) {
	r.release(v)
	if !keep {
		s.kp.drop(v)
	}
}

// tracked reports whether the map must find elements by their storage, to
// cancel timers or to release kptrs.
func (s specials) tracked() bool { return s.timer.ok || s.kp != nil }
