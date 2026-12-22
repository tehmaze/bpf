package maps

import (
	"encoding/binary"
	"fmt"
	"iter"
	"slices"
	"sync"
	"unsafe"
)

// Array is a BPF_MAP_TYPE_ARRAY: a fixed number of zero-initialised values
// indexed by a 4-byte little-endian key. Elements always exist, so lookups
// below the capacity succeed, UpdateNoExist always fails with [ErrKeyExist]
// and Delete is invalid.
type Array struct {
	mapFlags

	mu        sync.RWMutex
	valueSize uint32
	max       uint32
	buf       []byte
	frozen    bool
	sp        specials
	rel       releaser
}

// NewArray returns an array map with maxEntries values of valueSize bytes.
// It panics if the total size does not fit in memory-sane limits (more than
// 1<<31 bytes) or valueSize is zero, or if [WithSpinLock] or [WithTimer] names
// an offset that is unaligned or outside the value, or if [WithKptrs]
// names a slot that is.
func NewArray(valueSize, maxEntries uint32, opts ...Option) *Array {
	if valueSize == 0 {
		panic("maps: array value size must be non-zero")
	}
	if uint64(valueSize)*uint64(maxEntries) > 1<<31 {
		panic("maps: array too large")
	}
	return &Array{valueSize: valueSize, max: maxEntries, buf: make([]byte, int(valueSize)*int(maxEntries)), sp: newSpecials(valueSize, opts)}
}

// Type returns [TypeArray].
func (a *Array) Type() Type { return TypeArray }

// KeySize returns 4.
func (a *Array) KeySize() uint32 { return 4 }

// ValueSize returns the size of a value.
func (a *Array) ValueSize() uint32 { return a.valueSize }

// MaxEntries returns the number of elements.
func (a *Array) MaxEntries() uint32 { return a.max }

func (a *Array) index(key []byte) (uint32, bool) {
	if len(key) != 4 {
		return 0, false
	}
	i := binary.LittleEndian.Uint32(key)
	return i, i < a.max
}

func (a *Array) elem(i uint32) []byte {
	off := int(i) * int(a.valueSize)
	return a.buf[off : off+int(a.valueSize) : off+int(a.valueSize)]
}

// Lookup returns the value at the index encoded in key, or nil if the key is
// not a valid index.
func (a *Array) Lookup(key []byte) []byte {
	i, ok := a.index(key)
	if !ok {
		return nil
	}
	return a.elem(i)
}

// SpinLock returns the offset of the struct bpf_spin_lock in a value, and
// false if the values have none.
func (a *Array) SpinLock() (uint32, bool) { return a.sp.lock.off, a.sp.lock.ok }

// Timer returns the offset of the struct bpf_timer in a value, and false if
// the values have none.
func (a *Array) Timer() (uint32, bool) { return a.sp.timer.off, a.sp.timer.ok }

// KeyOf returns the index of the element whose storage is value, as a 4-byte
// key, and false if value is not the storage of an element.
func (a *Array) KeyOf(value []byte) ([]byte, bool) {
	if len(value) == 0 || len(a.buf) == 0 {
		return nil, false
	}
	base := uintptr(unsafe.Pointer(&a.buf[0]))
	p := uintptr(unsafe.Pointer(&value[0]))
	if p < base || p-base >= uintptr(len(a.buf)) || (p-base)%uintptr(a.valueSize) != 0 {
		return nil, false
	}
	return binary.LittleEndian.AppendUint32(nil, uint32((p-base)/uintptr(a.valueSize))), true
}

// Kptrs returns the kptr fields of the values.
func (a *Array) Kptrs() []KptrField { return slices.Clone(a.sp.kptrs) }

// owns returns the index of the element whose storage is value.
func (a *Array) owns(value []byte) (uint32, bool) {
	if len(value) == 0 || len(a.buf) == 0 {
		return 0, false
	}
	base := uintptr(unsafe.Pointer(&a.buf[0]))
	p := uintptr(unsafe.Pointer(&value[0]))
	if p < base || p-base >= uintptr(len(a.buf)) || (p-base)%uintptr(a.valueSize) != 0 || uint32(len(value)) != a.valueSize {
		return 0, false
	}
	return uint32((p - base) / uintptr(a.valueSize)), true
}

// KptrOwns implements [KptrMap.KptrOwns].
func (a *Array) KptrOwns(value []byte) bool {
	if a.sp.kp == nil {
		return false
	}
	_, ok := a.owns(value)
	return ok
}

// KptrSlot implements [KptrMap.KptrSlot].
func (a *Array) KptrSlot(value []byte, off uint32) (KptrField, bool) {
	if !a.KptrOwns(value) {
		return KptrField{}, false
	}
	return a.sp.kp.slot(off)
}

// KptrXchg implements [KptrMap.KptrXchg].
func (a *Array) KptrXchg(value []byte, off uint32, addr uint64, ref KptrRef) (uint64, KptrRef, bool) {
	if _, ok := a.KptrSlot(value, off); !ok {
		return 0, nil, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	oldAddr, oldRef := a.sp.kp.xchg(value, off, addr, ref)
	return oldAddr, oldRef, true
}

// Close releases the references that the elements hold in their kptr slots,
// as the kernel does when it frees the map. The elements stay.
func (a *Array) Close() {
	if a.sp.kp != nil {
		a.sp.kp.closeAll()
	}
}

// Freeze makes the values constant, as BPF_MAP_FREEZE does: Update then
// fails with [ErrFrozen], and there is no way back. The verifier takes the
// bytes of a frozen array as known, so the host must not write through a
// slice from Lookup, Get or All after it. A program can still store into the
// values of a kernel map that is frozen without [FlagRdonlyProg]; Freeze
// refuses an array without that flag with [ErrInvalidOperation].
func (a *Array) Freeze() error {
	if a.flags&FlagRdonlyProg == 0 {
		return fmt.Errorf("%w: freezing an array without BPF_F_RDONLY_PROG", ErrInvalidOperation)
	}
	a.mu.Lock()
	a.frozen = true
	a.mu.Unlock()
	return nil
}

// Frozen reports whether [Array.Freeze] made the values constant.
func (a *Array) Frozen() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.frozen
}

// WatchRelease registers fn for [TimerMap.WatchRelease]. An array keeps its
// elements, but an update without [FlagLock] frees the timer of the element
// it overwrites, as the kernel's array update does (observed on 5.15 to 7.3),
// and fn hears of that element.
func (a *Array) WatchRelease(fn func(value []byte)) (stop func()) { return a.rel.watch(fn) }

// Update overwrites the value at an index. Index at or above the capacity
// fails with [ErrFull] (the kernel's E2BIG), UpdateNoExist with
// [ErrKeyExist]. The bytes of a spin lock and of a timer in the value are not
// copied: the stored bytes stay as they are, and an armed timer keeps running.
// [FlagLock] is accepted, and combines with the
// other flags, only where the values have a spin lock. A frozen array fails
// with [ErrFrozen].
func (a *Array) Update(key, value []byte, flags uint64) error {
	inPlace := flags&FlagLock != 0
	flags, err := a.sp.lock.updateFlags(flags)
	if err != nil {
		return err
	}
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	if uint32(len(value)) != a.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), a.valueSize)
	}
	i, ok := a.index(key)
	if !ok {
		return fmt.Errorf("%w: index %d, capacity %d", ErrFull, binary.LittleEndian.Uint32(key), a.max)
	}
	if flags == UpdateNoExist {
		return ErrKeyExist
	}
	a.mu.Lock()
	if a.frozen {
		a.mu.Unlock()
		return ErrFrozen
	}
	if !inPlace {
		a.sp.freeValue(&a.rel, a.elem(i), a.sp.keepsOnUpdate())
	}
	a.sp.copyValue(a.elem(i), value)
	a.mu.Unlock()
	return nil
}

// Delete always fails with [ErrInvalidOperation], like the kernel.
func (a *Array) Delete(key []byte) error { return ErrInvalidOperation }

// Set stores value at index i; it is a convenience wrapper around Update.
func (a *Array) Set(i uint32, value []byte) error {
	var k [4]byte
	binary.LittleEndian.PutUint32(k[:], i)
	return a.Update(k[:], value, UpdateAny)
}

// Get returns the value at index i, or nil if i is out of range. The slice
// aliases the map storage.
func (a *Array) Get(i uint32) []byte {
	if i >= a.max {
		return nil
	}
	return a.elem(i)
}

// All iterates over all elements in index order. Keys are fresh 4-byte
// little-endian slices; values alias the map storage.
func (a *Array) All() iter.Seq2[[]byte, []byte] {
	return func(yield func([]byte, []byte) bool) {
		for i := uint32(0); i < a.max; i++ {
			k := binary.LittleEndian.AppendUint32(nil, i)
			if !yield(k, a.elem(i)) {
				return
			}
		}
	}
}
