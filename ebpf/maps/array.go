package maps

import (
	"encoding/binary"
	"fmt"
	"iter"
	"sync"
)

// Array is a BPF_MAP_TYPE_ARRAY: a fixed number of zero-initialised values
// indexed by a 4-byte little-endian key. Elements always exist, so lookups
// below the capacity succeed, UpdateNoExist always fails with [ErrKeyExist]
// and Delete is invalid.
type Array struct {
	mu        sync.RWMutex
	valueSize uint32
	max       uint32
	buf       []byte
	lock      spinLock
}

// NewArray returns an array map with maxEntries values of valueSize bytes.
// It panics if the total size does not fit in memory-sane limits (more than
// 1<<31 bytes) or valueSize is zero, or if [WithSpinLock] names an offset
// that is unaligned or outside the value.
func NewArray(valueSize, maxEntries uint32, opts ...Option) *Array {
	if valueSize == 0 {
		panic("maps: array value size must be non-zero")
	}
	if uint64(valueSize)*uint64(maxEntries) > 1<<31 {
		panic("maps: array too large")
	}
	return &Array{valueSize: valueSize, max: maxEntries, buf: make([]byte, int(valueSize)*int(maxEntries)), lock: newSpinLock(valueSize, opts)}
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
func (a *Array) SpinLock() (uint32, bool) { return a.lock.off, a.lock.ok }

// Update overwrites the value at an index. Index at or above the capacity
// fails with [ErrFull] (the kernel's E2BIG), UpdateNoExist with
// [ErrKeyExist]. The bytes of a spin lock in the value are not copied: the
// stored word stays as it is. [FlagLock] is accepted, and combines with the
// other flags, only where the values have a spin lock.
func (a *Array) Update(key, value []byte, flags uint64) error {
	flags, err := a.lock.updateFlags(flags)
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
	a.lock.copyValue(a.elem(i), value)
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
