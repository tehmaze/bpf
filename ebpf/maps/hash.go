package maps

import (
	"bytes"
	"fmt"
	"iter"
	"slices"
	"sync"
)

// Hash is a BPF_MAP_TYPE_HASH: a bounded hash table with fixed-size keys and
// values.
type Hash struct {
	mapFlags

	mu        sync.RWMutex
	keySize   uint32
	valueSize uint32
	max       uint32
	m         map[string][]byte
	sp        specials
	rel       releaser

	// owner maps the storage of an element to its key; it is kept only
	// when the values have a timer or kptrs.
	owner map[*byte]string
}

// NewHash returns a hash map. It panics if keySize or valueSize is zero, or
// if [WithSpinLock], [WithTimer] or [WithKptrs] names an offset that is
// unaligned, outside the value or overlaps another field.
func NewHash(keySize, valueSize, maxEntries uint32, opts ...Option) *Hash {
	if keySize == 0 || valueSize == 0 {
		panic("maps: hash key and value sizes must be non-zero")
	}
	h := &Hash{keySize: keySize, valueSize: valueSize, max: maxEntries, m: make(map[string][]byte), sp: newSpecials(valueSize, opts)}
	if h.sp.tracked() {
		h.owner = make(map[*byte]string)
	}
	return h
}

// Type returns [TypeHash].
func (h *Hash) Type() Type { return TypeHash }

// KeySize returns the size of a key.
func (h *Hash) KeySize() uint32 { return h.keySize }

// ValueSize returns the size of a value.
func (h *Hash) ValueSize() uint32 { return h.valueSize }

// MaxEntries returns the capacity.
func (h *Hash) MaxEntries() uint32 { return h.max }

// Len returns the number of entries.
func (h *Hash) Len() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.m)
}

// SpinLock returns the offset of the struct bpf_spin_lock in a value, and
// false if the values have none.
func (h *Hash) SpinLock() (uint32, bool) { return h.sp.lock.off, h.sp.lock.ok }

// Timer returns the offset of the struct bpf_timer in a value, and false if
// the values have none.
func (h *Hash) Timer() (uint32, bool) { return h.sp.timer.off, h.sp.timer.ok }

// KeyOf returns a copy of the key of the element whose storage is value, as
// returned by Lookup. It finds elements only in a map with a timer.
func (h *Hash) KeyOf(value []byte) ([]byte, bool) {
	if len(value) == 0 {
		return nil, false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	k, ok := h.owner[&value[0]]
	return []byte(k), ok
}

// Kptrs returns the kptr fields of the values.
func (h *Hash) Kptrs() []KptrField { return slices.Clone(h.sp.kptrs) }

// KptrOwns implements [KptrMap.KptrOwns].
func (h *Hash) KptrOwns(value []byte) bool {
	if h.sp.kp == nil || len(value) == 0 {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.owner[&value[0]]
	return ok
}

// KptrSlot implements [KptrMap.KptrSlot].
func (h *Hash) KptrSlot(value []byte, off uint32) (KptrField, bool) {
	if !h.KptrOwns(value) {
		return KptrField{}, false
	}
	return h.sp.kp.slot(off)
}

// KptrXchg implements [KptrMap.KptrXchg].
func (h *Hash) KptrXchg(value []byte, off uint32, addr uint64, ref KptrRef) (uint64, KptrRef, bool) {
	if _, ok := h.KptrSlot(value, off); !ok {
		return 0, nil, false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if _, ok := h.owner[&value[0]]; !ok {
		return 0, nil, false
	}
	oldAddr, oldRef := h.sp.kp.xchg(value, off, addr, ref)
	return oldAddr, oldRef, true
}

// Close releases the references that the elements hold in their kptr slots,
// as the kernel does when it frees the map. The entries stay.
func (h *Hash) Close() {
	if h.sp.kp != nil {
		h.sp.kp.closeAll()
	}
}

// WatchRelease registers fn for [TimerMap.WatchRelease]: it is called for
// an element that Delete removes and for one that Update overwrites without
// [FlagLock].
func (h *Hash) WatchRelease(fn func(value []byte)) (stop func()) { return h.rel.watch(fn) }

// Lookup returns the value stored under key, or nil. The slice aliases the
// storage of the entry.
func (h *Hash) Lookup(key []byte) []byte {
	if uint32(len(key)) != h.keySize {
		return nil
	}
	h.mu.RLock()
	v := h.m[string(key)]
	h.mu.RUnlock()
	return v
}

// Update stores value under key. A new key in a full map fails with
// [ErrFull], UpdateNoExist on a present key with [ErrKeyExist] and
// UpdateExist on an absent key with [ErrKeyNotExist]. The bytes of a spin
// lock and of a timer in the value are not copied: the stored bytes stay as
// they are, and are zero in a new entry. [FlagLock] is accepted, and
// combines with the other flags, only where the values have a spin lock.
//
// The kernel gives a key that is updated a new element, so the timer of the
// old one is cancelled; with [FlagLock] it copies in place and the timer
// keeps running. Here the storage stays, but the watchers of
// [Hash.WatchRelease] hear of the old element in the same cases.
func (h *Hash) Update(key, value []byte, flags uint64) error {
	inPlace := flags&FlagLock != 0
	flags, err := h.sp.lock.updateFlags(flags)
	if err != nil {
		return err
	}
	if uint32(len(key)) != h.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), h.keySize)
	}
	if uint32(len(value)) != h.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), h.valueSize)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.m[string(key)]; ok {
		if flags == UpdateNoExist {
			return ErrKeyExist
		}
		if h.owner != nil && !inPlace {
			h.sp.freeValue(&h.rel, old, flags == UpdateExist && h.sp.keepsOnUpdate())
		}
		h.sp.copyValue(old, value)
		return nil
	}
	if flags == UpdateExist {
		return ErrKeyNotExist
	}
	if uint32(len(h.m)) >= h.max {
		return ErrFull
	}
	v := h.sp.fresh(value)
	h.m[string(key)] = v
	if h.owner != nil {
		h.owner[&v[0]] = string(key)
	}
	return nil
}

// Delete removes key, failing with [ErrKeyNotExist] if it is absent.
func (h *Hash) Delete(key []byte) error {
	if uint32(len(key)) != h.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), h.keySize)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old, ok := h.m[string(key)]
	if !ok {
		return ErrKeyNotExist
	}
	if h.owner != nil {
		h.sp.freeValue(&h.rel, old, false)
		delete(h.owner, &old[0])
	}
	delete(h.m, string(key))
	return nil
}

// Keys returns a snapshot of the keys in ascending byte order.
func (h *Hash) Keys() [][]byte {
	h.mu.RLock()
	keys := make([][]byte, 0, len(h.m))
	for k := range h.m {
		keys = append(keys, []byte(k))
	}
	h.mu.RUnlock()
	slices.SortFunc(keys, bytes.Compare)
	return keys
}

// All iterates over a snapshot of the entries in ascending key order. Values
// alias the entries' storage. The map is not locked while yielding, so the
// loop body may use the map.
func (h *Hash) All() iter.Seq2[[]byte, []byte] {
	return func(yield func([]byte, []byte) bool) {
		for _, k := range h.Keys() {
			v := h.Lookup(k)
			if v == nil {
				continue // deleted meanwhile
			}
			if !yield(k, v) {
				return
			}
		}
	}
}
