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
	mu        sync.RWMutex
	keySize   uint32
	valueSize uint32
	max       uint32
	m         map[string][]byte
}

// NewHash returns a hash map. It panics if keySize or valueSize is zero.
func NewHash(keySize, valueSize, maxEntries uint32) *Hash {
	if keySize == 0 || valueSize == 0 {
		panic("maps: hash key and value sizes must be non-zero")
	}
	return &Hash{keySize: keySize, valueSize: valueSize, max: maxEntries, m: make(map[string][]byte)}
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
// UpdateExist on an absent key with [ErrKeyNotExist].
func (h *Hash) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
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
		copy(old, value)
		return nil
	}
	if flags == UpdateExist {
		return ErrKeyNotExist
	}
	if uint32(len(h.m)) >= h.max {
		return ErrFull
	}
	h.m[string(key)] = bytes.Clone(value)
	return nil
}

// Delete removes key, failing with [ErrKeyNotExist] if it is absent.
func (h *Hash) Delete(key []byte) error {
	if uint32(len(key)) != h.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), h.keySize)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.m[string(key)]; !ok {
		return ErrKeyNotExist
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
