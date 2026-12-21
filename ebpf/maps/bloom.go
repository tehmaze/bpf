package maps

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sync"
)

// bloomMaxHashes is the largest number of hash functions, the four low bits
// of map_extra.
const bloomMaxHashes = 15

// bloomDefaultHashes is the number of hash functions when map_extra is 0.
const bloomDefaultHashes = 5

// bloomMaxBits bounds the size of the bit array, 512 MiB.
const bloomMaxBits = 1 << 32

// BloomFilter is a BPF_MAP_TYPE_BLOOM_FILTER (Linux 5.16): a set of
// fixed-size values that can only grow and answers "possibly present" or
// "definitely absent".
//
// The kernel's view of the type, which this implementation follows:
//
//   - The key size is 0, the value size and max entries are non-zero, and
//     map_extra holds the number of hash functions in its four low bits: 0
//     means 5, the largest is 15, and any bit above them makes creation fail
//     with EINVAL.
//   - Push (the update syscall, bpf_map_push_elem) adds a value. Only the
//     flags value 0 (BPF_ANY) is valid; anything else fails with EINVAL. A
//     filter is never full.
//   - Peek (BPF_MAP_LOOKUP_ELEM with the value in the value buffer,
//     bpf_map_peek_elem) returns success when the value is possibly present
//     and ENOENT when it is definitely absent.
//   - Pop fails with ENOTSUPP (524); delete and get_next_key fail with
//     EOPNOTSUPP (95).
//
// The filter never reports an added value as absent. Its hash functions and
// the size of its bit array are its own, not the kernel's, so the set of
// false positives differs: a value that was never added may be reported
// present by one and absent by the other. A value the kernel reports absent
// may be reported present here, and the other way around.
//
// Through the [Map] interface, Update is Push and Lookup always returns nil,
// since there is no stored value to return; use [BloomFilter.Peek].
type BloomFilter struct {
	mapFlags

	mu        sync.RWMutex
	valueSize uint32
	max       uint32
	hashes    uint32
	nbits     uint64
	bits      []uint64
}

// NewBloomFilter returns a Bloom filter for about maxEntries values of
// valueSize bytes. mapExtra is the map_extra attribute; see [BloomFilter].
// It returns an error wrapping [ErrInvalidFlags] if mapExtra has a bit above
// the four low ones, and an error if valueSize or maxEntries is zero or the
// filter would need a bit array over 512 MiB.
func NewBloomFilter(valueSize, maxEntries uint32, mapExtra uint64) (*BloomFilter, error) {
	if valueSize == 0 || maxEntries == 0 {
		return nil, errors.New("maps: bloom filter value size and max entries must be non-zero")
	}
	if mapExtra&^bloomMaxHashes != 0 {
		return nil, fmt.Errorf("%w: map_extra %#x", ErrInvalidFlags, mapExtra)
	}
	k := uint32(mapExtra)
	if k == 0 {
		k = bloomDefaultHashes
	}
	// The classic sizing: m = n*k/ln 2 bits keeps the false positive rate
	// near 2^-k for n values. The kernel documents the same estimate and
	// rounds the size up to a power of two, as this does.
	nbits := uint64(math.Ceil(float64(maxEntries) * float64(k) / math.Ln2))
	nbits = max(nbits, 64)
	nbits = 1 << bits.Len64(nbits-1)
	if nbits > bloomMaxBits {
		return nil, fmt.Errorf("maps: bloom filter of %d entries is too large", maxEntries)
	}
	return &BloomFilter{
		valueSize: valueSize,
		max:       maxEntries,
		hashes:    k,
		nbits:     nbits,
		bits:      make([]uint64, (nbits+63)/64),
	}, nil
}

// Type returns [TypeBloomFilter].
func (*BloomFilter) Type() Type { return TypeBloomFilter }

// KeySize returns 0.
func (*BloomFilter) KeySize() uint32 { return 0 }

// ValueSize returns the size of a value.
func (b *BloomFilter) ValueSize() uint32 { return b.valueSize }

// MaxEntries returns the number of values the filter is sized for.
func (b *BloomFilter) MaxEntries() uint32 { return b.max }

// Hashes returns the number of hash functions.
func (b *BloomFilter) Hashes() int { return int(b.hashes) }

// positions calls f with the bit index of each hash function of value, using
// double hashing of two independent FNV-1a style hashes.
func (b *BloomFilter) positions(value []byte, f func(uint64) bool) {
	h1 := uint64(14695981039346656037)
	h2 := uint64(0x9e3779b97f4a7c15)
	for _, c := range value {
		h1 = (h1 ^ uint64(c)) * 1099511628211
		h2 = (h2 + uint64(c) + 1) * 0xbf58476d1ce4e5b9
		h2 ^= h2 >> 29
	}
	h1 ^= h1 >> 32
	h2 = (h2 ^ h2>>31) | 1
	for i := uint64(0); i < uint64(b.hashes); i++ {
		if !f((h1 + i*h2) % b.nbits) {
			return
		}
	}
}

// Push adds value to the filter. flags must be [UpdateAny]; anything else
// fails with [ErrInvalidFlags]. A value of the wrong size fails with
// [ErrInvalidValue].
func (b *BloomFilter) Push(value []byte, flags uint64) error {
	if flags != UpdateAny {
		return fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	if uint32(len(value)) != b.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), b.valueSize)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.positions(value, func(i uint64) bool {
		b.bits[i/64] |= 1 << (i % 64)
		return true
	})
	return nil
}

// Peek reports whether value is possibly in the filter: nil if it may be,
// [ErrKeyNotExist] (ENOENT) if it is definitely not. A value of the wrong
// size fails with [ErrInvalidValue].
func (b *BloomFilter) Peek(value []byte) error {
	if uint32(len(value)) != b.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), b.valueSize)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	present := true
	b.positions(value, func(i uint64) bool {
		present = b.bits[i/64]&(1<<(i%64)) != 0
		return present
	})
	if !present {
		return ErrKeyNotExist
	}
	return nil
}

// Pop fails with [ErrNotSupp]: a filter cannot give values back.
func (*BloomFilter) Pop() ([]byte, error) { return nil, ErrNotSupp }

// Lookup returns nil: a Bloom filter stores no values to return. Use
// [BloomFilter.Peek].
func (*BloomFilter) Lookup([]byte) []byte { return nil }

// Update is [BloomFilter.Push] for the empty key. A non-empty key fails with
// [ErrInvalidKey].
func (b *BloomFilter) Update(key, value []byte, flags uint64) error {
	if len(key) != 0 {
		return fmt.Errorf("%w: size %d, want 0", ErrInvalidKey, len(key))
	}
	return b.Push(value, flags)
}

// Delete fails with [ErrNotSupported]: values cannot be removed.
func (*BloomFilter) Delete([]byte) error { return ErrNotSupported }
