package maps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"
)

// Limits of an LPM trie key (LPM_DATA_SIZE_MIN and LPM_DATA_SIZE_MAX).
const (
	// LPMMinDataSize is the smallest data part of a key, in bytes.
	LPMMinDataSize = 1

	// LPMMaxDataSize is the largest data part of a key, in bytes.
	LPMMaxDataSize = 256
)

// LPMNoPrealloc is BPF_F_NO_PREALLOC, the map flag that the kernel requires
// when it creates an LPM trie: creating one without it fails with EINVAL.
// The flag has no effect on [LPMTrie].
const LPMNoPrealloc uint32 = 1

// lpmEntry is one prefix of the trie.
type lpmEntry struct {
	plen  uint32
	data  []byte // as given by the last update, bits past plen included
	value []byte
}

// LPMTrie is a BPF_MAP_TYPE_LPM_TRIE (Linux 4.11): a longest-prefix-match
// table, as used for IP routing.
//
// A key is a 4-byte prefix length in host byte order followed by 1 to 256
// bytes of data, so the key size is 5 to 260. A prefix length of n covers the
// first n bits of the data, most significant bit of the first byte first, and
// at most 8 times the data size. The kernel requires BPF_F_NO_PREALLOC
// ([LPMNoPrealloc]) at creation, a non-zero value size and max entries.
//
// The kernel's view of the type, which this implementation follows:
//
//   - Lookup finds the stored prefix that matches the key's data and is the
//     longest with a length no greater than the key's prefix length. A
//     prefix length above the data bits finds nothing (ENOENT), as does no
//     match.
//   - Update stores a prefix. A flags value above [UpdateExist] fails with
//     EINVAL, BPF_NOEXIST on a stored prefix with EEXIST and BPF_EXIST on a
//     missing one with ENOENT; otherwise a stored prefix gets a new value. A
//     prefix length above the data bits fails with EINVAL. A new prefix in
//     a trie that holds max entries prefixes fails with ENOSPC
//     ([ErrNoSpace]). Kernels before 6.1 (the change lies between 5.15 and
//     6.1) refuse every update of a full trie with ENOSPC, flags and
//     replacement included; [LPMLegacyFull] selects that.
//   - Delete removes exactly one prefix, ENOENT if it is not stored and
//     EINVAL for a prefix length above the data size.
//   - GetNextKey walks the stored prefixes in post-order of the underlying
//     binary trie: the subtree of the 0 bit, then the subtree of the 1 bit,
//     then the prefix itself. Longer prefixes therefore come before the
//     shorter ones that contain them, for example 10.1.0.0/24, 10.2.0.0/24,
//     10.0.0.0/8. A missing key, or one that is not stored, starts the walk
//     over; the last prefix is followed by ENOENT.
//
// Bits of the key's data past the prefix length do not take part in matching.
// The key that GetNextKey reports for a prefix has the data bytes of the
// update that stored it, those bits included.
type LPMTrie struct {
	mapFlags

	mu        sync.RWMutex
	keySize   uint32
	valueSize uint32
	max       uint32
	entries   map[string]*lpmEntry
	lens      []uint32 // distinct prefix lengths in use, descending
	lenCount  map[uint32]int
	legacy    bool
}

// LPMOption configures [NewLPMTrie].
type LPMOption func(*LPMTrie)

// LPMLegacyFull makes a full trie refuse every update with [ErrNoSpace], as
// kernels before 6.1 do, even one that replaces the value of a stored prefix
// or that carries flags the prefix contradicts. The default is the behaviour
// of 6.1 and later. The pinned test kernels cannot narrow down in which
// release between 5.15 and 6.1 the behaviour changed.
func LPMLegacyFull() LPMOption { return func(t *LPMTrie) { t.legacy = true } }

// NewLPMTrie returns an LPM trie with keys of keySize bytes: 4 for the
// prefix length plus the data. It panics if keySize is outside 5 to 260 or
// valueSize or maxEntries is zero, which the kernel refuses with EINVAL.
func NewLPMTrie(keySize, valueSize, maxEntries uint32, opts ...LPMOption) *LPMTrie {
	if keySize < 4+LPMMinDataSize || keySize > 4+LPMMaxDataSize {
		panic("maps: LPM trie key size must be 5 to 260")
	}
	if valueSize == 0 || maxEntries == 0 {
		panic("maps: LPM trie value size and max entries must be non-zero")
	}
	t := &LPMTrie{mapFlags: mapFlags{LPMNoPrealloc},
		keySize:   keySize,
		valueSize: valueSize,
		max:       maxEntries,
		entries:   make(map[string]*lpmEntry),
		lenCount:  make(map[uint32]int),
	}
	for _, o := range opts {
		o(t)
	}
	return t
}

// Type returns [TypeLPMTrie].
func (*LPMTrie) Type() Type { return TypeLPMTrie }

// KeySize returns the size of a key, the prefix length included.
func (t *LPMTrie) KeySize() uint32 { return t.keySize }

// ValueSize returns the size of a value.
func (t *LPMTrie) ValueSize() uint32 { return t.valueSize }

// MaxEntries returns the capacity.
func (t *LPMTrie) MaxEntries() uint32 { return t.max }

// Len returns the number of prefixes.
func (t *LPMTrie) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entries)
}

// LPMKey builds a key of a trie with data of len(data) bytes: the prefix
// length in host byte order followed by data.
func LPMKey(prefixLen uint32, data []byte) []byte {
	k := binary.NativeEndian.AppendUint32(make([]byte, 0, 4+len(data)), prefixLen)
	return append(k, data...)
}

func (t *LPMTrie) dataBits() uint32 { return (t.keySize - 4) * 8 }

// id is the identity of a prefix: its length and the bits it covers.
func (t *LPMTrie) id(plen uint32, data []byte) string {
	b := make([]byte, 4, 4+len(data))
	binary.NativeEndian.PutUint32(b, plen)
	b = append(b, data...)
	d := b[4:]
	full := int(plen / 8)
	if rem := plen % 8; rem != 0 {
		d[full] &= 0xff << (8 - rem)
		full++
	}
	clear(d[full:])
	return string(b)
}

func (t *LPMTrie) checkKey(key []byte) error {
	if uint32(len(key)) != t.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), t.keySize)
	}
	return nil
}

// Lookup returns the value of the longest stored prefix that matches key, or
// nil. The slice aliases the storage of the entry.
func (t *LPMTrie) Lookup(key []byte) []byte {
	if t.checkKey(key) != nil {
		return nil
	}
	plen := binary.NativeEndian.Uint32(key)
	if plen > t.dataBits() {
		return nil
	}
	data := key[4:]
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, l := range t.lens {
		if l > plen {
			continue
		}
		if e := t.entries[t.id(l, data)]; e != nil {
			return e.value
		}
	}
	return nil
}

// Update stores value under the prefix of key, replacing the value of a
// stored prefix. A value of [UpdateExist] or more fails with
// [ErrInvalidFlags], a prefix length above the data bits with
// [ErrInvalidKey], and a new prefix in a trie that already holds max entries
// prefixes with [ErrNoSpace]; see [LPMTrie] for the rest.
func (t *LPMTrie) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if err := t.checkKey(key); err != nil {
		return err
	}
	if uint32(len(value)) != t.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), t.valueSize)
	}
	plen := binary.NativeEndian.Uint32(key)
	if plen > t.dataBits() {
		return fmt.Errorf("%w: prefix length %d above %d bits", ErrInvalidKey, plen, t.dataBits())
	}
	id := t.id(plen, key[4:])
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[id]
	full := uint32(len(t.entries)) >= t.max
	if t.legacy && full {
		return ErrNoSpace
	}
	if e != nil && flags == UpdateNoExist {
		return ErrKeyExist
	}
	if e == nil && flags == UpdateExist {
		return ErrKeyNotExist
	}
	if e != nil {
		copy(e.value, value)
		e.data = bytes.Clone(key[4:])
		return nil
	}
	if full {
		return ErrNoSpace
	}
	t.entries[id] = &lpmEntry{plen: plen, data: bytes.Clone(key[4:]), value: bytes.Clone(value)}
	t.lenCount[plen]++
	if t.lenCount[plen] == 1 {
		t.lens = append(t.lens, plen)
		slices.SortFunc(t.lens, func(a, b uint32) int { return int(b) - int(a) })
	}
	return nil
}

// Delete removes the prefix of key, failing with [ErrKeyNotExist] if it is
// not stored and with [ErrInvalidKey] for a prefix length above the data
// bits.
func (t *LPMTrie) Delete(key []byte) error {
	if err := t.checkKey(key); err != nil {
		return err
	}
	plen := binary.NativeEndian.Uint32(key)
	if plen > t.dataBits() {
		return fmt.Errorf("%w: prefix length %d above %d bits", ErrInvalidKey, plen, t.dataBits())
	}
	id := t.id(plen, key[4:])
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries[id] == nil {
		return ErrKeyNotExist
	}
	delete(t.entries, id)
	t.lenCount[plen]--
	if t.lenCount[plen] == 0 {
		delete(t.lenCount, plen)
		t.lens = slices.DeleteFunc(t.lens, func(l uint32) bool { return l == plen })
	}
	return nil
}

// bitAt returns bit i of data, counting from the most significant bit of
// the first byte.
func bitAt(data []byte, i uint32) byte { return data[i/8] >> (7 - i%8) & 1 }

// postOrder compares two prefixes in the order GetNextKey walks them: the
// 0 subtree before the 1 subtree, a prefix after the prefixes it contains.
func postOrder(a, b *lpmEntry) int {
	n := min(a.plen, b.plen)
	for i := uint32(0); i < n; i++ {
		if x, y := bitAt(a.data, i), bitAt(b.data, i); x != y {
			return int(x) - int(y)
		}
	}
	return int(b.plen) - int(a.plen)
}

// sorted returns the entries in walk order. The caller holds the lock.
func (t *LPMTrie) sorted() []*lpmEntry {
	es := make([]*lpmEntry, 0, len(t.entries))
	for _, e := range t.entries {
		es = append(es, e)
	}
	slices.SortFunc(es, postOrder)
	return es
}

func (t *LPMTrie) keyOf(e *lpmEntry) []byte { return LPMKey(e.plen, e.data) }

// Keys returns the keys of the stored prefixes in the order of GetNextKey.
func (t *LPMTrie) Keys() [][]byte {
	t.mu.RLock()
	defer t.mu.RUnlock()
	es := t.sorted()
	keys := make([][]byte, len(es))
	for i, e := range es {
		keys[i] = t.keyOf(e)
	}
	return keys
}

// NextKey returns the key that follows key in the walk of the trie
// (BPF_MAP_GET_NEXT_KEY). A nil key, a prefix length above the data bits or a
// prefix that is not stored returns the first key. After the last key it
// fails with [ErrKeyNotExist]; an empty trie does too. A key of the wrong
// size fails with [ErrInvalidKey].
func (t *LPMTrie) NextKey(key []byte) ([]byte, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	es := t.sorted()
	if len(es) == 0 {
		return nil, ErrKeyNotExist
	}
	next := 0
	if key != nil {
		if err := t.checkKey(key); err != nil {
			return nil, err
		}
		plen := binary.NativeEndian.Uint32(key)
		if plen <= t.dataBits() {
			id := t.id(plen, key[4:])
			for i, e := range es {
				if t.id(e.plen, e.data) == id {
					next = i + 1
					break
				}
			}
		}
	}
	if next >= len(es) {
		return nil, ErrKeyNotExist
	}
	return t.keyOf(es[next]), nil
}
