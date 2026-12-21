package maps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"reflect"
	"runtime"
	"slices"
	"sync"
)

// FlagInnerMap is BPF_F_INNER_MAP (Linux 5.10). It is a flag of the inner map
// template ([Spec.Inner]): the inner maps stored in the map of maps need not
// have the template's max_entries, and all other properties must still
// match. The kernel compares the map flags exactly, so the inner maps carry
// the flag too. The kernel refuses it on the map of maps itself (EINVAL), and so does
// [New].
const FlagInnerMap uint32 = 1 << 12

// Errors specific to maps of maps.
var (
	// ErrMapMismatch reports an inner map that does not match the template
	// of the map of maps: another type, key size, value size or, unless the
	// map of maps has [FlagInnerMap], another capacity (EINVAL).
	ErrMapMismatch = errors.New("maps: inner map does not match the template")

	// ErrNoSuchMap reports a raw update whose value is not the ID of a map
	// that is held by a map of maps (EBADF, the kernel's answer for a file
	// descriptor that is not open).
	ErrNoSuchMap = errors.New("maps: no map with this ID")
)

// MapOfMaps is a BPF_MAP_TYPE_ARRAY_OF_MAPS or a BPF_MAP_TYPE_HASH_OF_MAPS
// (both Linux 4.12): a table whose values are other maps. All inner maps are
// alike: they have the type, key size and value size of the template that the
// map of maps was created with.
//
// The host fills the table with [MapOfMaps.Set] and reads it with
// [MapOfMaps.Get]. A program that looks up a key gets a handle to the inner
// map, which it can pass to the map helpers, or NULL for an empty slot. A
// program cannot update or delete entries of a map of maps.
//
// The plain [Map] methods use the layout of the bpf(2) syscall, where a value
// is 4 bytes: [MapOfMaps.Lookup] returns the ID of the inner map as a
// little-endian number, and [MapOfMaps.Update] takes such an ID, as given by
// [ID], where the kernel takes a file descriptor.
//
// The semantics follow the kernel:
//
//   - The array variant has a fixed number of slots, empty at first. Keys
//     are 4-byte little-endian indexes. A lookup of an empty slot, and a
//     delete of one, fail with ENOENT, an index at or above max_entries with
//     E2BIG. An update accepts only BPF_ANY and fails with EINVAL for
//     UpdateNoExist and UpdateExist. Delete empties a slot, unlike the delete
//     of a plain array.
//   - The hash variant has the key size of its creation and holds at most
//     max_entries inner maps. The update flags and errors are those of
//     [Hash].
//   - An inner map that does not match the template is refused with EINVAL.
//
// A MapOfMaps is safe for concurrent use.
type MapOfMaps struct {
	typ      Type
	keySize  uint32
	max      uint32
	flags    uint32
	template Spec

	*mapSlots
}

// mapSlots is the table of a map of maps. It is separate from the map so that
// the cleanup of an unreachable MapOfMaps can release the IDs it held.
type mapSlots struct {
	mu   sync.RWMutex
	arr  []Map
	hash map[string]Map
}

// NewArrayOfMaps returns an array of maps with maxEntries empty slots. inner
// is the template: the shape of the maps that the slots accept. flags are the
// map flags of the outer map. The template must be a
// valid [Spec] of a map type that this package implements, and not a map of
// maps or a program array. Its Flags may have [FlagInnerMap].
func NewArrayOfMaps(inner Spec, maxEntries, flags uint32) (*MapOfMaps, error) {
	return newMapOfMaps(TypeArrayOfMaps, 4, inner, maxEntries, flags)
}

// NewHashOfMaps returns a hash of maps with keys of keySize bytes and room for
// maxEntries inner maps. See [NewArrayOfMaps] for inner and flags.
func NewHashOfMaps(keySize uint32, inner Spec, maxEntries, flags uint32) (*MapOfMaps, error) {
	return newMapOfMaps(TypeHashOfMaps, keySize, inner, maxEntries, flags)
}

func newMapOfMaps(t Type, keySize uint32, inner Spec, maxEntries, flags uint32) (*MapOfMaps, error) {
	if keySize == 0 || maxEntries == 0 {
		return nil, fmt.Errorf("%w: %v: key size and max entries must be non-zero", ErrInvalidSpec, t)
	}
	switch inner.Type {
	case TypeArrayOfMaps, TypeHashOfMaps:
		return nil, fmt.Errorf("%w: %v: the inner map cannot be a %v", ErrInvalidSpec, t, inner.Type)
	case TypeProgArray:
		// The kernel answers ENOTSUPP.
		return nil, fmt.Errorf("%w: %v: the inner map cannot be a %v", ErrInvalidSpec, t, inner.Type)
	}
	if flags&FlagInnerMap != 0 {
		return nil, fmt.Errorf("%w: %v: BPF_F_INNER_MAP belongs to the inner map template", ErrInvalidSpec, t)
	}
	probe := inner
	switch probe.Type {
	case TypeArray, TypePerCPUArray:
		// Do not allocate a big array only to check its sizes.
		probe.MaxEntries = min(probe.MaxEntries, 1)
	}
	if _, err := New(probe); err != nil {
		return nil, fmt.Errorf("%w: %v: inner map template: %w", ErrInvalidSpec, t, err)
	}
	m := &MapOfMaps{typ: t, keySize: keySize, max: maxEntries, flags: flags, template: inner, mapSlots: &mapSlots{}}
	if t == TypeArrayOfMaps {
		m.arr = make([]Map, maxEntries)
	} else {
		m.hash = make(map[string]Map)
	}
	runtime.AddCleanup(m, (*mapSlots).releaseAll, m.mapSlots)
	return m, nil
}

// Type returns [TypeArrayOfMaps] or [TypeHashOfMaps].
func (m *MapOfMaps) Type() Type { return m.typ }

// KeySize returns the size of a key: 4 for the array variant.
func (m *MapOfMaps) KeySize() uint32 { return m.keySize }

// ValueSize returns 4, the size of the file descriptor or ID that stands for
// an inner map in the syscall layout.
func (m *MapOfMaps) ValueSize() uint32 { return 4 }

// MaxEntries returns the number of slots, or the most inner maps of the hash
// variant.
func (m *MapOfMaps) MaxEntries() uint32 { return m.max }

// Flags returns the map flags the map was created with.
func (m *MapOfMaps) Flags() uint32 { return m.flags }

// Template returns the template that inner maps must match.
func (m *MapOfMaps) Template() Spec { return m.template }

func (m *MapOfMaps) checkKey(key []byte) error {
	if uint32(len(key)) != m.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), m.keySize)
	}
	return nil
}

// index decodes the key of the array variant.
func (m *MapOfMaps) index(key []byte) (uint32, bool) {
	i := binary.LittleEndian.Uint32(key)
	return i, i < m.max
}

// Get returns the inner map stored under key, or nil if the slot is empty or
// the key is invalid.
func (m *MapOfMaps) Get(key []byte) Map {
	if uint32(len(key)) != m.keySize {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.typ == TypeArrayOfMaps {
		if i, ok := m.index(key); ok {
			return m.arr[i]
		}
		return nil
	}
	return m.hash[string(key)]
}

// Lookup returns the ID of the inner map under key as 4 little-endian bytes,
// or nil if there is none. This is what BPF_MAP_LOOKUP_ELEM returns. The
// slice is a copy.
func (m *MapOfMaps) Lookup(key []byte) []byte {
	inner := m.Get(key)
	if inner == nil {
		return nil
	}
	return binary.LittleEndian.AppendUint32(nil, ID(inner))
}

// Set stores inner under key, replacing the previous inner map; it is
// [MapOfMaps.Put] with [UpdateAny].
func (m *MapOfMaps) Set(key []byte, inner Map) error {
	return m.Put(key, inner, UpdateAny)
}

// Put stores inner under key subject to the update flags. inner must match
// the template (see [ErrMapMismatch]), which is checked first, as the kernel
// resolves the inner map before it looks at the flags and the key. The errors are those of the kernel's
// update of the type: [ErrFull] for an array index out of range or a new key
// of a full hash, [ErrKeyExist] and [ErrKeyNotExist] for the flags.
func (m *MapOfMaps) Put(key []byte, inner Map, flags uint64) error {
	if err := m.checkKey(key); err != nil {
		return err
	}
	if inner == nil {
		return fmt.Errorf("%w: nil map", ErrNoSuchMap)
	}
	if err := m.accepts(inner); err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if m.typ == TypeArrayOfMaps {
		// Unlike the update of a plain array, only BPF_ANY is accepted.
		if flags != UpdateAny {
			return fmt.Errorf("%w: %#x on an array of maps", ErrInvalidFlags, flags)
		}
		if _, ok := m.index(key); !ok {
			return fmt.Errorf("%w: index %d, capacity %d", ErrFull, binary.LittleEndian.Uint32(key), m.max)
		}
	}
	if !reflect.TypeOf(inner).Comparable() {
		return fmt.Errorf("%w: map of type %T cannot be identified", ErrInvalidValue, inner)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var old Map
	if m.typ == TypeArrayOfMaps {
		i, _ := m.index(key)
		old = m.arr[i]
		m.arr[i] = inner
	} else {
		k := string(key)
		old = m.hash[k]
		switch {
		case old != nil && flags == UpdateNoExist:
			return ErrKeyExist
		case old == nil && flags == UpdateExist:
			return ErrKeyNotExist
		case old == nil && uint32(len(m.hash)) >= m.max:
			return ErrFull
		}
		m.hash[k] = inner
	}
	hold(inner)
	if old != nil {
		release(old)
	}
	return nil
}

// flagger is implemented by the maps that report their map flags.
type flagger interface{ Flags() uint32 }

// accepts checks inner against the template, as the kernel does when it
// stores a map in a map of maps: type, key size, value size and flags, and
// the capacity unless the template has [FlagInnerMap]. The maps of this
// package report their flags; for a map without a Flags method they are not
// compared.
func (m *MapOfMaps) accepts(inner Map) error {
	t := &m.template
	mismatch := func(what string, got, want any) error {
		return fmt.Errorf("%w: %s %v, template has %v", ErrMapMismatch, what, got, want)
	}
	switch {
	case inner.Type() != t.Type:
		return mismatch("type", inner.Type(), t.Type)
	case inner.KeySize() != t.KeySize:
		return mismatch("key size", inner.KeySize(), t.KeySize)
	case inner.ValueSize() != t.ValueSize:
		return mismatch("value size", inner.ValueSize(), t.ValueSize)
	case t.Flags&FlagInnerMap == 0 && inner.MaxEntries() != t.MaxEntries:
		return mismatch("max entries", inner.MaxEntries(), t.MaxEntries)
	}
	if f, ok := inner.(flagger); ok && f.Flags() != t.Flags {
		return mismatch("flags", f.Flags(), t.Flags)
	}
	return nil
}

// Update stores the inner map with the ID in value (4 bytes, little endian)
// under key, like BPF_MAP_UPDATE_ELEM with a file descriptor. The ID must
// belong to a map that a map of maps holds, see [ID]; otherwise the update
// fails with [ErrNoSuchMap]. Use [MapOfMaps.Put] to store a map directly.
func (m *MapOfMaps) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if err := m.checkKey(key); err != nil {
		return err
	}
	if len(value) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidValue, len(value))
	}
	id := binary.LittleEndian.Uint32(value)
	inner := ByID(id)
	if inner == nil {
		return fmt.Errorf("%w: %d", ErrNoSuchMap, id)
	}
	return m.Put(key, inner, flags)
}

// Delete empties the slot of key. It fails with [ErrKeyNotExist] if there is
// nothing under the key, and for the array variant with [ErrFull] if the
// index is out of range.
func (m *MapOfMaps) Delete(key []byte) error {
	if err := m.checkKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var old Map
	if m.typ == TypeArrayOfMaps {
		i, ok := m.index(key)
		if !ok {
			return fmt.Errorf("%w: index %d, capacity %d", ErrFull, binary.LittleEndian.Uint32(key), m.max)
		}
		old, m.arr[i] = m.arr[i], nil
	} else {
		old = m.hash[string(key)]
		delete(m.hash, string(key))
	}
	if old == nil {
		return ErrKeyNotExist
	}
	release(old)
	return nil
}

// Keys returns the keys that hold an inner map: in index order for the array
// variant and in ascending byte order for the hash variant.
func (m *MapOfMaps) Keys() [][]byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var keys [][]byte
	if m.typ == TypeArrayOfMaps {
		for i, e := range m.arr {
			if e != nil {
				keys = append(keys, binary.LittleEndian.AppendUint32(nil, uint32(i)))
			}
		}
		return keys
	}
	for k := range m.hash {
		keys = append(keys, []byte(k))
	}
	slices.SortFunc(keys, slices.Compare)
	return keys
}

// NextKey returns the key that follows key, with the semantics of
// BPF_MAP_GET_NEXT_KEY. A nil key yields the first one. The array variant
// walks every index, empty slots included, and fails with [ErrKeyNotExist]
// after the last. For the hash variant, a key that is absent restarts the
// walk like the kernel does; the order is ascending bytes, which differs from
// the kernel's bucket order.
func (m *MapOfMaps) NextKey(key []byte) ([]byte, error) {
	if key != nil {
		if err := m.checkKey(key); err != nil {
			return nil, err
		}
	}
	if m.typ == TypeArrayOfMaps {
		next := uint32(0)
		if key != nil {
			if i := binary.LittleEndian.Uint32(key); i < m.max {
				next = i + 1
			}
		}
		if next >= m.max {
			return nil, ErrKeyNotExist
		}
		return binary.LittleEndian.AppendUint32(nil, next), nil
	}
	keys := m.Keys()
	pos := 0
	if key != nil {
		if i, found := slices.BinarySearchFunc(keys, key, slices.Compare); found {
			pos = i + 1
		}
	}
	if pos >= len(keys) {
		return nil, ErrKeyNotExist
	}
	return keys[pos], nil
}

// All iterates over a snapshot of the slots that hold an inner map, with the
// key and the inner map.
func (m *MapOfMaps) All() iter.Seq2[[]byte, Map] {
	return func(yield func([]byte, Map) bool) {
		for _, k := range m.Keys() {
			if inner := m.Get(k); inner != nil && !yield(k, inner) {
				return
			}
		}
	}
}

// releaseAll gives up the references of a table that is no longer reachable.
func (s *mapSlots) releaseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.arr {
		if e != nil {
			release(e)
		}
	}
	for _, e := range s.hash {
		release(e)
	}
	s.arr, s.hash = nil, nil
}

// The registry gives IDs to the maps that maps of maps hold. A map has an ID
// while at least one slot holds it.
var registry = struct {
	mu   sync.Mutex
	next uint32
	byID map[uint32]*regEntry
	ids  map[Map]*regEntry
}{next: 1, byID: map[uint32]*regEntry{}, ids: map[Map]*regEntry{}}

type regEntry struct {
	id   uint32
	m    Map
	refs int
}

func hold(m Map) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	e := registry.ids[m]
	if e == nil {
		e = &regEntry{id: registry.next, m: m}
		registry.next++
		if registry.next == 0 {
			registry.next = 1
		}
		registry.ids[m] = e
		registry.byID[e.id] = e
	}
	e.refs++
}

func release(m Map) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	e := registry.ids[m]
	if e == nil {
		return
	}
	if e.refs--; e.refs == 0 {
		delete(registry.ids, m)
		delete(registry.byID, e.id)
	}
}

// ID returns the ID of m, which it has while a map of maps holds it, or 0.
// IDs start at 1 and are unique in the process. It is the number that
// [MapOfMaps.Lookup] returns.
func ID(m Map) uint32 {
	if m == nil || !reflect.TypeOf(m).Comparable() {
		return 0
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if e := registry.ids[m]; e != nil {
		return e.id
	}
	return 0
}

// ByID returns the map that has the ID, or nil if no map of maps holds a map
// with it.
func ByID(id uint32) Map {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if e := registry.byID[id]; e != nil {
		return e.m
	}
	return nil
}
