package maps

import (
	"iter"
	"slices"
)

// LRUHash is a BPF_MAP_TYPE_LRU_HASH (Linux 4.10): a [Hash] that evicts the
// least recently used element instead of failing when a new key arrives in a
// full map.
//
// Update never fails with [ErrFull]. UpdateNoExist on a present key fails with
// [ErrKeyExist] and UpdateExist on an absent key with [ErrKeyNotExist], as
// for Hash. A program lookup ([LRUHash.Lookup]) and an update of an existing
// key mark the element as recently used, so it survives the next eviction.
// [LRUHash.Peek] and iteration do not, like the bpf(2) lookup and
// BPF_MAP_GET_NEXT_KEY.
//
// The eviction is a model of the kernel's, not a copy, and the number of
// elements and the choice of victim differ from it. Measured on Linux 4.19 to
// 7.3, a kernel LRU_HASH map can hold far fewer than max_entries elements: it
// frees elements in batches, so a 16-entry map filled three times over held 5,
// and with a few CPUs it may evict before it is full. An element that was
// just updated is not always protected either. LRU_PERCPU_HASH behaved closer
// to this model. What matches the kernel is that a map never exceeds
// MaxEntries, an update never fails with [ErrFull] and the errors for the
// update flags. This map evicts one element at a time and holds MaxEntries
// elements once it is full. Do not rely on which element goes, or on the
// count, matching a kernel.
type LRUHash struct {
	mapFlags

	c *lruCore
}

// NewLRUHash returns an LRU hash map. flags is the creation flags; only
// [FlagNoCommonLRU] is meaningful. cpus is the number of CPUs, which only
// matters with FlagNoCommonLRU, where each CPU evicts from a list of its own
// and MaxEntries is rounded up to a multiple of cpus. It panics if keySize,
// valueSize or maxEntries is zero, or if [WithTimer] names an offset that is
// unaligned or outside the value or [WithSpinLock] is given: this package
// has no spin lock in an LRU map.
func NewLRUHash(keySize, valueSize, maxEntries, flags uint32, cpus int, opts ...Option) *LRUHash {
	sp := newSpecials(valueSize, opts)
	if sp.lock.ok {
		panic("maps: an LRU hash cannot have a spin lock")
	}
	return &LRUHash{mapFlags: mapFlags{flags}, c: newLRUCore(keySize, plainLayout(valueSize), maxEntries, flags, cpus, sp)}
}

// Type returns [TypeLRUHash].
func (h *LRUHash) Type() Type { return TypeLRUHash }

// KeySize returns the size of a key.
func (h *LRUHash) KeySize() uint32 { return h.c.keySize }

// ValueSize returns the size of a value.
func (h *LRUHash) ValueSize() uint32 { return h.c.l.valueSize }

// MaxEntries returns the capacity.
func (h *LRUHash) MaxEntries() uint32 { return h.c.max }

// Len returns the number of entries.
func (h *LRUHash) Len() int { return h.c.len() }

// Timer returns the offset of the struct bpf_timer in a value, and false if
// the values have none.
func (h *LRUHash) Timer() (uint32, bool) { return h.c.sp.timer.off, h.c.sp.timer.ok }

// KeyOf returns a copy of the key of the element whose storage is value, as
// returned by Lookup. It finds elements only in a map with a timer.
func (h *LRUHash) KeyOf(value []byte) ([]byte, bool) {
	if len(value) == 0 {
		return nil, false
	}
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	n := h.c.byBuf[&value[0]]
	if n == nil {
		return nil, false
	}
	return []byte(n.key), true
}

// Kptrs returns the kptr fields of the values.
func (h *LRUHash) Kptrs() []KptrField { return slices.Clone(h.c.sp.kptrs) }

// KptrOwns implements [KptrMap.KptrOwns].
func (h *LRUHash) KptrOwns(value []byte) bool {
	if h.c.sp.kp == nil || len(value) == 0 {
		return false
	}
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	return h.c.byBuf[&value[0]] != nil
}

// KptrSlot implements [KptrMap.KptrSlot].
func (h *LRUHash) KptrSlot(value []byte, off uint32) (KptrField, bool) {
	if !h.KptrOwns(value) {
		return KptrField{}, false
	}
	return h.c.sp.kp.slot(off)
}

// KptrXchg implements [KptrMap.KptrXchg].
func (h *LRUHash) KptrXchg(value []byte, off uint32, addr uint64, ref KptrRef) (uint64, KptrRef, bool) {
	if h.c.sp.kp == nil || len(value) == 0 {
		return 0, nil, false
	}
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	if h.c.byBuf[&value[0]] == nil {
		return 0, nil, false
	}
	if _, ok := h.c.sp.kp.slot(off); !ok {
		return 0, nil, false
	}
	oldAddr, oldRef := h.c.sp.kp.xchg(value, off, addr, ref)
	return oldAddr, oldRef, true
}

// Close releases the references that the elements hold in their kptr slots,
// as the kernel does when it frees the map. The entries stay.
func (h *LRUHash) Close() {
	if h.c.sp.kp != nil {
		h.c.sp.kp.closeAll()
	}
}

// WatchRelease registers fn for [TimerMap.WatchRelease]: it is called for an
// element that is deleted, evicted, or overwritten by an update.
func (h *LRUHash) WatchRelease(fn func(value []byte)) (stop func()) { return h.c.rel.watch(fn) }

// Lookup returns the value stored under key, or nil, and marks it recently
// used. The slice aliases the storage of the entry.
func (h *LRUHash) Lookup(key []byte) []byte { return h.c.get(key, true) }

// Peek is Lookup without marking the element as used, for the host.
func (h *LRUHash) Peek(key []byte) []byte { return h.c.get(key, false) }

// Update stores value under key, evicting an element if the map is full. With
// FlagNoCommonLRU a new key goes to the list of CPU 0.
func (h *LRUHash) Update(key, value []byte, flags uint64) error {
	return h.c.put(key, value, 0, -1, flags, false)
}

// UpdateCPU is Update for a program that runs on cpu: with FlagNoCommonLRU a
// new key goes to the list of that CPU and evicts from it.
func (h *LRUHash) UpdateCPU(key, value []byte, cpu uint32, flags uint64) error {
	return h.c.put(key, value, int(cpu), -1, flags, false)
}

// Delete removes key, failing with [ErrKeyNotExist] if it is absent.
func (h *LRUHash) Delete(key []byte) error { return h.c.delete(key) }

// Keys returns a snapshot of the keys in ascending byte order.
func (h *LRUHash) Keys() [][]byte { return h.c.keys() }

// All iterates over a snapshot of the entries in ascending key order. Values
// alias the entries' storage. The map is not locked while yielding.
func (h *LRUHash) All() iter.Seq2[[]byte, []byte] { return h.c.all(0) }

// LRUPerCPUHash is a BPF_MAP_TYPE_LRU_PERCPU_HASH (Linux 4.10): an
// [LRUHash] with one value per CPU for each key. It implements [PerCPU]; a
// key created from one CPU has zeroed values on the others.
//
// Lookups through [LRUPerCPUHash.Lookup] and [LRUPerCPUHash.LookupCPU] mark
// the element as recently used; [LRUPerCPUHash.LookupAll], the host's
// bpf(2) lookup, does not.
type LRUPerCPUHash struct {
	mapFlags
	mapKptrs

	c *lruCore
}

var _ PerCPU = (*LRUPerCPUHash)(nil)

// NewLRUPerCPUHash returns an LRU hash map with values on cpus CPUs; flags
// is as for [NewLRUHash]. It panics if keySize, valueSize, maxEntries or cpus
// is zero.
func NewLRUPerCPUHash(keySize, valueSize, maxEntries, flags uint32, cpus int) *LRUPerCPUHash {
	return &LRUPerCPUHash{mapFlags: mapFlags{flags}, c: newLRUCore(keySize, newPerCPULayout(valueSize, cpus), maxEntries, flags, cpus, specials{})}
}

// Type returns [TypeLRUPerCPUHash].
func (h *LRUPerCPUHash) Type() Type { return TypeLRUPerCPUHash }

// KeySize returns the size of a key.
func (h *LRUPerCPUHash) KeySize() uint32 { return h.c.keySize }

// ValueSize returns the size of a value on one CPU.
func (h *LRUPerCPUHash) ValueSize() uint32 { return h.c.l.valueSize }

// MaxEntries returns the capacity.
func (h *LRUPerCPUHash) MaxEntries() uint32 { return h.c.max }

// CPUs returns the number of CPUs.
func (h *LRUPerCPUHash) CPUs() int { return h.c.l.cpus }

// Len returns the number of keys.
func (h *LRUPerCPUHash) Len() int { return h.c.len() }

// Lookup returns the value of CPU 0, or nil, and marks the key recently used.
func (h *LRUPerCPUHash) Lookup(key []byte) []byte { return h.LookupCPU(key, 0) }

// LookupCPU returns the value of key on cpu, aliasing the storage, or nil,
// and marks the key recently used.
func (h *LRUPerCPUHash) LookupCPU(key []byte, cpu uint32) []byte {
	if int(cpu) >= h.c.l.cpus {
		return nil
	}
	b := h.c.get(key, true)
	if b == nil {
		return nil
	}
	return h.c.l.slot(b, int(cpu))
}

// LookupAll returns a copy of the values of all CPUs in the layout of the
// syscall, or nil if the key is absent. It does not mark the key as used.
func (h *LRUPerCPUHash) LookupAll(key []byte) []byte {
	b := h.c.get(key, false)
	if b == nil {
		return nil
	}
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	return append([]byte(nil), b...)
}

// Update stores value on every CPU. With FlagNoCommonLRU a new key goes to
// the list of CPU 0.
func (h *LRUPerCPUHash) Update(key, value []byte, flags uint64) error {
	return h.c.put(key, value, 0, -1, flags, false)
}

// UpdateCPU stores value on cpu only; a new key gets zero on the others and,
// with FlagNoCommonLRU, goes to the list of that CPU.
func (h *LRUPerCPUHash) UpdateCPU(key, value []byte, cpu uint32, flags uint64) error {
	if err := h.c.l.checkCPU(cpu); err != nil {
		return err
	}
	return h.c.put(key, value, int(cpu), int(cpu), flags, false)
}

// UpdateAll stores the values of all CPUs, in the layout of LookupAll. With
// FlagNoCommonLRU a new key goes to the list of CPU 0.
func (h *LRUPerCPUHash) UpdateAll(key, values []byte, flags uint64) error {
	return h.c.put(key, values, 0, -1, flags, true)
}

// Delete removes key on all CPUs, failing with [ErrKeyNotExist] if it is
// absent.
func (h *LRUPerCPUHash) Delete(key []byte) error { return h.c.delete(key) }

// Keys returns a snapshot of the keys in ascending byte order.
func (h *LRUPerCPUHash) Keys() [][]byte { return h.c.keys() }

// All iterates over a snapshot of the entries in ascending key order,
// yielding the value of CPU 0.
func (h *LRUPerCPUHash) All() iter.Seq2[[]byte, []byte] { return h.c.all(0) }

// AllCPU is like [LRUPerCPUHash.All] with the values of cpu.
func (h *LRUPerCPUHash) AllCPU(cpu uint32) iter.Seq2[[]byte, []byte] { return h.c.all(cpu) }
