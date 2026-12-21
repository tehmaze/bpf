package maps

import (
	"bytes"
	"fmt"
	"iter"
	"slices"
	"sync"
)

// PerCPUHash is a BPF_MAP_TYPE_PERCPU_HASH (Linux 4.6): a [Hash] with one
// value per CPU for each key. Capacity and errors follow Hash: a new key in a
// full map fails with [ErrFull] (E2BIG), UpdateNoExist on a present key with
// [ErrKeyExist] (EEXIST) and UpdateExist on an absent key with
// [ErrKeyNotExist] (ENOENT).
//
// A key created from one CPU has zeroed values on the other CPUs.
type PerCPUHash struct {
	mapFlags
	mapKptrs

	mu      sync.RWMutex
	keySize uint32
	l       layout
	max     uint32
	m       map[string][]byte
}

var _ PerCPU = (*PerCPUHash)(nil)

// NewPerCPUHash returns a per-CPU hash map with values on cpus CPUs. It
// panics if keySize, valueSize or cpus is zero.
func NewPerCPUHash(keySize, valueSize, maxEntries uint32, cpus int) *PerCPUHash {
	if keySize == 0 {
		panic("maps: hash key size must be non-zero")
	}
	return &PerCPUHash{keySize: keySize, l: newPerCPULayout(valueSize, cpus), max: maxEntries, m: make(map[string][]byte)}
}

// Type returns [TypePerCPUHash].
func (h *PerCPUHash) Type() Type { return TypePerCPUHash }

// KeySize returns the size of a key.
func (h *PerCPUHash) KeySize() uint32 { return h.keySize }

// ValueSize returns the size of a value on one CPU.
func (h *PerCPUHash) ValueSize() uint32 { return h.l.valueSize }

// MaxEntries returns the capacity.
func (h *PerCPUHash) MaxEntries() uint32 { return h.max }

// CPUs returns the number of CPUs.
func (h *PerCPUHash) CPUs() int { return h.l.cpus }

// Len returns the number of keys.
func (h *PerCPUHash) Len() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.m)
}

// Lookup returns the value of CPU 0, or nil.
func (h *PerCPUHash) Lookup(key []byte) []byte { return h.LookupCPU(key, 0) }

// LookupCPU returns the value of key on cpu, aliasing the storage, or nil.
func (h *PerCPUHash) LookupCPU(key []byte, cpu uint32) []byte {
	if uint32(len(key)) != h.keySize || int(cpu) >= h.l.cpus {
		return nil
	}
	h.mu.RLock()
	e := h.m[string(key)]
	h.mu.RUnlock()
	if e == nil {
		return nil
	}
	return h.l.slot(e, int(cpu))
}

// LookupAll returns a copy of the values of all CPUs in the layout of the
// syscall, or nil if the key is absent.
func (h *PerCPUHash) LookupAll(key []byte) []byte {
	if uint32(len(key)) != h.keySize {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	e := h.m[string(key)]
	if e == nil {
		return nil
	}
	return bytes.Clone(e)
}

// Update stores value on every CPU.
func (h *PerCPUHash) Update(key, value []byte, flags uint64) error {
	return h.update(key, value, -1, flags, false)
}

// UpdateCPU stores value on cpu only; a new key gets zero on the others.
func (h *PerCPUHash) UpdateCPU(key, value []byte, cpu uint32, flags uint64) error {
	if err := h.l.checkCPU(cpu); err != nil {
		return err
	}
	return h.update(key, value, int(cpu), flags, false)
}

// UpdateAll stores the values of all CPUs, in the layout of LookupAll.
func (h *PerCPUHash) UpdateAll(key, values []byte, flags uint64) error {
	return h.update(key, values, -1, flags, true)
}

func (h *PerCPUHash) update(key, value []byte, cpu int, flags uint64, all bool) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if uint32(len(key)) != h.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), h.keySize)
	}
	var err error
	if all {
		err = h.l.checkValues(value)
	} else {
		err = h.l.checkValue(value)
	}
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.m[string(key)]
	if ok {
		if flags == UpdateNoExist {
			return ErrKeyExist
		}
	} else {
		if flags == UpdateExist {
			return ErrKeyNotExist
		}
		if uint32(len(h.m)) >= h.max {
			return ErrFull
		}
		e = make([]byte, h.l.size())
		h.m[string(key)] = e
	}
	switch {
	case all:
		h.l.setAll(e, value)
	case cpu < 0:
		h.l.fill(e, value)
	default:
		copy(h.l.slot(e, cpu), value)
	}
	return nil
}

// Delete removes key on all CPUs, failing with [ErrKeyNotExist] if it is
// absent.
func (h *PerCPUHash) Delete(key []byte) error {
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
func (h *PerCPUHash) Keys() [][]byte {
	h.mu.RLock()
	keys := make([][]byte, 0, len(h.m))
	for k := range h.m {
		keys = append(keys, []byte(k))
	}
	h.mu.RUnlock()
	slices.SortFunc(keys, bytes.Compare)
	return keys
}

// All iterates over a snapshot of the entries in ascending key order,
// yielding the value of CPU 0. The map is not locked while yielding.
func (h *PerCPUHash) All() iter.Seq2[[]byte, []byte] { return h.AllCPU(0) }

// AllCPU is like [PerCPUHash.All] with the values of cpu; it yields nothing
// for a cpu out of range. bpf_for_each_map_elem uses it with the CPU of the
// run.
func (h *PerCPUHash) AllCPU(cpu uint32) iter.Seq2[[]byte, []byte] {
	if int(cpu) >= h.l.cpus {
		return func(func([]byte, []byte) bool) {}
	}
	return cpuSeq(h.Keys(), func(k []byte) []byte { return h.LookupCPU(k, cpu) })
}
