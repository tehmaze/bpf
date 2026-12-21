package maps

import (
	"encoding/binary"
	"fmt"
	"iter"
	"sync"
)

// PerCPUArray is a BPF_MAP_TYPE_PERCPU_ARRAY (Linux 4.6): an [Array] with one
// zero-initialised value per CPU for each of the indexes. Updates follow
// Array: a key at or above the capacity fails with [ErrFull] (E2BIG),
// UpdateNoExist with [ErrKeyExist] (EEXIST) and Delete is invalid (EINVAL).
// Flags above UpdateExist fail first, with [ErrInvalidFlags].
//
// Linux 7.0 added the BPF_F_CPU and BPF_F_ALL_CPUS update flags to the
// per-CPU maps, and its syscall accepts update flags 3 and ignores the padding
// of a value. None of the new flags are implemented, so flags above
// UpdateExist fail with [ErrInvalidFlags] as on earlier kernels; use
// [PerCPUArray.UpdateAll], [PerCPUArray.UpdateCPU] or the plain Update. The
// padding of UpdateAll is ignored as on 7.0.
type PerCPUArray struct {
	mapFlags
	mapKptrs

	mu  sync.RWMutex
	l   layout
	max uint32
	buf []byte
}

var _ PerCPU = (*PerCPUArray)(nil)

// NewPerCPUArray returns a per-CPU array of maxEntries indexes with a value of
// valueSize bytes on each of cpus CPUs. It panics if valueSize or cpus is
// zero or the storage would exceed 1<<31 bytes.
func NewPerCPUArray(valueSize, maxEntries uint32, cpus int) *PerCPUArray {
	l := newPerCPULayout(valueSize, cpus)
	if uint64(l.size())*uint64(maxEntries) > 1<<31 {
		panic("maps: per-CPU array too large")
	}
	return &PerCPUArray{l: l, max: maxEntries, buf: make([]byte, l.size()*int(maxEntries))}
}

// Type returns [TypePerCPUArray].
func (a *PerCPUArray) Type() Type { return TypePerCPUArray }

// KeySize returns 4.
func (a *PerCPUArray) KeySize() uint32 { return 4 }

// ValueSize returns the size of a value on one CPU.
func (a *PerCPUArray) ValueSize() uint32 { return a.l.valueSize }

// MaxEntries returns the number of indexes.
func (a *PerCPUArray) MaxEntries() uint32 { return a.max }

// CPUs returns the number of CPUs.
func (a *PerCPUArray) CPUs() int { return a.l.cpus }

func (a *PerCPUArray) elem(key []byte) ([]byte, bool) {
	if len(key) != 4 {
		return nil, false
	}
	i := binary.LittleEndian.Uint32(key)
	if i >= a.max {
		return nil, false
	}
	off := int(i) * a.l.size()
	return a.buf[off : off+a.l.size()], true
}

// Lookup returns the value of CPU 0, or nil if key is not a valid index.
func (a *PerCPUArray) Lookup(key []byte) []byte { return a.LookupCPU(key, 0) }

// LookupCPU returns the value at the index in key on cpu, aliasing the
// storage, or nil if the key is not a valid index or cpu is out of range.
func (a *PerCPUArray) LookupCPU(key []byte, cpu uint32) []byte {
	e, ok := a.elem(key)
	if !ok || int(cpu) >= a.l.cpus {
		return nil
	}
	return a.l.slot(e, int(cpu))
}

// LookupAll returns a copy of the values of all CPUs in the layout of the
// syscall, or nil if key is not a valid index.
func (a *PerCPUArray) LookupAll(key []byte) []byte {
	e, ok := a.elem(key)
	if !ok {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]byte(nil), e...)
}

// Update stores value on every CPU.
func (a *PerCPUArray) Update(key, value []byte, flags uint64) error {
	return a.update(key, value, -1, flags, false)
}

// UpdateCPU stores value on cpu only.
func (a *PerCPUArray) UpdateCPU(key, value []byte, cpu uint32, flags uint64) error {
	if err := a.l.checkCPU(cpu); err != nil {
		return err
	}
	return a.update(key, value, int(cpu), flags, false)
}

// UpdateAll stores the values of all CPUs, in the layout of LookupAll.
func (a *PerCPUArray) UpdateAll(key, values []byte, flags uint64) error {
	return a.update(key, values, -1, flags, true)
}

func (a *PerCPUArray) update(key, value []byte, cpu int, flags uint64, all bool) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	var err error
	if all {
		err = a.l.checkValues(value)
	} else {
		err = a.l.checkValue(value)
	}
	if err != nil {
		return err
	}
	e, ok := a.elem(key)
	if !ok {
		return fmt.Errorf("%w: index %d, capacity %d", ErrFull, binary.LittleEndian.Uint32(key), a.max)
	}
	if flags == UpdateNoExist {
		return ErrKeyExist
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case all:
		a.l.setAll(e, value)
	case cpu < 0:
		a.l.fill(e, value)
	default:
		copy(a.l.slot(e, cpu), value)
	}
	return nil
}

// Delete always fails with [ErrInvalidOperation], like the kernel.
func (a *PerCPUArray) Delete(key []byte) error { return ErrInvalidOperation }

// All iterates over all indexes in order, yielding the value of CPU 0. Keys
// are fresh 4-byte little-endian slices; values alias the map storage.
func (a *PerCPUArray) All() iter.Seq2[[]byte, []byte] { return a.AllCPU(0) }

// AllCPU is like [PerCPUArray.All] with the values of cpu; it yields nothing
// for a cpu out of range. bpf_for_each_map_elem uses it with the CPU of the
// run.
func (a *PerCPUArray) AllCPU(cpu uint32) iter.Seq2[[]byte, []byte] {
	return func(yield func([]byte, []byte) bool) {
		if int(cpu) >= a.l.cpus {
			return
		}
		for i := uint32(0); i < a.max; i++ {
			k := binary.LittleEndian.AppendUint32(nil, i)
			if !yield(k, a.LookupCPU(k, cpu)) {
				return
			}
		}
	}
}
