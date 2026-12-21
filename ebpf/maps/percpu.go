package maps

import (
	"errors"
	"fmt"
	"iter"
)

// ErrInvalidCPU reports a CPU number at or above the CPU count of a per-CPU
// map, or a CPU count below one (EINVAL).
var ErrInvalidCPU = errors.New("maps: invalid cpu")

// PerCPU is a map that keeps one value per CPU for every key: the kernel's
// BPF_MAP_TYPE_PERCPU_ARRAY, PERCPU_HASH and LRU_PERCPU_HASH.
//
// A program sees only the slot of the CPU it runs on. The helpers of package
// ebpf therefore use [PerCPU.LookupCPU] and [PerCPU.UpdateCPU] with the CPU of
// the run. The host sees all slots at once, in the layout of the bpf(2)
// syscall: [PerCPU.LookupAll] returns CPUs() values, each padded to a
// multiple of 8 bytes, and [PerCPU.UpdateAll] takes the same layout.
//
// The plain [Map] methods stand in for the host: Lookup returns the value of
// CPU 0, and Update stores the given value on every CPU. Delete removes the
// key on all CPUs.
type PerCPU interface {
	Map

	// CPUs returns the number of CPUs, the number of values per key.
	CPUs() int

	// LookupCPU returns the value of key on cpu, or nil if the key is absent,
	// invalid or cpu is at or above CPUs. The slice aliases the storage of
	// that slot, like [Map.Lookup].
	LookupCPU(key []byte, cpu uint32) []byte

	// UpdateCPU stores value in the slot of cpu subject to flags. A key that
	// is created gets zeroed values on the other CPUs. An existing key keeps
	// the values of the other CPUs. A cpu at or above CPUs fails with
	// [ErrInvalidCPU].
	UpdateCPU(key, value []byte, cpu uint32, flags uint64) error

	// LookupAll returns a copy of all values of key, CPUs() times
	// round_up(ValueSize, 8) bytes: the layout of BPF_MAP_LOOKUP_ELEM on a
	// per-CPU map. It returns nil if the key is absent or invalid.
	LookupAll(key []byte) []byte

	// UpdateAll stores all values of key from values, in the layout of
	// LookupAll (BPF_MAP_UPDATE_ELEM on a per-CPU map), subject to flags. The
	// padding bytes after each value are stored too, as the kernel does. A
	// slice of any other length fails with [ErrInvalidValue].
	UpdateAll(key, values []byte, flags uint64) error
}

// layout describes how the values of one key are stored: cpus slots of
// stride bytes each, the first valueSize bytes of a slot being the value.
type layout struct {
	cpus      int
	valueSize uint32
	stride    uint32
}

// newPerCPULayout returns the syscall layout, with 8-byte aligned slots.
func newPerCPULayout(valueSize uint32, cpus int) layout {
	if valueSize == 0 {
		panic("maps: per-CPU value size must be non-zero")
	}
	if cpus < 1 {
		panic("maps: per-CPU map needs at least one CPU")
	}
	return layout{cpus: cpus, valueSize: valueSize, stride: (valueSize + 7) &^ 7}
}

// size is the size of the values of one key.
func (l layout) size() int { return l.cpus * int(l.stride) }

func (l layout) slot(buf []byte, cpu int) []byte {
	off := cpu * int(l.stride)
	return buf[off : off+int(l.valueSize) : off+int(l.valueSize)]
}

// fill copies value into every slot.
func (l layout) fill(buf, value []byte) {
	for cpu := range l.cpus {
		copy(l.slot(buf, cpu), value)
	}
}

// setAll copies the values of a syscall-layout buffer and leaves the padding
// zero: Linux 7.0 and later ignore the padding of a syscall update, earlier
// kernels stored it.
func (l layout) setAll(buf, values []byte) {
	for cpu := range l.cpus {
		off := cpu * int(l.stride)
		copy(buf[off:off+int(l.valueSize)], values[off:off+int(l.valueSize)])
	}
}

func (l layout) checkValue(value []byte) error {
	if uint32(len(value)) != l.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), l.valueSize)
	}
	return nil
}

func (l layout) checkValues(values []byte) error {
	if len(values) != l.size() {
		return fmt.Errorf("%w: size %d, want %d (%d CPUs of %d bytes)", ErrInvalidValue, len(values), l.size(), l.cpus, l.stride)
	}
	return nil
}

func (l layout) checkCPU(cpu uint32) error {
	if uint64(cpu) >= uint64(l.cpus) {
		return fmt.Errorf("%w: cpu %d of %d", ErrInvalidCPU, cpu, l.cpus)
	}
	return nil
}

// cpuSeq yields the slot of cpu for each entry of a snapshot.
func cpuSeq(keys [][]byte, get func(key []byte) []byte) iter.Seq2[[]byte, []byte] {
	return func(yield func([]byte, []byte) bool) {
		for _, k := range keys {
			v := get(k)
			if v == nil {
				continue // deleted meanwhile
			}
			if !yield(k, v) {
				return
			}
		}
	}
}
