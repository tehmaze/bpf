package maps

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"sync"
)

// Map flags and limits of a [StackTrace].
const (
	// StackBuildID is BPF_F_STACK_BUILD_ID, the map flag that makes the
	// stacks of user space hold struct bpf_stack_build_id entries instead
	// of bare addresses.
	StackBuildID uint32 = 1 << 5

	// StackMaxDepth is the default of the kernel's perf_event_max_stack
	// sysctl, 127: the deepest stack that a map takes, so the largest value
	// size is 8 times this.
	StackMaxDepth = 127

	// StackBuildIDSize is the size of struct bpf_stack_build_id: a status
	// word, the 20-byte build id and a 64-bit offset or address.
	StackBuildIDSize = 32
)

// Stack ids are stored with these flags, a subset of the flags of
// bpf_get_stackid that concern the map.
const (
	// StackFastCompare is BPF_F_FAST_STACK_CMP: two stacks with the same
	// hash are the same stack.
	StackFastCompare uint64 = 1 << 9

	// StackReuseID is BPF_F_REUSE_STACKID: a stack may replace a different
	// stack that has the same id.
	StackReuseID uint64 = 1 << 10
)

// Values of the status word of a struct bpf_stack_build_id.
const (
	// StackBuildIDEmpty is BPF_STACK_BUILD_ID_EMPTY.
	StackBuildIDEmpty int32 = 0

	// StackBuildIDValid is BPF_STACK_BUILD_ID_VALID: the entry has a build
	// id and the offset into the file.
	StackBuildIDValid int32 = 1

	// StackBuildIDIP is BPF_STACK_BUILD_ID_IP: the build id could not be
	// found and the entry holds the instruction pointer instead.
	StackBuildIDIP int32 = 2
)

type stackBucket struct {
	hash uint64
	nr   int
	wide bool   // the entries are build id records
	data []byte // nr entries, of 32 bytes if wide and of 8 bytes if not
}

// StackTrace is a BPF_MAP_TYPE_STACK_TRACE (Linux 4.6): a table of call
// stacks that bpf_get_stackid fills. The key is a 4-byte stack id and the
// value an array of 64-bit addresses, innermost call first, padded with
// zeros to the value size. With [StackBuildID] the user space entries are
// 32-byte struct bpf_stack_build_id records.
//
// The kernel's view of the type, which this implementation follows:
//
//   - Creation needs a key size of 4, a non-zero max_entries, a value size
//     that is a non-zero multiple of 8 (of 32 with BPF_F_STACK_BUILD_ID) and
//     holds at most [StackMaxDepth] entries of that size; anything else is
//     EINVAL.
//     The flags may be BPF_F_STACK_BUILD_ID, BPF_F_NUMA_NODE, BPF_F_RDONLY and
//     BPF_F_WRONLY.
//   - There are as many ids as max_entries rounded up to a power of two
//     ([StackTrace.Buckets]); an id picks its bucket and holds one stack.
//   - Lookup from user space returns the stack, zero padded, or ENOENT for an
//     id that holds none or is out of range. Programs cannot look up.
//   - Update from user space is refused with EINVAL. Programs fill the map
//     with bpf_get_stackid, see [StackTrace.Put].
//   - Delete empties a bucket, ENOENT when it was empty and E2BIG for an id
//     past the buckets.
//   - get_next_key walks the ids that hold a stack, in increasing order.
//
// The ids that Put assigns come from a different hash than the kernel's, so
// the same stack gets a different id than on a real machine.
type StackTrace struct {
	mu        sync.RWMutex
	valueSize uint32
	max       uint32
	flags     uint32
	buckets   uint32
	entry     uint32 // bytes of one entry in a stack, 8 or 32
	stacks    map[uint32]*stackBucket
}

// NewStackTrace returns a stack trace map. The sizes follow the checks of
// BPF_MAP_CREATE, see [StackTrace]: an error wrapping [ErrInvalidSpec] is
// where the kernel answers EINVAL. flags are the map flags.
func NewStackTrace(valueSize, maxEntries, flags uint32) (*StackTrace, error) {
	const known = StackBuildID | 1<<2 | 1<<3 | 1<<4 // NUMA_NODE, RDONLY, WRONLY
	entry := uint32(8)
	if flags&StackBuildID != 0 {
		entry = StackBuildIDSize
	}
	switch {
	case maxEntries == 0:
		return nil, fmt.Errorf("%w: a stack trace map needs max entries", ErrInvalidSpec)
	case flags&^known != 0:
		return nil, fmt.Errorf("%w: stack trace map flags %#x", ErrInvalidSpec, flags)
	case valueSize < 8 || valueSize%entry != 0:
		return nil, fmt.Errorf("%w: stack trace value size %d is not a multiple of %d", ErrInvalidSpec, valueSize, entry)
	case valueSize/entry > StackMaxDepth:
		return nil, fmt.Errorf("%w: stack trace value size %d holds more than %d entries", ErrInvalidSpec, valueSize, StackMaxDepth)
	case maxEntries > 1<<31:
		return nil, fmt.Errorf("%w: stack trace max entries %d", ErrInvalidSpec, maxEntries)
	}
	buckets := uint32(1) << bits.Len32(maxEntries-1)
	return &StackTrace{
		valueSize: valueSize, max: maxEntries, flags: flags, buckets: buckets,
		entry: entry, stacks: map[uint32]*stackBucket{},
	}, nil
}

// Type returns [TypeStackTrace].
func (*StackTrace) Type() Type { return TypeStackTrace }

// KeySize returns 4.
func (*StackTrace) KeySize() uint32 { return 4 }

// ValueSize returns the size of a stack.
func (m *StackTrace) ValueSize() uint32 { return m.valueSize }

// MaxEntries returns max_entries as the map was created with.
func (m *StackTrace) MaxEntries() uint32 { return m.max }

// Flags returns the map flags.
func (m *StackTrace) Flags() uint32 { return m.flags }

// Buckets returns the number of stack ids: max_entries rounded up to a power
// of two. A stack id is below it.
func (m *StackTrace) Buckets() uint32 { return m.buckets }

// Depth returns the number of addresses that a stack holds at most: the value
// size divided by the size of an entry (8, or 32 with [StackBuildID]).
func (m *StackTrace) Depth() int { return int(m.valueSize / m.entry) }

// Len returns the number of ids that hold a stack.
func (m *StackTrace) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.stacks)
}

// hashFrames is the hash of a stack: FNV-1a over the little-endian addresses,
// folded to 64 bits. It is deterministic and has no relation to the
// kernel's hash.
func hashFrames(frames []uint64) uint64 {
	h := uint64(14695981039346656037)
	for _, f := range frames {
		for range 8 {
			h ^= f & 0xff
			h *= 1099511628211
			f >>= 8
		}
	}
	return h ^ h>>32
}

// Put stores a stack and returns its id, as bpf_get_stackid does. frames are
// the addresses, innermost first, with the skipped ones already removed; at
// most [StackTrace.Depth] are kept. user says that they are addresses of user
// space, which a map with [StackBuildID] stores as build id records with the
// status [StackBuildIDIP]. flags is [StackFastCompare] and [StackReuseID], or
// zero.
//
// The id is the hash of the frames modulo [StackTrace.Buckets]. A bucket that
// holds the same stack answers with its id. A bucket that holds another stack
// fails with [ErrKeyExist] unless flags has [StackReuseID], which replaces
// it; with [StackFastCompare] two stacks with the same hash count as the same.
// An empty stack fails with [ErrInvalidValue].
func (m *StackTrace) Put(frames []uint64, user bool, flags uint64) (uint32, error) {
	if len(frames) == 0 {
		return 0, ErrInvalidValue
	}
	frames = frames[:min(len(frames), m.Depth())]
	h := hashFrames(frames)
	id := uint32(h) & (m.buckets - 1)
	wide := m.entry == StackBuildIDSize && user
	data := make([]byte, 0, len(frames)*int(m.entry))
	for _, f := range frames {
		if wide {
			var e [StackBuildIDSize]byte
			binary.LittleEndian.PutUint32(e[:], uint32(StackBuildIDIP))
			binary.LittleEndian.PutUint64(e[24:], f)
			data = append(data, e[:]...)
		} else {
			data = binary.LittleEndian.AppendUint64(data, f)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.stacks[id]; old != nil && flags&StackReuseID == 0 {
		same := old.hash == h && (flags&StackFastCompare != 0 || string(old.data) == string(data))
		if !same {
			return 0, ErrKeyExist
		}
		return id, nil
	}
	m.stacks[id] = &stackBucket{hash: h, nr: len(frames), wide: wide, data: data}
	return id, nil
}

// Frames returns the addresses of the stack under id, innermost first, and
// false when the id holds none. For the build id records of a user stack it
// returns the address field of each.
func (m *StackTrace) Frames(id uint32) ([]uint64, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.stacks[id]
	if s == nil {
		return nil, false
	}
	out := make([]uint64, s.nr)
	for i := range out {
		if s.wide {
			out[i] = binary.LittleEndian.Uint64(s.data[i*StackBuildIDSize+24:])
		} else {
			out[i] = binary.LittleEndian.Uint64(s.data[i*8:])
		}
	}
	return out, true
}

func (m *StackTrace) id(key []byte) (uint32, error) {
	if len(key) != 4 {
		return 0, fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	return binary.NativeEndian.Uint32(key), nil
}

// Lookup returns a copy of the stack under the id in key, zero padded to the
// value size, or nil if the id holds no stack or is out of range.
func (m *StackTrace) Lookup(key []byte) []byte {
	id, err := m.id(key)
	if err != nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.stacks[id]
	if s == nil {
		return nil
	}
	v := make([]byte, m.valueSize)
	copy(v, s.data)
	return v
}

// Update fails with [ErrInvalidOperation] (EINVAL): only programs fill the
// map, with bpf_get_stackid.
func (*StackTrace) Update(key, value []byte, flags uint64) error { return ErrInvalidOperation }

// Delete empties the bucket of the id in key. An empty bucket fails with
// [ErrKeyNotExist], an id past [StackTrace.Buckets] with [ErrFull].
func (m *StackTrace) Delete(key []byte) error {
	id, err := m.id(key)
	if err != nil {
		return err
	}
	if id >= m.buckets {
		return ErrFull
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stacks[id] == nil {
		return ErrKeyNotExist
	}
	delete(m.stacks, id)
	return nil
}

// NextKey returns the id that follows key among the ids that hold a stack
// (BPF_MAP_GET_NEXT_KEY). A nil key, an id out of range or an id that holds
// no stack returns the first. After the last it fails with [ErrKeyNotExist];
// an empty map does too. A key of another size fails with [ErrInvalidKey].
func (m *StackTrace) NextKey(key []byte) ([]byte, error) {
	var id uint32
	first := key == nil
	if !first {
		var err error
		if id, err = m.id(key); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	from := uint32(0)
	if !first && id < m.buckets && m.stacks[id] != nil {
		from = id + 1
	}
	next, found := uint32(0), false
	for k := range m.stacks {
		if k >= from && (!found || k < next) {
			next, found = k, true
		}
	}
	if !found {
		return nil, ErrKeyNotExist
	}
	return binary.NativeEndian.AppendUint32(nil, next), nil
}
