package maps

import (
	"errors"
	"fmt"
	"runtime"
	"slices"

	"github.com/tehmaze/bpf"
)

// Spec describes a map to create with [New], with the fields of the
// kernel's BPF_MAP_CREATE.
type Spec struct {
	// Type is the map type.
	Type Type

	// KeySize, ValueSize and MaxEntries are the sizes the kernel checks.
	KeySize, ValueSize, MaxEntries uint32

	// Flags are the BPF_F_* map flags, such as [LPMNoPrealloc] or
	// [FlagRdonlyProg]. The Flags method of the map returns them; a map
	// from one of the constructors has the flags that its type needs or
	// the constructor was given.
	Flags uint32

	// MapExtra is map_extra: the number of hash functions of a Bloom
	// filter.
	MapExtra uint64

	// Inner is the template of the maps inside a map of maps, required for
	// [TypeArrayOfMaps] and [TypeHashOfMaps] and ignored otherwise. Its
	// type, sizes and flags are what the slots accept; its MaxEntries too,
	// unless Flags has [FlagInnerMap]. It cannot be a map of maps.
	Inner *Spec

	// HasSpinLock says that the value holds a struct bpf_spin_lock at byte
	// offset SpinLockOff, which the kernel learns from the BTF of the
	// value; the names match
	// [github.com/tehmaze/bpf/ebpf/verifier.MapSpec]. New accepts it for
	// [TypeHash], [TypeArray] and [TypeCgroupStorage]; other types fail with
	// [ErrNotSupported] (EOPNOTSUPP), and an offset that is not a multiple
	// of 4 or a lock that does not fit in the value with [ErrInvalidSpec].
	// Updates then leave the lock word alone and take [FlagLock]; see
	// [LookupElem] for the lookup.
	HasSpinLock bool

	// SpinLockOff is the byte offset of the lock in the value. It is
	// ignored unless HasSpinLock is set.
	SpinLockOff uint32

	// HasTimer says that the value holds a struct bpf_timer (16 bytes) at
	// byte offset TimerOff, which the kernel learns from the BTF of the
	// value; the names match
	// [github.com/tehmaze/bpf/ebpf/verifier.MapSpec]. New accepts it for
	// [TypeHash], [TypeArray] and [TypeLRUHash]; every other type, the
	// per-CPU ones included, fails with [ErrNotSupported] (EOPNOTSUPP), and
	// a timer that does not fit in the value or overlaps the spin lock with
	// [ErrInvalidSpec]. Like the kernel, any offset is accepted.
	HasTimer bool

	// TimerOff is the byte offset of the timer in the value. It is ignored
	// unless HasTimer is set.
	TimerOff uint32

	// Kptrs are the kptr slots of the value, which the kernel learns from
	// the BTF of the value, sorted by offset; see [KptrField]. New accepts
	// them for [TypeHash], [TypePerCPUHash], [TypeLRUHash],
	// [TypeLRUPerCPUHash], [TypeArray], [TypePerCPUArray],
	// [TypeTaskStorage], [TypeSkStorage], [TypeInodeStorage] and
	// [TypeCgrpStorage], the types that the newest kernels allow (the last
	// two have no implementation here and then fail with
	// [ErrUnsupportedType]); every other type fails with [ErrNotSupported]
	// (EOPNOTSUPP). Observed on 6.1: the per-CPU maps, the task, socket
	// and inode storages take kptrs; 6.6 adds the cgroup storage. A slot that is not 8-aligned, that does not fit in the
	// value, or that overlaps another slot, the spin lock or the timer
	// fails with [ErrInvalidSpec]. Only [TypeHash], [TypeLRUHash] and
	// [TypeArray] hold the references a program stores in a slot, see
	// [KptrMap]; the others check the fields and only report them, and a
	// program cannot store a reference in them. Updates leave the slots
	// alone, and release the references of the old value as the kernel
	// does when it frees the old element: an array update and a hash or LRU
	// update, a delete, an eviction and the map's own release. Linux 7.1
	// and later keep the reference on some updates, see Kernel.
	Kptrs []KptrField

	// Kernel selects the release whose kptr semantics the map follows; the
	// zero value means the newest. It matters for what an update does to a
	// reference stored in a slot: Linux 6.12 to 7.0 release it, and 7.1
	// and later keep it for an array update (any flag) and for a hash or LRU
	// hash update with BPF_EXIST, see the series "Fix kptr dtor deadlock".
	// A hash or LRU hash update with BPF_ANY, an eviction and the map's
	// release drop the reference on every release, and so does a delete,
	// though 7.1 and later may show a new element for the key the old
	// pointer, which this package does not model. It has no effect without
	// Kptrs.
	Kernel bpf.KernelVersion

	// CPUs is the CPU count of the per-CPU maps and of the LRU maps; zero
	// means [runtime.NumCPU].
	CPUs int
}

// Errors returned by [New].
var (
	// ErrInvalidSpec reports sizes or flags that the kernel refuses for the
	// map type at creation (EINVAL).
	ErrInvalidSpec = errors.New("maps: invalid map spec")

	// ErrUnsupportedType reports a map type that this package does not
	// implement.
	ErrUnsupportedType = errors.New("maps: map type not implemented")
)

// maxMapBytes bounds the memory that New allocates up front for an array.
const maxMapBytes = 1 << 31

// New creates a map from a spec, checking the sizes the way BPF_MAP_CREATE
// does: an error wrapping [ErrInvalidSpec] where the kernel answers EINVAL,
// and [ErrUnsupportedType] for the types that have no implementation here
// (socket and device maps, socket-local and inode storage maps, arenas, jump
// tables).
// Unlike the constructors, New never panics.
func New(s Spec) (Map, error) {
	if why := checkAccessFlags(s); why != "" {
		return nil, fmt.Errorf("%w: %v: %s (flags %#x)", ErrInvalidSpec, s.Type, why, s.Flags)
	}
	m, err := create(s)
	if err != nil {
		return nil, err
	}
	if f, ok := m.(interface{ setFlags(uint32) }); ok {
		f.setFlags(s.Flags)
	}
	if k, ok := m.(interface{ setKptrs([]KptrField) }); ok {
		var sp specials
		WithKptrs(s.Kptrs...)(&sp)
		k.setKptrs(sp.kptrs)
	}
	return m, nil
}

// create is New without the access flags and without recording the flags.
func create(s Spec) (Map, error) {
	cpus := s.CPUs
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	bad := func(why string) (Map, error) {
		return nil, fmt.Errorf("%w: %v: %s (key %d, value %d, max entries %d, flags %#x)",
			ErrInvalidSpec, s.Type, why, s.KeySize, s.ValueSize, s.MaxEntries, s.Flags)
	}
	var lockOpts []Option
	if s.HasSpinLock {
		switch s.Type {
		case TypeHash, TypeArray, TypeCgroupStorage:
		default:
			// Linux 6.6 and later answer EOPNOTSUPP; 5.4 to 6.1 answer
			// ENOTSUPP (524).
			return nil, fmt.Errorf("%w: %v cannot have a spin lock in its value", ErrNotSupported, s.Type)
		}
		if err := (spinLock{ok: true, off: s.SpinLockOff}).check(s.ValueSize); err != nil {
			return bad(err.Error())
		}
		lockOpts = []Option{WithSpinLock(s.SpinLockOff)}
	}
	if s.HasTimer {
		switch s.Type {
		case TypeHash, TypeArray, TypeLRUHash:
		default:
			return nil, fmt.Errorf("%w: %v cannot have a timer in its value", ErrNotSupported, s.Type)
		}
		if err := (timerField{ok: true, off: s.TimerOff}).check(s.ValueSize); err != nil {
			return bad(err.Error())
		}
		if s.HasSpinLock {
			if err := (specials{lock: spinLock{ok: true, off: s.SpinLockOff}, timer: timerField{ok: true, off: s.TimerOff}}).check(s.ValueSize); err != nil {
				return bad(err.Error())
			}
		}
		lockOpts = append(lockOpts, WithTimer(s.TimerOff))
	}
	if len(s.Kptrs) > 0 {
		switch s.Type {
		case TypeHash, TypePerCPUHash, TypeLRUHash, TypeLRUPerCPUHash, TypeArray, TypePerCPUArray, TypeTaskStorage, TypeSkStorage, TypeInodeStorage, TypeCgrpStorage:
		default:
			return nil, fmt.Errorf("%w: %v cannot have kptrs in its value", ErrNotSupported, s.Type)
		}
		sp := specials{kptrs: slices.Clone(s.Kptrs)}
		if s.HasSpinLock {
			sp.lock = spinLock{ok: true, off: s.SpinLockOff}
		}
		if s.HasTimer {
			sp.timer = timerField{ok: true, off: s.TimerOff}
		}
		WithKptrs(s.Kptrs...)(&sp)
		if err := sp.check(s.ValueSize); err != nil {
			return bad(err.Error())
		}
		switch s.Type {
		case TypeHash, TypeLRUHash, TypeArray:
			lockOpts = append(lockOpts, WithKptrs(s.Kptrs...), WithKptrKernel(s.Kernel))
		}
	}
	fixed := func(key, value uint32) bool { return s.KeySize == key && s.ValueSize == value }
	switch s.Type {
	case TypeHash, TypePerCPUHash, TypeLRUHash, TypeLRUPerCPUHash:
		if s.KeySize == 0 || s.ValueSize == 0 || s.MaxEntries == 0 {
			return bad("key size, value size and max entries must be non-zero")
		}
		switch s.Type {
		case TypeHash:
			return NewHash(s.KeySize, s.ValueSize, s.MaxEntries, lockOpts...), nil
		case TypePerCPUHash:
			return NewPerCPUHash(s.KeySize, s.ValueSize, s.MaxEntries, cpus), nil
		case TypeLRUHash:
			return NewLRUHash(s.KeySize, s.ValueSize, s.MaxEntries, s.Flags, cpus, lockOpts...), nil
		default:
			return NewLRUPerCPUHash(s.KeySize, s.ValueSize, s.MaxEntries, s.Flags, cpus), nil
		}
	case TypeArray, TypePerCPUArray:
		if s.KeySize != 4 || s.ValueSize == 0 || s.MaxEntries == 0 {
			return bad("key size must be 4, value size and max entries non-zero")
		}
		n := uint64(s.MaxEntries) * uint64((s.ValueSize+7)&^7)
		if s.Type == TypePerCPUArray {
			n *= uint64(cpus)
		}
		if n > maxMapBytes {
			return bad("too large")
		}
		if s.Type == TypeArray {
			return NewArray(s.ValueSize, s.MaxEntries, lockOpts...), nil
		}
		return NewPerCPUArray(s.ValueSize, s.MaxEntries, cpus), nil
	case TypeProgArray:
		if !fixed(4, 4) || s.MaxEntries == 0 {
			return bad("key and value size must be 4, max entries non-zero")
		}
		return NewProgArray(s.MaxEntries), nil
	case TypePerfEventArray:
		if !fixed(4, 4) || s.MaxEntries == 0 {
			return bad("key and value size must be 4, max entries non-zero")
		}
		return NewPerfEventArray(s.MaxEntries), nil
	case TypeCgroupArray:
		if !fixed(4, 4) || s.MaxEntries == 0 {
			return bad("key and value size must be 4, max entries non-zero")
		}
		return &cgroupArray{maxEntries: s.MaxEntries}, nil
	case TypeLPMTrie:
		if s.KeySize < 5 || s.KeySize > 260 || s.ValueSize == 0 || s.MaxEntries == 0 {
			return bad("key size must be 5 to 260, value size and max entries non-zero")
		}
		if s.Flags&LPMNoPrealloc == 0 {
			return bad("an LPM trie needs BPF_F_NO_PREALLOC")
		}
		return NewLPMTrie(s.KeySize, s.ValueSize, s.MaxEntries), nil
	case TypeArrayOfMaps, TypeHashOfMaps:
		if s.ValueSize != 4 || s.MaxEntries == 0 {
			return bad("value size must be 4, max entries non-zero")
		}
		if s.Inner == nil {
			return bad("the inner map template is missing")
		}
		if s.Type == TypeArrayOfMaps {
			if s.KeySize != 4 {
				return bad("key size must be 4")
			}
			m, err := NewArrayOfMaps(*s.Inner, s.MaxEntries, s.Flags)
			if err != nil {
				return nil, err
			}
			return m, nil
		}
		if s.KeySize == 0 {
			return bad("key size must be non-zero")
		}
		m, err := NewHashOfMaps(s.KeySize, *s.Inner, s.MaxEntries, s.Flags)
		if err != nil {
			return nil, err
		}
		return m, nil
	case TypeQueue, TypeStack:
		if s.KeySize != 0 || s.ValueSize == 0 || s.MaxEntries == 0 {
			return bad("key size must be 0, value size and max entries non-zero")
		}
		if s.Type == TypeQueue {
			return NewQueue(s.ValueSize, s.MaxEntries), nil
		}
		return NewStack(s.ValueSize, s.MaxEntries), nil
	case TypeBloomFilter:
		if s.KeySize != 0 || s.ValueSize == 0 || s.MaxEntries == 0 {
			return bad("key size must be 0, value size and max entries non-zero")
		}
		m, err := NewBloomFilter(s.ValueSize, s.MaxEntries, s.MapExtra)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
		}
		return m, nil
	case TypeStackTrace:
		if s.KeySize != 4 {
			return bad("key size must be 4")
		}
		m, err := NewStackTrace(s.ValueSize, s.MaxEntries, s.Flags)
		if err != nil {
			return nil, err
		}
		return m, nil

	case TypeTaskStorage:
		// BPF_MAP_TYPE_TASK_STORAGE: the kernel also wants BTF key and
		// value type ids, which Spec cannot carry; they are not checked.
		if s.KeySize != 4 || s.ValueSize == 0 || s.MaxEntries != 0 || s.Flags&taskStorageNoPrealloc == 0 {
			return bad("key size must be 4, max entries 0, value size non-zero, and BPF_F_NO_PREALLOC set")
		}
		return NewTaskStorage(s.ValueSize), nil
	case TypeSkStorage:
		// BPF_MAP_TYPE_SK_STORAGE: like task storage, plus BPF_F_CLONE and
		// a value size limit; the access flags are refused. The BTF type ids are not checked.
		if s.KeySize != 4 || s.ValueSize == 0 || s.MaxEntries != 0 || s.Flags&skStorageNoPrealloc == 0 || s.Flags&^skStorageFlagMask != 0 {
			return bad("key size must be 4, max entries 0, value size non-zero, BPF_F_NO_PREALLOC set, and no flag but BPF_F_CLONE otherwise")
		}
		if s.ValueSize > SkStorageMaxValueSize {
			return bad(fmt.Sprintf("value size must be at most %d", SkStorageMaxValueSize))
		}
		return NewSkStorage(s.ValueSize), nil
	case TypeCgroupStorage, TypePerCPUCgroupStorage:
		if s.KeySize != CgroupStorageKeySize && s.KeySize != CgroupStorageIDKeySize {
			return bad("key size must be 16, or 8 from Linux 5.9")
		}
		limit := uint32(CgroupStorageMaxValueSize)
		if s.Type == TypePerCPUCgroupStorage {
			limit = PerCPUCgroupStorageMaxValueSize
		}
		if s.ValueSize == 0 || s.ValueSize > limit {
			return bad(fmt.Sprintf("value size must be 1 to %d", limit))
		}
		if s.MaxEntries != 0 {
			return bad("max entries must be 0")
		}
		if s.Flags&^cgroupStorageFlagMask != 0 {
			return bad("only BPF_F_NUMA_NODE and the access flags are allowed")
		}
		if s.Type == TypeCgroupStorage {
			var co []CgroupStorageOption
			if s.HasSpinLock {
				co = append(co, WithCgroupSpinLock(s.SpinLockOff))
			}
			return NewCgroupStorage(s.KeySize, s.ValueSize, co...), nil
		}
		return NewPerCPUCgroupStorage(s.KeySize, s.ValueSize, cpus), nil
	case TypeRingBuf:
		if s.KeySize != 0 || s.ValueSize != 0 {
			return bad("key and value size must be 0")
		}
		m, err := NewRingBuf(s.MaxEntries)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
		}
		return m, nil
	}
	return nil, fmt.Errorf("%w: %v", ErrUnsupportedType, s.Type)
}
