package maps

import (
	"errors"
	"fmt"
)

// Type is a map type, using the Linux BPF_MAP_TYPE_* numbering. It names
// every kernel type; the package documentation lists the ones this package
// implements.
type Type uint32

// Map types (include/uapi/linux/bpf.h, enum bpf_map_type).
const (
	// TypeUnspec is BPF_MAP_TYPE_UNSPEC.
	TypeUnspec Type = iota

	// TypeHash is BPF_MAP_TYPE_HASH.
	TypeHash

	// TypeArray is BPF_MAP_TYPE_ARRAY.
	TypeArray

	// TypeProgArray is BPF_MAP_TYPE_PROG_ARRAY.
	TypeProgArray

	// TypePerfEventArray is BPF_MAP_TYPE_PERF_EVENT_ARRAY.
	TypePerfEventArray

	// TypePerCPUHash is BPF_MAP_TYPE_PERCPU_HASH.
	TypePerCPUHash

	// TypePerCPUArray is BPF_MAP_TYPE_PERCPU_ARRAY.
	TypePerCPUArray

	// TypeStackTrace is BPF_MAP_TYPE_STACK_TRACE.
	TypeStackTrace

	// TypeCgroupArray is BPF_MAP_TYPE_CGROUP_ARRAY.
	TypeCgroupArray

	// TypeLRUHash is BPF_MAP_TYPE_LRU_HASH.
	TypeLRUHash

	// TypeLRUPerCPUHash is BPF_MAP_TYPE_LRU_PERCPU_HASH.
	TypeLRUPerCPUHash

	// TypeLPMTrie is BPF_MAP_TYPE_LPM_TRIE.
	TypeLPMTrie

	// TypeArrayOfMaps is BPF_MAP_TYPE_ARRAY_OF_MAPS.
	TypeArrayOfMaps

	// TypeHashOfMaps is BPF_MAP_TYPE_HASH_OF_MAPS.
	TypeHashOfMaps

	// TypeDevMap is BPF_MAP_TYPE_DEVMAP.
	TypeDevMap

	// TypeSockMap is BPF_MAP_TYPE_SOCKMAP.
	TypeSockMap

	// TypeCPUMap is BPF_MAP_TYPE_CPUMAP.
	TypeCPUMap

	// TypeXSKMap is BPF_MAP_TYPE_XSKMAP.
	TypeXSKMap

	// TypeSockHash is BPF_MAP_TYPE_SOCKHASH.
	TypeSockHash

	// TypeCgroupStorage is BPF_MAP_TYPE_CGROUP_STORAGE.
	TypeCgroupStorage

	// TypeReusePortSockArray is BPF_MAP_TYPE_REUSEPORT_SOCKARRAY.
	TypeReusePortSockArray

	// TypePerCPUCgroupStorage is BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE.
	TypePerCPUCgroupStorage

	// TypeQueue is BPF_MAP_TYPE_QUEUE.
	TypeQueue

	// TypeStack is BPF_MAP_TYPE_STACK.
	TypeStack

	// TypeSkStorage is BPF_MAP_TYPE_SK_STORAGE.
	TypeSkStorage

	// TypeDevMapHash is BPF_MAP_TYPE_DEVMAP_HASH.
	TypeDevMapHash

	// TypeStructOps is BPF_MAP_TYPE_STRUCT_OPS.
	TypeStructOps

	// TypeRingBuf is BPF_MAP_TYPE_RINGBUF.
	TypeRingBuf

	// TypeInodeStorage is BPF_MAP_TYPE_INODE_STORAGE.
	TypeInodeStorage

	// TypeTaskStorage is BPF_MAP_TYPE_TASK_STORAGE.
	TypeTaskStorage

	// TypeBloomFilter is BPF_MAP_TYPE_BLOOM_FILTER.
	TypeBloomFilter

	// TypeUserRingBuf is BPF_MAP_TYPE_USER_RINGBUF.
	TypeUserRingBuf

	// TypeCgrpStorage is BPF_MAP_TYPE_CGRP_STORAGE.
	TypeCgrpStorage

	// TypeArena is BPF_MAP_TYPE_ARENA.
	TypeArena

	// TypeInsnArray is BPF_MAP_TYPE_INSN_ARRAY, the jump tables of gotox.
	TypeInsnArray

	// TypeRHash is BPF_MAP_TYPE_RHASH.
	TypeRHash
)

var typeNames = [...]string{
	"unspec", "hash", "array", "prog_array", "perf_event_array", "percpu_hash",
	"percpu_array", "stack_trace", "cgroup_array", "lru_hash", "lru_percpu_hash",
	"lpm_trie", "array_of_maps", "hash_of_maps", "devmap", "sockmap", "cpumap",
	"xskmap", "sockhash", "cgroup_storage", "reuseport_sockarray",
	"percpu_cgroup_storage", "queue", "stack", "sk_storage", "devmap_hash",
	"struct_ops", "ringbuf", "inode_storage", "task_storage", "bloom_filter",
	"user_ringbuf", "cgrp_storage", "arena", "insn_array", "rhash",
}

// String returns the lower-case kernel name of the type without the
// BPF_MAP_TYPE_ prefix.
func (t Type) String() string {
	if int(t) < len(typeNames) {
		return typeNames[t]
	}
	return fmt.Sprintf("Type(%d)", uint32(t))
}

// Update flags (BPF_ANY, BPF_NOEXIST, BPF_EXIST).
const (
	// UpdateAny creates a new element or updates an existing one.
	UpdateAny uint64 = 0

	// UpdateNoExist creates a new element only if the key is absent.
	UpdateNoExist uint64 = 1

	// UpdateExist updates an existing element only.
	UpdateExist uint64 = 2
)

// Errors returned by maps. Each corresponds to a Linux errno; see [Errno].
var (
	// ErrKeyExist reports that UpdateNoExist found the key present (EEXIST).
	ErrKeyExist = errors.New("maps: key already exists")

	// ErrKeyNotExist reports a missing key (ENOENT).
	ErrKeyNotExist = errors.New("maps: key does not exist")

	// ErrFull reports that the map has no room for a new key, or that an
	// array index is out of range (E2BIG).
	ErrFull = errors.New("maps: map is full")

	// ErrInvalidKey reports a key of the wrong size (EINVAL).
	ErrInvalidKey = errors.New("maps: invalid key")

	// ErrInvalidValue reports a value of the wrong size (EINVAL).
	ErrInvalidValue = errors.New("maps: invalid value")

	// ErrInvalidFlags reports unknown or contradictory update flags (EINVAL).
	ErrInvalidFlags = errors.New("maps: invalid flags")

	// ErrInvalidOperation reports an operation the map type does not
	// support, such as deleting from an array (EINVAL).
	ErrInvalidOperation = errors.New("maps: operation not supported by this map type")

	// ErrNoSpace reports that a map that is full refuses a new element with
	// ENOSPC instead of E2BIG, as an LPM trie does, and that a ring buffer
	// or a perf buffer has no room for a record (the helpers return -EAGAIN
	// and -ENOSPC).
	ErrNoSpace = errors.New("maps: no space left in map")

	// ErrNotSupp reports an operation that the map type refuses with ENOTSUPP,
	// the kernel-internal errno 524 that no libc names, such as popping from
	// a Bloom filter.
	ErrNotSupp = errors.New("maps: operation not supported (ENOTSUPP)")

	// ErrNotSupported reports an operation that the map type refuses with
	// EOPNOTSUPP, such as deleting from a Bloom filter.
	ErrNotSupported = errors.New("maps: operation not supported")

	// ErrBadFD reports a key that is not a usable file descriptor, as the
	// pidfd key of a task storage map (EBADF).
	ErrBadFD = errors.New("maps: key is not a valid file descriptor")

	// ErrNotSocket reports a key that is an open file descriptor but not a
	// socket, as the key of a sk storage map (ENOTSOCK).
	ErrNotSocket = errors.New("maps: key is not a socket")

	// ErrFrozen reports an update of a map that was frozen (EPERM), see
	// [Array.Freeze].
	ErrFrozen = errors.New("maps: map is frozen")
)

// Linux errno values.
const (
	ePERM    = 1
	eNOENT   = 2
	eBADF    = 9
	eINVAL   = 22
	eEXIST   = 17
	e2BIG    = 7
	eOPNOTS  = 95
	eNOTSUPP = 524
	eNOSPC   = 28
	eNOTSOCK = 88
)

// Errno converts a map error to the positive Linux errno it corresponds to,
// or 0 for a nil error. Errors that are not map errors yield EINVAL. A helper
// returns -Errno(err) to the program.
func Errno(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrNoSuchMap):
		return eBADF
	case errors.Is(err, ErrKeyExist):
		return eEXIST
	case errors.Is(err, ErrKeyNotExist):
		return eNOENT
	case errors.Is(err, ErrFull):
		return e2BIG
	case errors.Is(err, ErrNoSpace):
		return eNOSPC
	case errors.Is(err, ErrNotSupp):
		return eNOTSUPP
	case errors.Is(err, ErrNotSupported):
		return eOPNOTS
	case errors.Is(err, ErrBadFD):
		return eBADF
	case errors.Is(err, ErrNotSocket):
		return eNOTSOCK
	case errors.Is(err, ErrFrozen):
		return ePERM
	default:
		return eINVAL
	}
}

// Map is an eBPF map.
//
// Keys and values are raw bytes of the sizes reported by KeySize and
// ValueSize. Implementations are safe for concurrent use.
type Map interface {
	// Type returns the kernel map type.
	Type() Type

	// KeySize returns the size of a key in bytes.
	KeySize() uint32

	// ValueSize returns the size of a value in bytes.
	ValueSize() uint32

	// MaxEntries returns the capacity of the map.
	MaxEntries() uint32

	// Lookup returns the value stored under key, or nil if there is none or
	// the key is invalid. The returned slice aliases the map storage and
	// stays valid, though possibly detached from the map, after the entry is
	// deleted. This is the view of a program: it includes the word of a
	// struct bpf_spin_lock as a program left it. User space gets a copy with
	// the lock zeroed from [LookupElem].
	Lookup(key []byte) []byte

	// Update stores value under key subject to flags ([UpdateAny],
	// [UpdateNoExist], [UpdateExist]). An existing value is overwritten in
	// place, so pointers obtained from Lookup observe the new contents. The
	// bytes of a struct bpf_spin_lock in the value are not copied, and
	// [FlagLock] is accepted where the map has one.
	Update(key, value []byte, flags uint64) error

	// Delete removes key.
	Delete(key []byte) error
}

func checkFlags(flags uint64) error {
	if flags > UpdateExist {
		return fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	return nil
}
