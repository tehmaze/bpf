package maps

import (
	"fmt"
	"sync"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// SkStorageGetCreate is BPF_SK_STORAGE_GET_F_CREATE, the flag of
// bpf_sk_storage_get that creates the element when the socket has none.
const SkStorageGetCreate uint64 = 1

// SkStorageMaxValueSize is the largest value size of a sk storage map: 65407,
// measured on Linux 5.4 to 7.3 (the same limit as
// [CgroupStorageMaxValueSize]).
const SkStorageMaxValueSize = 65407

const (
	// skStorageNoPrealloc is BPF_F_NO_PREALLOC, which a sk storage map
	// must be created with.
	skStorageNoPrealloc = 1 << 0

	// skStorageFlagMask is what the kernel accepts in map_flags:
	// BPF_F_NO_PREALLOC and BPF_F_CLONE (1<<9). The access flags
	// BPF_F_RDONLY, BPF_F_WRONLY and the two _PROG variants are refused with
	// EINVAL (measured on 5.4 to 7.3 for the first; the _PROG ones are
	// checked by the oracle).
	skStorageFlagMask = 1<<0 | 1<<9
)

// SkStorageOption configures a [SkStorage].
type SkStorageOption func(*SkStorage)

// WithSocketFD sets the function that turns the 4-byte key of the bpf(2)
// side of a sk storage map into the socket the descriptor refers to, as
// the kernel does with sockfd_lookup. fd is the key as a little-endian
// number. f returns an error for a descriptor that is not an open socket:
// [ErrNotSocket] for an open file that is not a socket, which the operation
// answers with ENOTSOCK as the kernel does, and [ErrBadFD] for a closed
// descriptor (EBADF). A nil socket with a nil error counts as ErrBadFD.
// Without the option every key fails with ErrBadFD.
func WithSocketFD(f func(fd uint32) (*ctx.Socket, error)) SkStorageOption {
	return func(m *SkStorage) { m.resolve = f }
}

// SkStorage is a BPF_MAP_TYPE_SK_STORAGE (Linux 5.2): a value per socket,
// kept with the socket and created and destroyed by programs. A socket is a
// [*ctx.Socket], the identity that the socket helpers give to the struct
// sock.
//
// A program reaches the map through bpf_sk_storage_get and
// bpf_sk_storage_delete, which call [SkStorage.GetOrCreate],
// [SkStorage.Get] and [SkStorage.DeleteSocket]. The host uses those methods
// too, or the [Map] methods, whose 4-byte key is a socket descriptor that
// the [WithSocketFD] resolver maps to a socket. Like the kernel, the map has
// no capacity (max_entries is 0), cannot be iterated, and keeps a value only
// until its socket is deleted from it; there is no socket close to free it.
//
// The kernel refuses a map that has no BTF key and value type, which Spec
// has no way to express; [New] accepts such a spec.
type SkStorage struct {
	mapFlags
	mapKptrs

	mu        sync.RWMutex
	valueSize uint32
	m         map[*ctx.Socket][]byte
	resolve   func(uint32) (*ctx.Socket, error)
}

// NewSkStorage returns a sk storage map with values of valueSize bytes. It
// panics if valueSize is zero.
func NewSkStorage(valueSize uint32, opts ...SkStorageOption) *SkStorage {
	if valueSize == 0 {
		panic("maps: sk storage value size must be non-zero")
	}
	s := &SkStorage{mapFlags: mapFlags{skStorageNoPrealloc}, valueSize: valueSize, m: make(map[*ctx.Socket][]byte)}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Type returns [TypeSkStorage].
func (s *SkStorage) Type() Type { return TypeSkStorage }

// KeySize returns 4, the size of the socket descriptor key of the syscall
// side.
func (s *SkStorage) KeySize() uint32 { return 4 }

// ValueSize returns the size of a value.
func (s *SkStorage) ValueSize() uint32 { return s.valueSize }

// MaxEntries returns 0: the map has no capacity limit.
func (s *SkStorage) MaxEntries() uint32 { return 0 }

// Len returns the number of sockets that have a value.
func (s *SkStorage) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m)
}

// Get returns the value of sk, or nil if it has none. The slice aliases the
// storage.
func (s *SkStorage) Get(sk *ctx.Socket) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[sk]
}

// GetOrCreate returns the value of sk, creating it from init if the socket
// has none: init is copied and shorter than the value size is padded with
// zeroes, nil gives a zero value. An existing value is returned unchanged.
// It is the work of bpf_sk_storage_get with the create flag.
func (s *SkStorage) GetOrCreate(sk *ctx.Socket, init []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[sk]; ok {
		return v
	}
	v := make([]byte, s.valueSize)
	copy(v, init)
	s.m[sk] = v
	return v
}

// Set stores value for sk subject to flags, as [Map.Update] does: an
// existing value is overwritten in place. value must have the map's value
// size.
func (s *SkStorage) Set(sk *ctx.Socket, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if uint32(len(value)) != s.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), s.valueSize)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.m[sk]
	switch {
	case ok && flags == UpdateNoExist:
		return ErrKeyExist
	case !ok && flags == UpdateExist:
		return ErrKeyNotExist
	case ok:
		copy(old, value)
	default:
		s.m[sk] = append([]byte(nil), value...)
	}
	return nil
}

// DeleteSocket removes the value of sk, [ErrKeyNotExist] if it has none. It
// is the work of bpf_sk_storage_delete.
func (s *SkStorage) DeleteSocket(sk *ctx.Socket) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[sk]; !ok {
		return ErrKeyNotExist
	}
	delete(s.m, sk)
	return nil
}

// socket resolves a syscall-side key.
func (s *SkStorage) socket(key []byte) (*ctx.Socket, error) {
	if len(key) != 4 {
		return nil, fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	if s.resolve != nil {
		fd := uint32(key[0]) | uint32(key[1])<<8 | uint32(key[2])<<16 | uint32(key[3])<<24
		sk, err := s.resolve(fd)
		if err != nil {
			return nil, err
		}
		if sk != nil {
			return sk, nil
		}
	}
	return nil, ErrBadFD
}

// Lookup returns the value of the socket that key, a descriptor, names, or
// nil if the key does not resolve or the socket has no value.
func (s *SkStorage) Lookup(key []byte) []byte {
	sk, err := s.socket(key)
	if err != nil {
		return nil
	}
	return s.Get(sk)
}

// Update stores value for the socket that key names; see [SkStorage.Set].
// An unresolved key fails with [ErrBadFD].
func (s *SkStorage) Update(key, value []byte, flags uint64) error {
	sk, err := s.socket(key)
	if err != nil {
		return err
	}
	return s.Set(sk, value, flags)
}

// Delete removes the value of the socket that key names; see
// [SkStorage.DeleteSocket]. An unresolved key fails with [ErrBadFD].
func (s *SkStorage) Delete(key []byte) error {
	sk, err := s.socket(key)
	if err != nil {
		return err
	}
	return s.DeleteSocket(sk)
}

// NextKey always fails with [ErrNotSupp]: the kernel cannot iterate a sk
// storage map and answers get_next_key with ENOTSUPP (524).
func (s *SkStorage) NextKey(key []byte) ([]byte, error) { return nil, ErrNotSupp }
