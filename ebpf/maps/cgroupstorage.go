package maps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"
)

// Flags and limits of the cgroup storage map types.
const (
	// CgroupStorageKeySize is the size of struct bpf_cgroup_storage_key,
	// {u64 cgroup_inode_id; u32 attach_type} with 4 bytes of padding: the key
	// size of every kernel that has the map types (4.19).
	CgroupStorageKeySize = 16

	// CgroupStorageIDKeySize is the size of the key that only holds the
	// cgroup inode id, which kernels accept from 5.9. The storage is then
	// shared by every attach type.
	CgroupStorageIDKeySize = 8

	// CgroupStorageMaxValueSize is the largest value of a
	// [TypeCgroupStorage] map that [New] accepts: 65407, measured on Linux
	// 5.15 to 7.3 (Linux 4.19 to 5.10 stop at 4096 bytes and answer E2BIG
	// above it).
	CgroupStorageMaxValueSize = 65407

	// PerCPUCgroupStorageMaxValueSize is the same limit for a
	// [TypePerCPUCgroupStorage] map: 32768, measured on Linux 5.15 to 7.3
	// (4096 before).
	PerCPUCgroupStorageMaxValueSize = 32768

	// cgroupStorageFlagMask is what the newest kernels accept in
	// map_flags: BPF_F_NUMA_NODE and the access flags BPF_F_RDONLY,
	// BPF_F_WRONLY, BPF_F_RDONLY_PROG and BPF_F_WRONLY_PROG. The last two
	// need Linux 5.2; older kernels answer EINVAL.
	cgroupStorageFlagMask = 1<<2 | 1<<3 | 1<<4 | 1<<7 | 1<<8
)

// CgroupStorageOption configures a [CgroupStorage] or a
// [PerCPUCgroupStorage].
type CgroupStorageOption func(*cgroupStorage)

// WithCgroupAttachType sets the attach type (BPF_CGROUP_INET_INGRESS is 0)
// of the storage that [CgroupStorage.Local] and [PerCPUCgroupStorage.Local]
// give to a program. The default is 0. A map whose key holds only the cgroup
// id ignores it.
func WithCgroupAttachType(attachType uint32) CgroupStorageOption {
	return func(s *cgroupStorage) { s.attach = attachType }
}

// WithCgroupSpinLock tells a [CgroupStorage] that its value holds a struct
// bpf_spin_lock at byte offset off. [NewCgroupStorage] panics if off is not
// a multiple of 4 or the lock does not fit. The kernel refuses a spin lock
// in a per-CPU storage, and [NewPerCPUCgroupStorage] panics.
func WithCgroupSpinLock(off uint32) CgroupStorageOption {
	return func(s *cgroupStorage) { s.lock = spinLock{ok: true, off: off} }
}

// cgroupKey is the decoded key of a cgroup storage.
type cgroupKey struct {
	id     uint64
	attach uint32
}

// cgroupStorage is what the two cgroup storage map types share.
type cgroupStorage struct {
	mu      sync.RWMutex
	keySize uint32
	attach  uint32
	l       layout // cpus is 0 for the shared type
	size    uint32 // bytes of one stored value
	m       map[cgroupKey][]byte
	lock    spinLock
}

func newCgroupStorage(keySize uint32, l layout, size uint32, opts []CgroupStorageOption) *cgroupStorage {
	if keySize != CgroupStorageKeySize && keySize != CgroupStorageIDKeySize {
		panic("maps: cgroup storage key size must be 8 or 16")
	}
	if size == 0 {
		panic("maps: cgroup storage value size must be non-zero")
	}
	s := &cgroupStorage{keySize: keySize, l: l, size: size, m: make(map[cgroupKey][]byte)}
	for _, o := range opts {
		o(s)
	}
	if err := s.lock.check(size); err != nil {
		panic(err.Error())
	}
	return s
}

// KeySize returns 16, or 8 for a map that is keyed by the cgroup id alone.
func (s *cgroupStorage) KeySize() uint32 { return s.keySize }

// MaxEntries returns 0: the kernel requires max_entries to be 0, and the
// number of storages follows the cgroups that programs are attached to.
func (s *cgroupStorage) MaxEntries() uint32 { return 0 }

// Len returns the number of storages.
func (s *cgroupStorage) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m)
}

// key decodes a key. The 4 bytes of padding after the attach type are
// ignored, as the kernel's comparison does.
func (s *cgroupStorage) key(key []byte) (cgroupKey, error) {
	if uint32(len(key)) != s.keySize {
		return cgroupKey{}, fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), s.keySize)
	}
	k := cgroupKey{id: binary.LittleEndian.Uint64(key)}
	if s.keySize == CgroupStorageKeySize {
		k.attach = binary.LittleEndian.Uint32(key[8:])
	}
	return k, nil
}

// encode is the inverse of key.
func (s *cgroupStorage) encode(k cgroupKey) []byte {
	b := make([]byte, s.keySize)
	binary.LittleEndian.PutUint64(b, k.id)
	if s.keySize == CgroupStorageKeySize {
		binary.LittleEndian.PutUint32(b[8:], k.attach)
	}
	return b
}

// norm drops the attach type of a map that does not key by it.
func (s *cgroupStorage) norm(id uint64, attach uint32) cgroupKey {
	if s.keySize == CgroupStorageIDKeySize {
		attach = 0
	}
	return cgroupKey{id, attach}
}

// attachStorage creates the storage of a cgroup and attach type if it is
// missing, and returns it whole.
func (s *cgroupStorage) attachStorage(id uint64, attach uint32) []byte {
	k := s.norm(id, attach)
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	if !ok {
		v = make([]byte, s.size)
		s.m[k] = v
	}
	return v
}

// Detach frees the storage of a cgroup and attach type. It is the host's
// way to drop a storage: Linux 5.10 and later do not free one when the
// program is detached and keep it readable until the cgroup or the map
// goes away, and so do we; Linux 4.19 and 5.4 free it at the detach. It reports [ErrKeyNotExist] if there is none.
func (s *cgroupStorage) Detach(cgroup uint64, attachType uint32) error {
	k := s.norm(cgroup, attachType)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[k]; !ok {
		return ErrKeyNotExist
	}
	delete(s.m, k)
	return nil
}

// get returns the stored bytes of a syscall key, nil if absent or invalid.
func (s *cgroupStorage) get(key []byte) []byte {
	k, err := s.key(key)
	if err != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m[k]
}

// Delete always fails with [ErrInvalidOperation] (EINVAL): the kernel does
// not let the syscall side delete a storage, which exists as long as the
// program is attached.
func (s *cgroupStorage) Delete(key []byte) error {
	if _, err := s.key(key); err != nil {
		return err
	}
	return ErrInvalidOperation
}

// Keys returns a snapshot of the keys in ascending order of cgroup id, then
// attach type.
func (s *cgroupStorage) Keys() [][]byte {
	s.mu.RLock()
	ks := make([]cgroupKey, 0, len(s.m))
	for k := range s.m {
		ks = append(ks, k)
	}
	s.mu.RUnlock()
	slices.SortFunc(ks, func(a, b cgroupKey) int {
		if a.id != b.id {
			if a.id < b.id {
				return -1
			}
			return 1
		}
		return int(int64(a.attach) - int64(b.attach))
	})
	out := make([][]byte, len(ks))
	for i, k := range ks {
		out[i] = s.encode(k)
	}
	return out
}

// NextKey returns the key that follows key, as BPF_MAP_GET_NEXT_KEY does. A
// nil key yields the first one, the end of the walk and a key without a
// storage fail with [ErrKeyNotExist] (ENOENT). The order is ascending cgroup
// id, then attach type; the kernel walks its list of storages in the order
// they were linked, which depends on attach order and is not modelled.
func (s *cgroupStorage) NextKey(key []byte) ([]byte, error) {
	keys := s.Keys()
	pos := 0
	if key != nil {
		k, err := s.key(key)
		if err != nil {
			return nil, err
		}
		enc := s.encode(k)
		i := slices.IndexFunc(keys, func(b []byte) bool { return bytes.Equal(b, enc) })
		if i < 0 {
			return nil, ErrKeyNotExist
		}
		pos = i + 1
	}
	if pos >= len(keys) {
		return nil, ErrKeyNotExist
	}
	return keys[pos], nil
}

// cgroupUpdateFlags validates the flags of a syscall update: the kernel takes
// BPF_ANY and BPF_EXIST only, plus BPF_F_LOCK where the value has a spin
// lock, and a storage that was not created by attaching a program cannot be
// created by the syscall (ENOENT).
func (s *cgroupStorage) cgroupUpdateFlags(flags uint64) error {
	base, err := s.lock.updateFlags(flags)
	if err != nil {
		return err
	}
	if base != UpdateAny && base != UpdateExist {
		return fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	return nil
}

// SpinLock returns the offset of the struct bpf_spin_lock in a value, and
// false if the values have none.
func (s *cgroupStorage) SpinLock() (uint32, bool) { return s.lock.off, s.lock.ok }

// CgroupStorage is a BPF_MAP_TYPE_CGROUP_STORAGE (Linux 4.19): one value for
// each cgroup (and attach type) that a program using the map is attached to,
// which a program reaches with bpf_get_local_storage.
//
// The kernel creates the storage when the program is attached and, from
// Linux 5.10, keeps it after the detach (4.19 and 5.4 free it); the syscall side can only read and overwrite a
// storage that exists. [CgroupStorage.Attach] and [CgroupStorage.Detach] do
// the attaching for the host, and bpf_get_local_storage calls
// [CgroupStorage.Local], which creates a missing storage: that is the
// storage that BPF_PROG_TEST_RUN allocates for a run, except that the kernel
// frees it afterwards and our storage stays.
//
// Kernel behaviour: the key is struct bpf_cgroup_storage_key, 16 bytes, or
// the 8-byte cgroup id from Linux 5.9. max_entries must be 0. Lookup of a
// cgroup without storage fails with ENOENT, update with ENOENT, and with
// EINVAL for BPF_NOEXIST and for BPF_F_LOCK on a value without a spin lock.
// Delete fails with EINVAL. The largest value is [CgroupStorageMaxValueSize]
// from Linux 5.15, 4096 bytes before.
type CgroupStorage struct {
	mapFlags

	*cgroupStorage
}

// NewCgroupStorage returns a cgroup storage map with values of valueSize
// bytes and a key of keySize bytes, [CgroupStorageKeySize] or
// [CgroupStorageIDKeySize]. It panics for any other size.
func NewCgroupStorage(keySize, valueSize uint32, opts ...CgroupStorageOption) *CgroupStorage {
	return &CgroupStorage{cgroupStorage: newCgroupStorage(keySize, layout{valueSize: valueSize}, valueSize, opts)}
}

// Type returns [TypeCgroupStorage].
func (s *CgroupStorage) Type() Type { return TypeCgroupStorage }

// ValueSize returns the size of a value.
func (s *CgroupStorage) ValueSize() uint32 { return s.size }

// Attach creates the storage of a cgroup and attach type, zero filled, if it
// does not exist, and returns it. The slice aliases the storage.
func (s *CgroupStorage) Attach(cgroup uint64, attachType uint32) []byte {
	return s.attachStorage(cgroup, attachType)
}

// Local returns the storage that bpf_get_local_storage gives a program that
// runs for cgroup, with the map's attach type, creating it if needed.
func (s *CgroupStorage) Local(cgroup uint64) []byte {
	return s.attachStorage(cgroup, s.attach)
}

// Lookup returns the storage that key names, or nil if there is none.
func (s *CgroupStorage) Lookup(key []byte) []byte { return s.get(key) }

// Update overwrites the storage that key names in place, except for the
// bytes of a spin lock. A missing storage fails with [ErrKeyNotExist], flags
// other than [UpdateAny] and [UpdateExist], with [FlagLock] added where the
// value has a spin lock, with [ErrInvalidFlags].
func (s *CgroupStorage) Update(key, value []byte, flags uint64) error {
	if err := s.cgroupUpdateFlags(flags); err != nil {
		return err
	}
	k, err := s.key(key)
	if err != nil {
		return err
	}
	if uint32(len(value)) != s.size {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), s.size)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	if !ok {
		return ErrKeyNotExist
	}
	s.lock.copyValue(v, value)
	return nil
}

// PerCPUCgroupStorage is a BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE (Linux 4.20):
// a [CgroupStorage] with one value per CPU. bpf_get_local_storage gives the
// program the slot of its CPU; the syscall side reads and writes all CPUs in
// the layout of the other per-CPU maps. The largest value is
// [PerCPUCgroupStorageMaxValueSize] from Linux 5.15, 4096 bytes before. It
// implements [PerCPU].
type PerCPUCgroupStorage struct {
	mapFlags

	*cgroupStorage
}

var _ PerCPU = (*PerCPUCgroupStorage)(nil)

// NewPerCPUCgroupStorage returns a per-CPU cgroup storage map with values on
// cpus CPUs. The key sizes are those of [NewCgroupStorage]; it panics for
// another one, and for a zero value size or cpus.
func NewPerCPUCgroupStorage(keySize, valueSize uint32, cpus int, opts ...CgroupStorageOption) *PerCPUCgroupStorage {
	l := newPerCPULayout(valueSize, cpus)
	s := newCgroupStorage(keySize, l, uint32(l.size()), opts)
	if s.lock.ok {
		panic("maps: a per-CPU cgroup storage cannot have a spin lock")
	}
	return &PerCPUCgroupStorage{cgroupStorage: s}
}

// Type returns [TypePerCPUCgroupStorage].
func (s *PerCPUCgroupStorage) Type() Type { return TypePerCPUCgroupStorage }

// ValueSize returns the size of a value on one CPU.
func (s *PerCPUCgroupStorage) ValueSize() uint32 { return s.l.valueSize }

// CPUs returns the number of CPUs.
func (s *PerCPUCgroupStorage) CPUs() int { return s.l.cpus }

// Attach creates the storage of a cgroup and attach type, zero filled on
// every CPU, if it does not exist. It returns the value of cpu 0.
func (s *PerCPUCgroupStorage) Attach(cgroup uint64, attachType uint32) []byte {
	return s.l.slot(s.attachStorage(cgroup, attachType), 0)
}

// Local returns the value of cpu in the storage that bpf_get_local_storage
// gives a program that runs for cgroup, creating the storage if needed. It
// is nil for a cpu at or above CPUs.
func (s *PerCPUCgroupStorage) Local(cgroup uint64, cpu uint32) []byte {
	v := s.attachStorage(cgroup, s.attach)
	if int(cpu) >= s.l.cpus {
		return nil
	}
	return s.l.slot(v, int(cpu))
}

// Lookup returns the value of CPU 0, or nil if there is no storage.
func (s *PerCPUCgroupStorage) Lookup(key []byte) []byte { return s.LookupCPU(key, 0) }

// LookupCPU returns the value of cpu, aliasing the storage, or nil.
func (s *PerCPUCgroupStorage) LookupCPU(key []byte, cpu uint32) []byte {
	v := s.get(key)
	if v == nil || int(cpu) >= s.l.cpus {
		return nil
	}
	return s.l.slot(v, int(cpu))
}

// LookupAll returns a copy of the values of all CPUs in the layout of the
// syscall, or nil if there is no storage.
func (s *PerCPUCgroupStorage) LookupAll(key []byte) []byte {
	v := s.get(key)
	if v == nil {
		return nil
	}
	return bytes.Clone(v)
}

// Update stores value on every CPU of an existing storage.
func (s *PerCPUCgroupStorage) Update(key, value []byte, flags uint64) error {
	return s.update(key, value, -1, flags, false)
}

// UpdateCPU stores value on cpu of an existing storage.
func (s *PerCPUCgroupStorage) UpdateCPU(key, value []byte, cpu uint32, flags uint64) error {
	if err := s.l.checkCPU(cpu); err != nil {
		return err
	}
	return s.update(key, value, int(cpu), flags, false)
}

// UpdateAll stores the values of all CPUs, in the layout of LookupAll.
func (s *PerCPUCgroupStorage) UpdateAll(key, values []byte, flags uint64) error {
	return s.update(key, values, -1, flags, true)
}

func (s *PerCPUCgroupStorage) update(key, value []byte, cpu int, flags uint64, all bool) error {
	if err := s.cgroupUpdateFlags(flags); err != nil {
		return err
	}
	k, err := s.key(key)
	if err != nil {
		return err
	}
	if all {
		err = s.l.checkValues(value)
	} else {
		err = s.l.checkValue(value)
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[k]
	if !ok {
		return ErrKeyNotExist
	}
	switch {
	case all:
		s.l.setAll(e, value)
	case cpu < 0:
		s.l.fill(e, value)
	default:
		copy(s.l.slot(e, cpu), value)
	}
	return nil
}
