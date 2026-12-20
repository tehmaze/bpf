package maps

import (
	"errors"
	"fmt"
	"sync"
)

// TaskStorageGetCreate is BPF_LOCAL_STORAGE_GET_F_CREATE, the flag of
// bpf_task_storage_get that creates the element when the task has none.
const TaskStorageGetCreate uint64 = 1

// taskStorageNoPrealloc is BPF_F_NO_PREALLOC, which a task storage map
// must be created with.
const taskStorageNoPrealloc = 1 << 0

// ErrBadFD reports a key that the map's [WithTaskFD] resolver does not map
// to a task, or a map created without one. The kernel answers EBADF (9)
// for a key that is not a pidfd; [Errno] reports EINVAL for the error, so
// callers that need the kernel's number use [TaskStorage.Errno].
var ErrBadFD = errors.New("maps: key is not a task file descriptor")

// TaskStorageOption configures a [TaskStorage].
type TaskStorageOption func(*TaskStorage)

// WithTaskFD sets the function that turns the 4-byte key of the bpf(2)
// side of a task storage map into the address of a task_struct, as the
// kernel turns a pidfd into the task it refers to. fd is the key as a
// little-endian number; ok false means the descriptor is not a pidfd (or
// the task is gone) and the operation fails with [ErrBadFD]. Without the
// option every key fails that way.
func WithTaskFD(f func(fd uint32) (task uint64, ok bool)) TaskStorageOption {
	return func(m *TaskStorage) { m.resolve = f }
}

// TaskStorage is a BPF_MAP_TYPE_TASK_STORAGE (Linux 5.11): a value per
// task, kept with the task and created and destroyed by programs. A task is
// the address of its task_struct, the value of [ctx.Task.Addr] that
// bpf_get_current_task_btf returns.
//
// A program reaches the map through bpf_task_storage_get and
// bpf_task_storage_delete, which call [TaskStorage.GetOrCreate],
// [TaskStorage.Get] and [TaskStorage.DeleteTask]. The host uses those
// methods too, or the [Map] methods, whose 4-byte key is a pidfd that the
// [WithTaskFD] resolver maps to a task. Like the kernel, the map has no
// capacity (max_entries is 0), cannot be iterated, and keeps a value only
// until its task is deleted from it; there is no task exit to free it.
//
// The kernel refuses a map that has no BTF key and value type, which Spec
// has no way to express; [New] accepts such a spec.
type TaskStorage struct {
	mu        sync.RWMutex
	valueSize uint32
	m         map[uint64][]byte
	resolve   func(uint32) (uint64, bool)
}

// NewTaskStorage returns a task storage map with values of valueSize bytes.
// It panics if valueSize is zero.
func NewTaskStorage(valueSize uint32, opts ...TaskStorageOption) *TaskStorage {
	if valueSize == 0 {
		panic("maps: task storage value size must be non-zero")
	}
	t := &TaskStorage{valueSize: valueSize, m: make(map[uint64][]byte)}
	for _, o := range opts {
		o(t)
	}
	return t
}

// Type returns [TypeTaskStorage].
func (t *TaskStorage) Type() Type { return TypeTaskStorage }

// KeySize returns 4, the size of the pidfd key of the syscall side.
func (t *TaskStorage) KeySize() uint32 { return 4 }

// ValueSize returns the size of a value.
func (t *TaskStorage) ValueSize() uint32 { return t.valueSize }

// MaxEntries returns 0: the map has no capacity limit.
func (t *TaskStorage) MaxEntries() uint32 { return 0 }

// Len returns the number of tasks that have a value.
func (t *TaskStorage) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.m)
}

// Get returns the value of task, or nil if it has none. The slice aliases
// the storage.
func (t *TaskStorage) Get(task uint64) []byte {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.m[task]
}

// GetOrCreate returns the value of task, creating it from init if the task
// has none: init is copied and shorter than the value size is padded with
// zeroes, nil gives a zero value. An existing value is returned unchanged.
// It is the work of bpf_task_storage_get with the create flag.
func (t *TaskStorage) GetOrCreate(task uint64, init []byte) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if v, ok := t.m[task]; ok {
		return v
	}
	v := make([]byte, t.valueSize)
	copy(v, init)
	t.m[task] = v
	return v
}

// Set stores value for task subject to flags, as [Map.Update] does: an
// existing value is overwritten in place. value must have the map's value
// size.
func (t *TaskStorage) Set(task uint64, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if uint32(len(value)) != t.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), t.valueSize)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old, ok := t.m[task]
	switch {
	case ok && flags == UpdateNoExist:
		return ErrKeyExist
	case !ok && flags == UpdateExist:
		return ErrKeyNotExist
	case ok:
		copy(old, value)
	default:
		t.m[task] = append([]byte(nil), value...)
	}
	return nil
}

// DeleteTask removes the value of task, [ErrKeyNotExist] if it has none.
// It is the work of bpf_task_storage_delete.
func (t *TaskStorage) DeleteTask(task uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[task]; !ok {
		return ErrKeyNotExist
	}
	delete(t.m, task)
	return nil
}

// task resolves a syscall-side key.
func (t *TaskStorage) task(key []byte) (uint64, error) {
	if len(key) != 4 {
		return 0, fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	if t.resolve != nil {
		fd := uint32(key[0]) | uint32(key[1])<<8 | uint32(key[2])<<16 | uint32(key[3])<<24
		if task, ok := t.resolve(fd); ok {
			return task, nil
		}
	}
	return 0, ErrBadFD
}

// Lookup returns the value of the task that key, a pidfd, names, or nil if
// the key does not resolve or the task has no value.
func (t *TaskStorage) Lookup(key []byte) []byte {
	task, err := t.task(key)
	if err != nil {
		return nil
	}
	return t.Get(task)
}

// Update stores value for the task that key names; see [TaskStorage.Set].
// An unresolved key fails with [ErrBadFD].
func (t *TaskStorage) Update(key, value []byte, flags uint64) error {
	task, err := t.task(key)
	if err != nil {
		return err
	}
	return t.Set(task, value, flags)
}

// Delete removes the value of the task that key names; see
// [TaskStorage.DeleteTask]. An unresolved key fails with [ErrBadFD].
func (t *TaskStorage) Delete(key []byte) error {
	task, err := t.task(key)
	if err != nil {
		return err
	}
	return t.DeleteTask(task)
}

// Errno is [Errno] with the kernel's answer for [ErrBadFD], EBADF (9).
func (t *TaskStorage) Errno(err error) int {
	if errors.Is(err, ErrBadFD) {
		return 9
	}
	return Errno(err)
}
