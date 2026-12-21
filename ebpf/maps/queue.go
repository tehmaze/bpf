package maps

import (
	"bytes"
	"fmt"
	"sync"
)

// UpdateReplace is the flag that lets a push to a full queue or stack
// overwrite the oldest element. It is BPF_EXIST, the same bit as
// [UpdateExist].
const UpdateReplace = UpdateExist

// Queue is a BPF_MAP_TYPE_QUEUE (Linux 4.20): a first-in first-out list of
// fixed-size values with no keys.
//
// The kernel's view of the type, which this implementation follows:
//
//   - Push (the update syscall, bpf_map_push_elem) takes the flags 0
//     (BPF_ANY) and [UpdateReplace] (BPF_EXIST). Any other value fails with
//     EINVAL. Pushing to a full queue fails with E2BIG, except with
//     BPF_EXIST, which drops the oldest element to make room.
//   - Pop (BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpf_map_pop_elem) removes and
//     returns the oldest element, and fails with ENOENT when the queue is
//     empty.
//   - Peek (BPF_MAP_LOOKUP_ELEM, bpf_map_peek_elem) returns the oldest
//     element without removing it, and fails with ENOENT when empty.
//   - Delete and get_next_key fail with EINVAL.
//
// Through the [Map] interface, Lookup is Peek, Update is Push, and the key is
// always empty. Programs cannot call bpf_map_lookup_elem on a queue in the
// kernel (the verifier refuses it); here the helper returns a pointer to a
// copy of the oldest element, which a store does not write back.
type Queue struct {
	mapFlags

	ring
}

// Stack is a BPF_MAP_TYPE_STACK (Linux 4.20): a last-in first-out list of
// fixed-size values with no keys. It behaves as [Queue] except that Pop and
// Peek work on the newest element. A push with BPF_EXIST to a full stack
// drops the oldest element, the one at the bottom.
type Stack struct {
	mapFlags

	ring
}

// NewQueue returns a queue of up to maxEntries values of valueSize bytes. It
// panics if either is zero, which the kernel refuses with EINVAL, as it
// does a non-zero key size.
func NewQueue(valueSize, maxEntries uint32) *Queue {
	return &Queue{ring: ring{valueSize: valueSize, max: checkRing(valueSize, maxEntries)}}
}

// NewStack returns a stack of up to maxEntries values of valueSize bytes. It
// panics if either is zero.
func NewStack(valueSize, maxEntries uint32) *Stack {
	return &Stack{ring: ring{valueSize: valueSize, max: checkRing(valueSize, maxEntries), lifo: true}}
}

func checkRing(valueSize, maxEntries uint32) uint32 {
	if valueSize == 0 || maxEntries == 0 {
		panic("maps: queue and stack value size and max entries must be non-zero")
	}
	return maxEntries
}

// Type returns [TypeQueue].
func (*Queue) Type() Type { return TypeQueue }

// Type returns [TypeStack].
func (*Stack) Type() Type { return TypeStack }

// ring holds the elements of a queue or stack, oldest first.
type ring struct {
	mu        sync.Mutex
	valueSize uint32
	max       uint32
	lifo      bool
	items     [][]byte // items[head:] are the elements, oldest first
	head      int
}

// size returns the number of elements.
func (r *ring) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items) - r.head
}

// push adds value as the newest element.
func (r *ring) push(value []byte, flags uint64) error {
	if flags != UpdateAny && flags != UpdateReplace {
		return fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	if uint32(len(value)) != r.valueSize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), r.valueSize)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if uint32(len(r.items)-r.head) >= r.max {
		if flags != UpdateReplace {
			return ErrFull
		}
		r.items[r.head] = nil
		r.head++
	}
	if r.head > 32 && r.head*2 > len(r.items) {
		n := copy(r.items, r.items[r.head:])
		clear(r.items[n:])
		r.items = r.items[:n]
		r.head = 0
	}
	r.items = append(r.items, bytes.Clone(value))
	return nil
}

// pop removes and returns the next element.
func (r *ring) pop() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.items)
	if n == r.head {
		return nil, ErrKeyNotExist
	}
	if r.lifo {
		v := r.items[n-1]
		r.items[n-1] = nil
		r.items = r.items[:n-1]
		return v, nil
	}
	v := r.items[r.head]
	r.items[r.head] = nil
	r.head++
	return v, nil
}

// peek returns a copy of the element pop would remove.
func (r *ring) peek() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.items)
	if n == r.head {
		return nil, ErrKeyNotExist
	}
	if r.lifo {
		return bytes.Clone(r.items[n-1]), nil
	}
	return bytes.Clone(r.items[r.head]), nil
}

// KeySize returns 0: a queue has no keys.
func (*Queue) KeySize() uint32 { return 0 }

// ValueSize returns the size of an element.
func (m *Queue) ValueSize() uint32 { return m.valueSize }

// MaxEntries returns the capacity.
func (m *Queue) MaxEntries() uint32 { return m.max }

// Len returns the number of elements.
func (m *Queue) Len() int { return m.size() }

// Push adds value as the newest element. flags is 0 or [UpdateReplace]; any
// other value fails with [ErrInvalidFlags]. A full queue fails with
// [ErrFull], unless flags is [UpdateReplace], which drops the oldest element.
// A value of the wrong size fails with [ErrInvalidValue].
func (m *Queue) Push(value []byte, flags uint64) error { return m.push(value, flags) }

// Pop removes and returns the oldest element, or fails with [ErrKeyNotExist]
// when the queue is empty. The slice belongs to the caller.
func (m *Queue) Pop() ([]byte, error) { return m.pop() }

// Peek returns a copy of the oldest element without removing it, or fails
// with [ErrKeyNotExist] when the queue is empty.
func (m *Queue) Peek() ([]byte, error) { return m.peek() }

// Lookup is Peek for the empty key: it returns a copy of the oldest element,
// or nil if the queue is empty or key is not empty.
func (m *Queue) Lookup(key []byte) []byte {
	if len(key) != 0 {
		return nil
	}
	v, _ := m.peek()
	return v
}

// Update is Push for the empty key. A non-empty key fails with
// [ErrInvalidKey].
func (m *Queue) Update(key, value []byte, flags uint64) error {
	if len(key) != 0 {
		return fmt.Errorf("%w: size %d, want 0", ErrInvalidKey, len(key))
	}
	return m.push(value, flags)
}

// Delete fails with [ErrInvalidOperation] (EINVAL): elements leave through
// Pop.
func (*Queue) Delete([]byte) error { return ErrInvalidOperation }

// KeySize returns 0: a stack has no keys.
func (*Stack) KeySize() uint32 { return 0 }

// ValueSize returns the size of an element.
func (m *Stack) ValueSize() uint32 { return m.valueSize }

// MaxEntries returns the capacity.
func (m *Stack) MaxEntries() uint32 { return m.max }

// Len returns the number of elements.
func (m *Stack) Len() int { return m.size() }

// Push adds value as the newest element. flags is 0 or [UpdateReplace]; any
// other value fails with [ErrInvalidFlags]. A full stack fails with
// [ErrFull], unless flags is [UpdateReplace], which drops the oldest element.
// A value of the wrong size fails with [ErrInvalidValue].
func (m *Stack) Push(value []byte, flags uint64) error { return m.push(value, flags) }

// Pop removes and returns the newest element, or fails with [ErrKeyNotExist]
// when the stack is empty. The slice belongs to the caller.
func (m *Stack) Pop() ([]byte, error) { return m.pop() }

// Peek returns a copy of the newest element without removing it, or fails
// with [ErrKeyNotExist] when the stack is empty.
func (m *Stack) Peek() ([]byte, error) { return m.peek() }

// Lookup is Peek for the empty key: it returns a copy of the newest element,
// or nil if the stack is empty or key is not empty.
func (m *Stack) Lookup(key []byte) []byte {
	if len(key) != 0 {
		return nil
	}
	v, _ := m.peek()
	return v
}

// Update is Push for the empty key. A non-empty key fails with
// [ErrInvalidKey].
func (m *Stack) Update(key, value []byte, flags uint64) error {
	if len(key) != 0 {
		return fmt.Errorf("%w: size %d, want 0", ErrInvalidKey, len(key))
	}
	return m.push(value, flags)
}

// Delete fails with [ErrInvalidOperation] (EINVAL): elements leave through
// Pop.
func (*Stack) Delete([]byte) error { return ErrInvalidOperation }
