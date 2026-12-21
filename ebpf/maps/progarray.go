package maps

import (
	"encoding/binary"
	"fmt"
	"sync"
)

// ProgArray is a BPF_MAP_TYPE_PROG_ARRAY: a table of programs for the
// tail_call helper. To keep this package independent of package ebpf the
// programs are stored as values of type any; the tail_call helper only
// follows entries that are an *ebpf.VM.
type ProgArray struct {
	mapFlags

	mu      sync.RWMutex
	entries []any
}

// NewProgArray returns a program array with maxEntries empty slots.
func NewProgArray(maxEntries uint32) *ProgArray {
	return &ProgArray{entries: make([]any, maxEntries)}
}

// Type returns [TypeProgArray].
func (p *ProgArray) Type() Type { return TypeProgArray }

// KeySize returns 4.
func (p *ProgArray) KeySize() uint32 { return 4 }

// ValueSize returns 4, the size of a program file descriptor in the kernel.
func (p *ProgArray) ValueSize() uint32 { return 4 }

// MaxEntries returns the number of slots.
func (p *ProgArray) MaxEntries() uint32 { return uint32(len(p.entries)) }

// Lookup always returns nil: programs are not readable as bytes. Use
// [ProgArray.Get].
func (p *ProgArray) Lookup(key []byte) []byte { return nil }

// Update always fails with [ErrInvalidOperation]; install programs with
// [ProgArray.Set].
func (p *ProgArray) Update(key, value []byte, flags uint64) error {
	return ErrInvalidOperation
}

// Delete empties the slot named by the 4-byte little-endian key, failing with
// [ErrKeyNotExist] if it is already empty.
func (p *ProgArray) Delete(key []byte) error {
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	i := binary.LittleEndian.Uint32(key)
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= uint32(len(p.entries)) {
		return ErrFull
	}
	if p.entries[i] == nil {
		return ErrKeyNotExist
	}
	p.entries[i] = nil
	return nil
}

// Set stores prog in slot i; a nil prog empties the slot. It fails with
// [ErrFull] if i is out of range.
func (p *ProgArray) Set(i uint32, prog any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= uint32(len(p.entries)) {
		return fmt.Errorf("%w: index %d, capacity %d", ErrFull, i, len(p.entries))
	}
	p.entries[i] = prog
	return nil
}

// Get returns the program in slot i, or nil if the slot is empty or out of
// range.
func (p *ProgArray) Get(i uint32) any {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if i >= uint32(len(p.entries)) {
		return nil
	}
	return p.entries[i]
}
