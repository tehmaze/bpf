package maps

import (
	"encoding/binary"
	"fmt"
	"sync"
)

// InsnArraySize is the size of a value of an [InsnArray], the kernel's struct
// bpf_insn_array_value: orig_off, xlated_off and jitted_off, each 32 bits,
// and 32 bits of padding.
const InsnArraySize = 16

// InsnArray is a BPF_MAP_TYPE_INSN_ARRAY: a jump table for the indirect jump
// gotox. Each entry names an instruction of the program that uses the map,
// as a slot index (an LD_IMM64 counts as two slots). A program reads the
// table as an array of 8-byte entries through a map value load and jumps to
// one with gotox; it cannot write to it.
//
// From the host, a value is the kernel's struct bpf_insn_array_value: the
// slot is orig_off, in the first four bytes, and the other fields are zero.
// Verify checks every entry against the program, as the kernel does when it
// binds the map to a program.
type InsnArray struct {
	mu    sync.RWMutex
	slots []uint32
}

// NewInsnArray returns a jump table with one entry per slot. The slots are
// instruction indexes of the program that will use the table, in 8-byte
// slot units.
func NewInsnArray(slots ...uint32) *InsnArray {
	return &InsnArray{slots: append([]uint32(nil), slots...)}
}

// Type returns [TypeInsnArray].
func (a *InsnArray) Type() Type { return TypeInsnArray }

// KeySize returns 4.
func (a *InsnArray) KeySize() uint32 { return 4 }

// ValueSize returns [InsnArraySize].
func (a *InsnArray) ValueSize() uint32 { return InsnArraySize }

// MaxEntries returns the number of entries.
func (a *InsnArray) MaxEntries() uint32 { return uint32(len(a.slots)) }

// Slot returns the instruction slot of entry i, and false if i is out of
// range.
func (a *InsnArray) Slot(i uint32) (uint32, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if i >= uint32(len(a.slots)) {
		return 0, false
	}
	return a.slots[i], true
}

// Slots returns a copy of the entries.
func (a *InsnArray) Slots() []uint32 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]uint32(nil), a.slots...)
}

// Lookup returns a copy of the value at the index in key, a struct
// bpf_insn_array_value whose orig_off is the slot, or nil if the key is not
// a valid index. Unlike the other maps the slice does not alias the map.
func (a *InsnArray) Lookup(key []byte) []byte {
	if len(key) != 4 {
		return nil
	}
	s, ok := a.Slot(binary.LittleEndian.Uint32(key))
	if !ok {
		return nil
	}
	v := make([]byte, InsnArraySize)
	binary.LittleEndian.PutUint32(v, s)
	return v
}

// Update sets the entry at the index in key to the orig_off in the first four
// bytes of value. As in the kernel, xlated_off and jitted_off must be zero
// ([ErrInvalidValue] otherwise) and [UpdateNoExist] fails with
// [ErrKeyExist]; an index at or above the capacity fails with [ErrFull].
func (a *InsnArray) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	if len(value) != InsnArraySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidValue, len(value), InsnArraySize)
	}
	if binary.LittleEndian.Uint32(value[4:]) != 0 || binary.LittleEndian.Uint32(value[8:]) != 0 {
		return fmt.Errorf("%w: xlated_off and jitted_off must be zero", ErrInvalidValue)
	}
	if flags == UpdateNoExist {
		return ErrKeyExist
	}
	i := binary.LittleEndian.Uint32(key)
	a.mu.Lock()
	defer a.mu.Unlock()
	if i >= uint32(len(a.slots)) {
		return ErrFull
	}
	a.slots[i] = binary.LittleEndian.Uint32(value)
	return nil
}

// Delete always fails with [ErrInvalidOperation].
func (a *InsnArray) Delete(key []byte) error { return ErrInvalidOperation }
