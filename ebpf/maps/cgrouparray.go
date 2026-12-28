package maps

import (
	"encoding/binary"
	"fmt"
)

// cgroupArray is a BPF_MAP_TYPE_CGROUP_ARRAY: a table of cgroups for the
// helpers that test whether a task or a socket is in one. A cgroup is given
// to the kernel as a file descriptor, which this package has nothing to make
// of, so every slot stays empty. [New] makes one so that a program that uses
// it can be verified.
type cgroupArray struct {
	mapFlags

	maxEntries uint32
}

func (c *cgroupArray) Type() Type { return TypeCgroupArray }

func (c *cgroupArray) KeySize() uint32 { return 4 }

func (c *cgroupArray) ValueSize() uint32 { return 4 }

func (c *cgroupArray) MaxEntries() uint32 { return c.maxEntries }

func (c *cgroupArray) Lookup(key []byte) []byte { return nil }

func (c *cgroupArray) Update(key, value []byte, flags uint64) error {
	return ErrInvalidOperation
}

// Delete fails as it does on an empty slot.
func (c *cgroupArray) Delete(key []byte) error {
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	if binary.LittleEndian.Uint32(key) >= c.maxEntries {
		return ErrFull
	}
	return ErrKeyNotExist
}
