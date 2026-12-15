package maps_test

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// Update takes the kernel's flags, and fails with the kernel's conditions.
func ExampleHash() {
	h := maps.NewHash(4, 8, 2) // 4-byte keys, 8-byte values, 2 entries
	key := func(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }
	val := func(n uint64) []byte { return binary.LittleEndian.AppendUint64(nil, n) }

	fmt.Println(h.Update(key(1), val(10), maps.UpdateNoExist))
	err := h.Update(key(1), val(11), maps.UpdateNoExist) // already there
	fmt.Println(errors.Is(err, maps.ErrKeyExist), maps.Errno(err))

	err = h.Update(key(2), val(20), maps.UpdateExist) // not there
	fmt.Println(errors.Is(err, maps.ErrKeyNotExist), maps.Errno(err))

	if err := h.Update(key(2), val(20), maps.UpdateAny); err != nil {
		fmt.Println(err)
	}
	err = h.Update(key(3), val(30), maps.UpdateAny) // map is full
	fmt.Println(errors.Is(err, maps.ErrFull), maps.Errno(err))

	fmt.Println(binary.LittleEndian.Uint64(h.Lookup(key(1))), h.Len())
	// Output:
	// <nil>
	// true 17
	// true 2
	// true 7
	// 10 2
}
