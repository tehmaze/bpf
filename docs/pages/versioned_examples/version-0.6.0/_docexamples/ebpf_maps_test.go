package docexamples_test

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Example_ebpfMaps counts runs in an array map. The host seeds and reads the
// map; the program finds it with LD_IMM64 and the lookup helper.
func Example_ebpfMaps() {
	counter := maps.NewArray(8, 1) // one 8-byte value

	vm, err := ebpf.New([]ebpf.Instruction{
		ebpf.LdMapFD(ebpf.R1, 0),  // r1 = map 0 (two slots)
		ebpf.StW(ebpf.R10, -4, 0), // key = 0, on the stack
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),                    // r2 = &key
		ebpf.CallImm(int32(ebpf.HelperMapLookupElem)), // r0 = &value or NULL
		ebpf.JeqImm(ebpf.R0, 0, 3),                    // NULL: goto exit
		ebpf.Mov64Imm(ebpf.R1, 1),
		ebpf.AtomicAdd64(ebpf.R0, ebpf.R1, 0), // *value += 1
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}, ebpf.WithMaps(counter))
	if err != nil {
		fmt.Println(err)
		return
	}

	key := make([]byte, 4)
	seed := make([]byte, 8)
	binary.LittleEndian.PutUint64(seed, 40)
	if err := counter.Update(key, seed, maps.UpdateAny); err != nil {
		fmt.Println(err)
		return
	}
	for range 2 {
		if _, err := vm.Run(nil); err != nil {
			fmt.Println(err)
			return
		}
	}
	fmt.Println(binary.LittleEndian.Uint64(counter.Lookup(key)))
	// Output:
	// 42
}
