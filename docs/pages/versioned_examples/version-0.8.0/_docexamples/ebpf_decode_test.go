package docexamples_test

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
)

// Example_ebpfDecode reads little-endian bytecode and prints it in the
// syntax of llvm-objdump, then encodes it back.
func Example_ebpfDecode() {
	code, _ := hex.DecodeString(
		"b701000005000000" + // r1 = 5
			"bf10000000000000" + // r0 = r1
			"2700000003000000" + // r0 *= 3
			"9500000000000000") // exit
	prog, err := ebpf.Decode(code, binary.LittleEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, ins := range prog {
		fmt.Println(ins)
	}
	back, _ := ebpf.Encode(prog, binary.LittleEndian)
	fmt.Println(hex.EncodeToString(back) == hex.EncodeToString(code))

	vm, err := ebpf.New(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	r0, err := vm.Run(nil)
	fmt.Println(r0, err)
	// Output:
	// r1 = 0x5
	// r0 = r1
	// r0 *= 0x3
	// exit
	// true
	// 15 <nil>
}
