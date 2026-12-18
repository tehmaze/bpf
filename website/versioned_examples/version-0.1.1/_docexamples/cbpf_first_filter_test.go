package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfFirstFilter assembles a filter that keeps IPv4 TCP packets to
// port 80, prints it, and runs it over two packets.
func Example_cbpfFirstFilter() {
	var a cbpf.Assembler
	a.Emit(cbpf.LoadAbsolute{Off: 12, Size: 2})  // A = EtherType
	a.JumpIf(cbpf.JumpEqual, 0x0800, "", "drop") // IPv4?
	a.Emit(cbpf.LoadAbsolute{Off: 23, Size: 1})  // A = IP protocol
	a.JumpIf(cbpf.JumpEqual, 6, "", "drop")      // TCP?
	a.Emit(cbpf.LoadMemShift{Off: 14})           // X = IP header length
	a.Emit(cbpf.LoadIndirect{Off: 16, Size: 2})  // A = TCP destination port
	a.JumpIf(cbpf.JumpEqual, 80, "", "drop")
	a.Emit(cbpf.Accept)
	a.Label("drop")
	a.Emit(cbpf.Drop)

	prog, err := a.Assemble()
	if err != nil {
		fmt.Println(err)
		return
	}
	insns, _ := cbpf.Disassemble(prog)
	for i, ins := range insns {
		fmt.Printf("%d: %v\n", i, ins)
	}

	vm, err := cbpf.NewRaw(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, port := range []uint16{80, 443} {
		n, err := vm.Run(frame(port))
		fmt.Printf("port %d: %d %v\n", port, n, err)
	}
	// Output:
	// 0: ldh [12]
	// 1: jneq #2048,6
	// 2: ldb [23]
	// 3: jneq #6,4
	// 4: ldx 4*([14]&0xf)
	// 5: ldh [x + 16]
	// 6: jneq #80,1
	// 7: ret #4294967295
	// 8: ret #0
	// port 80: 4294967295 <nil>
	// port 443: 0 <nil>
}
