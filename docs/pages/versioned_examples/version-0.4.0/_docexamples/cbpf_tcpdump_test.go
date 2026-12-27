package docexamples_test

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfTcpdump runs the bytecode that "tcpdump -dd 'tcp port 80'"
// prints, for an Ethernet capture.
func Example_cbpfTcpdump() {
	const dd = `
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 6, 0x000086dd },
{ 0x30, 0, 0, 0x00000014 },
{ 0x15, 0, 15, 0x00000006 },
{ 0x28, 0, 0, 0x00000036 },
{ 0x15, 12, 0, 0x00000050 },
{ 0x28, 0, 0, 0x00000038 },
{ 0x15, 10, 11, 0x00000050 },
{ 0x15, 0, 10, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 8, 0x00000006 },
{ 0x28, 0, 0, 0x00000014 },
{ 0x45, 6, 0, 0x00001fff },
{ 0xb1, 0, 0, 0x0000000e },
{ 0x48, 0, 0, 0x0000000e },
{ 0x15, 2, 0, 0x00000050 },
{ 0x48, 0, 0, 0x00000010 },
{ 0x15, 0, 1, 0x00000050 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0x00000000 },
`
	prog, err := cbpf.ParseDD(strings.NewReader(dd))
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := cbpf.NewRaw(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, port := range []uint16{80, 22} {
		n, _ := vm.Run(frame(port))
		fmt.Printf("port %d: %d\n", port, n)
	}
	// Output:
	// port 80: 262144
	// port 22: 0
}
