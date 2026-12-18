package docexamples_test

import (
	"fmt"

	"github.com/tehmaze/bpf/cbpf"
)

// Example_cbpfAncillary reads the VLAN tag, which Linux keeps beside the
// packet and not in its bytes.
func Example_cbpfAncillary() {
	vm, err := cbpf.New([]cbpf.Instruction{
		cbpf.LoadExtension{Num: cbpf.ExtVLANTag},
		cbpf.ALUOpConstant{Op: cbpf.ALUOpAnd, Val: 0x0fff}, // VLAN ID
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 100, SkipFalse: 1},
		cbpf.Accept,
		cbpf.Drop,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	pkt := frame(80)
	md := &cbpf.Metadata{VLANPresent: true, VLANTag: 100, VLANProto: 0x8100}
	n, _ := vm.RunMeta(pkt, uint32(len(pkt)), md)
	fmt.Println("vlan 100:", n)
	n, _ = vm.Run(pkt)
	fmt.Println("no metadata:", n)
	// Output:
	// vlan 100: 4294967295
	// no metadata: 0
}
