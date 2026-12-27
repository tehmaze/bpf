package docexamples_test

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/object"
)

// Example_ebpfObject runs an XDP program from an object file on a packet, and
// reads the map in which it counts.
func Example_ebpfObject() {
	coll, err := object.LoadFile("../../docs/pages/examples/verifier/count.o")
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, p := range coll.Programs {
		fmt.Printf("program %s: type %v, %d instructions\n", p.Name, p.Type, len(p.Instructions))
	}
	for _, m := range coll.Maps {
		fmt.Printf("map %s: type %v, %d entries\n", m.Name, m.Type, m.MaxEntries)
	}

	// Make the maps first, to read them after the run.
	ms, err := coll.NewMaps()
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := coll.NewVM("count", ebpf.WithMaps(ms...))
	if err != nil {
		fmt.Println(err)
		return
	}

	packet := make([]byte, 60)
	packet[12], packet[13] = 0x08, 0x00 // EtherType IPv4
	packet[14] = 0x45                   // version 4, header of 20 bytes
	packet[23] = 17                     // protocol UDP
	for range 3 {
		verdict, err := vm.RunContext(ctx.NewXDP(packet), nil)
		if err != nil {
			fmt.Println(err)
			return
		}
		fmt.Println("verdict", verdict) // 2 is XDP_PASS
	}

	key := binary.LittleEndian.AppendUint32(nil, 17)
	packets := coll.MapsByName(ms)["packets"]
	fmt.Println("UDP packets:", binary.LittleEndian.Uint64(packets.Lookup(key)))
	// Output:
	// program count: type xdp, 16 instructions
	// map packets: type array, 256 entries
	// verdict 2
	// verdict 2
	// verdict 2
	// UDP packets: 3
}
