package ctx

import "github.com/tehmaze/bpf/ebpf/progs"

// SKB is the context of the program types that see a socket buffer, struct
// __sk_buff: socket filters, tc classifiers and actions, cgroup skb
// programs and the others that share it. Which fields can be read and
// written depends on the program type, see [Lookup].
type SKB struct {
	// Fields of __sk_buff that the program reads; the ones it may write
	// are updated by the run. Data, the packet pointers and Len (derived
	// from the packet) are not here.
	Mark, Priority, QueueMapping, Protocol, VlanPresent, VlanTCI, VlanProto uint32
	PktType, Ifindex, IngressIfindex, TCIndex, TCClassid, Hash, NapiID      uint32
	CB                                                                      [5]uint32
	Family, RemoteIP4, LocalIP4, RemotePort, LocalPort                      uint32
	RemoteIP6, LocalIP6                                                     [4]uint32
	Tstamp                                                                  uint64
	WireLen, GSOSegs, GSOSize                                               uint32
}

// NewSKB returns the context of a program of type t for a copy of pkt, an
// Ethernet frame. Protocol is set from the EtherType, as the kernel's
// BPF_PROG_TEST_RUN sets it.
func NewSKB(t progs.Type, pkt []byte) *SKB {
	panic("ctx: NewSKB not implemented")
}
