package ctx

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Offsets of the fields of struct xdp_md.
const (
	xdpData         = 0
	xdpDataEnd      = 4
	xdpDataMeta     = 8
	xdpIngressIf    = 12
	xdpRxQueueIndex = 16
	xdpEgressIf     = 20
	xdpSize         = 24
)

func init() {
	lookups = append(lookups, lookupXDP)
}

// xdpFields are the fields of xdp_md that every XDP program may read. All
// are 4 bytes wide and are read with exactly 4-byte loads: XDP has no
// narrow loads, and no stores to the context for a program that is not
// offloaded to a device.
var xdpFields = []Field{
	{Name: "data", Off: xdpData, Size: 4, Kind: KindPacket, Read: true},
	{Name: "data_end", Off: xdpDataEnd, Size: 4, Kind: KindPacketEnd, Read: true},
	{Name: "data_meta", Off: xdpDataMeta, Size: 4, Kind: KindPacketMeta, Read: true},
	{Name: "ingress_ifindex", Off: xdpIngressIf, Size: 4, Read: true},
	{Name: "rx_queue_index", Off: xdpRxQueueIndex, Size: 4, Read: true},
}

var (
	xdpLayout = &Layout{Type: progs.TypeXDP, Struct: "xdp_md", Size: xdpEgressIf, Fields: xdpFields}

	// xdpDevmapLayout adds egress_ifindex, which only a program that is
	// attached to a devmap (BPF_XDP_DEVMAP) can read. The kernel's
	// xdp_is_valid_access refuses it for every other XDP program, and
	// before 5.8 the field does not exist.
	xdpDevmapLayout = &Layout{
		Type: progs.TypeXDP, Struct: "xdp_md", Size: xdpSize,
		Fields: append(append([]Field(nil), xdpFields...),
			Field{Name: "egress_ifindex", Off: xdpEgressIf, Size: 4, Read: true, Since: bpf.KernelVersion{Major: 5, Minor: 8}}),
	}
)

func lookupXDP(t progs.Type, at progs.AttachType) (*Layout, bool) {
	if t != progs.TypeXDP {
		return nil, false
	}
	if at == progs.AttachXDPDevMap {
		return xdpDevmapLayout, true
	}
	return xdpLayout, true
}
