package ctx

// XDP is the context of an XDP program, struct xdp_md over a packet buffer
// with headroom for bpf_xdp_adjust_head and bpf_xdp_adjust_meta and
// tailroom for bpf_xdp_adjust_tail.
type XDP struct {
	// IngressIfindex, RxQueueIndex and EgressIfindex are the values of the
	// xdp_md fields of the same names.
	IngressIfindex, RxQueueIndex, EgressIfindex uint32
}

// NewXDP returns an XDP context for a copy of pkt, with the kernel's default
// headroom (XDP_PACKET_HEADROOM, 256 bytes) in front of it.
func NewXDP(pkt []byte) *XDP {
	panic("ctx: NewXDP not implemented")
}

// Data returns the packet as the program left it, from data to data_end. It
// aliases the context's buffer.
func (x *XDP) Data() []byte { panic("ctx: XDP.Data not implemented") }
