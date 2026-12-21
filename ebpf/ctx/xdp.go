package ctx

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Geometry of the buffer that the kernel's BPF_PROG_TEST_RUN gives an XDP
// program.
const (
	// XDPHeadroom is XDP_PACKET_HEADROOM: the bytes in front of the packet.
	XDPHeadroom = 256

	// XDPFrameSize is the size of the frame the test run hands to the
	// program (one page); the packet may grow into it up to the tailroom.
	XDPFrameSize = 4096

	// XDPTailroom is the room at the end of the frame that
	// bpf_xdp_adjust_tail cannot use: SKB_DATA_ALIGN(sizeof(struct
	// skb_shared_info)).
	XDPTailroom = 320

	// xdpFrameStruct is sizeof(struct xdp_frame): adjust_head cannot reach
	// into the first bytes of the headroom, where the kernel keeps that
	// struct. It is 40 bytes from Linux 5.15 on and was 32 before (the
	// oracle saw 32 on 5.10 and 40 on 5.15; the release in between is not
	// known).
	xdpFrameStruct    = 40
	xdpFrameStructOld = 32

	xdpEthHeader = 14
)

// Errno values that the XDP helpers return, negated.
const (
	errnoACCES   = 13
	errnoINVAL   = 22
	errnoNOTSUPP = 524
)

// XDP is the context of an XDP program, struct xdp_md over a packet buffer
// with headroom for bpf_xdp_adjust_head and bpf_xdp_adjust_meta and
// tailroom for bpf_xdp_adjust_tail.
//
// The buffer is the frame of the kernel's test run: XDPHeadroom bytes of
// headroom, the packet, and room up to XDPFrameSize less XDPTailroom for
// the packet to grow. Initially data_meta equals data.
type XDP struct {
	// IngressIfindex, RxQueueIndex and EgressIfindex are the values of the
	// xdp_md fields of the same names.
	IngressIfindex, RxQueueIndex, EgressIfindex uint32

	// Attach is the attach type of the program. [progs.AttachXDPDevMap]
	// makes egress_ifindex readable; zero is a plain XDP program.
	Attach progs.AttachType

	// Kernel is the release whose helpers the context models, where they
	// changed; zero is the newest. See [XDP.AdjustHead], [XDP.AdjustMeta],
	// [XDP.AdjustTail] and [XDP.Output].
	Kernel bpf.KernelVersion

	// Redirect is the target of the last bpf_redirect call of the run, nil
	// when the program made none.
	Redirect *Redirect

	buf             []byte
	data, end, meta int
	hardEnd         int
}

// NewXDP returns an XDP context for a copy of pkt, with the kernel's default
// headroom (XDP_PACKET_HEADROOM, 256 bytes) in front of it. IngressIfindex
// is 1 and RxQueueIndex 0, the loopback device's queue that the kernel's
// BPF_PROG_TEST_RUN puts the packet on.
func NewXDP(pkt []byte) *XDP {
	size := XDPFrameSize
	if need := XDPHeadroom + len(pkt) + XDPTailroom; need > size {
		size = need
	}
	x := &XDP{IngressIfindex: 1, buf: make([]byte, size)}
	copy(x.buf[XDPHeadroom:], pkt)
	x.data, x.end, x.meta = XDPHeadroom, XDPHeadroom+len(pkt), XDPHeadroom
	x.hardEnd = size - XDPTailroom
	return x
}

// Data returns the packet as the program left it, from data to data_end. It
// aliases the context's buffer.
func (x *XDP) Data() []byte { return x.buf[x.data:x.end] }

// Meta returns the metadata area in front of the packet, from data_meta to
// data. It aliases the context's buffer.
func (x *XDP) Meta() []byte { return x.buf[x.meta:x.data] }

// KernelVersion returns the release that the context models.
func (x *XDP) KernelVersion() bpf.KernelVersion { return x.Kernel }

// Layout returns the layout of xdp_md for the context's attach type.
func (x *XDP) Layout() *Layout {
	l, _ := Lookup(progs.TypeXDP, x.Attach)
	return l
}

// Load returns the value of the xdp_md field at off. The packet pointers
// are offsets into the buffer that [XDP.Packet] returns.
func (x *XDP) Load(off, size uint32) (Value, error) {
	switch off {
	case xdpData:
		return Value{Kind: KindPacket, V: uint64(x.data)}, nil
	case xdpDataEnd:
		return Value{Kind: KindPacketEnd, V: uint64(x.end)}, nil
	case xdpDataMeta:
		return Value{Kind: KindPacketMeta, V: uint64(x.meta)}, nil
	case xdpIngressIf:
		return Value{V: uint64(x.IngressIfindex)}, nil
	case xdpRxQueueIndex:
		return Value{V: uint64(x.RxQueueIndex)}, nil
	case xdpEgressIf:
		return Value{V: uint64(x.EgressIfindex)}, nil
	}
	return Value{}, fmt.Errorf("%w: xdp_md load of %d bytes at %d", ErrAccess, size, off)
}

// Store refuses every store: xdp_md is read-only.
func (x *XDP) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: xdp_md store of %d bytes at %d", ErrAccess, size, off)
}

// Packet returns the whole buffer, headroom and tailroom included, and
// true: XDP programs write the packet. Packet pointers are offsets into it.
func (x *XDP) Packet() ([]byte, bool) { return x.buf, true }

var (
	xdpV510 = bpf.KernelVersion{Major: 5, Minor: 10}
	xdpV515 = bpf.KernelVersion{Major: 5, Minor: 15}
	xdpV612 = bpf.KernelVersion{Major: 6, Minor: 12}
)

// since reports whether the modelled kernel is at least v.
func (x *XDP) since(v bpf.KernelVersion) bool {
	return x.Kernel.IsZero() || x.Kernel.Compare(v) >= 0
}

// frameEnd is the first byte of the buffer that adjust_head and adjust_meta
// may move data or metadata to.
func (x *XDP) frameEnd() int {
	if x.since(xdpV515) {
		return xdpFrameStruct
	}
	return xdpFrameStructOld
}

// Output returns what BPF_PROG_TEST_RUN hands back as the packet after the
// program ran: from data_meta (so with the metadata in front) since Linux
// 5.15, from data before; the oracle saw the change between 5.10 and 5.15.
func (x *XDP) Output() []byte {
	if x.since(xdpV515) {
		return x.buf[x.meta:x.end]
	}
	return x.Data()
}

// AdjustHead moves data by delta bytes, as bpf_xdp_adjust_head does, and
// moves the metadata with it. It returns 0, or the errno the helper returns
// negated: EINVAL if data would move into the xdp_frame struct and the
// metadata in front of it, or less than an Ethernet header (14 bytes) from
// data_end.
func (x *XDP) AdjustHead(delta int32) int {
	metaLen := x.data - x.meta
	data := x.data + int(delta)
	if data < x.frameEnd()+metaLen || data > x.end-xdpEthHeader {
		return errnoINVAL
	}
	if metaLen > 0 {
		copy(x.buf[x.meta+int(delta):], x.buf[x.meta:x.data])
	}
	x.meta += int(delta)
	x.data = data
	return 0
}

// AdjustMeta moves data_meta by delta bytes, as bpf_xdp_adjust_meta does. It
// returns 0, or the errno the helper returns negated: EINVAL if the
// metadata would start inside the xdp_frame struct or after data, EACCES if
// its length would not be a multiple of 4 or exceed the limit, and ENOTSUPP
// (524) if data_meta is already after data. The limit is 32 bytes up to
// Linux 6.6 and 255 from 6.12 (the oracle saw 36 to 216 accepted on 6.12;
// the release in between is not known).
func (x *XDP) AdjustMeta(delta int32) int {
	if x.meta > x.data {
		return errnoNOTSUPP
	}
	meta := x.meta + int(delta)
	if meta < x.frameEnd() || meta > x.data {
		return errnoINVAL
	}
	limit := 32
	if x.since(xdpV612) {
		limit = 255
	}
	if n := x.data - meta; n&3 != 0 || n > limit {
		return errnoACCES
	}
	x.meta = meta
	return 0
}

// AdjustTail moves data_end by delta bytes, as bpf_xdp_adjust_tail does,
// zeroing the bytes of a grown packet. It returns 0, or EINVAL if data_end
// would pass the tailroom or come within an Ethernet header of data. Kernels
// before 5.10 (4.19 and 5.4 were tested) only shrink: any delta of zero or
// more is EINVAL.
func (x *XDP) AdjustTail(delta int32) int {
	end := x.end + int(delta)
	if delta >= 0 && !x.since(xdpV510) {
		return errnoINVAL
	}
	if end > x.hardEnd || end < x.data+xdpEthHeader {
		return errnoINVAL
	}
	if delta > 0 {
		clear(x.buf[x.end:end])
	}
	x.end = end
	return 0
}
