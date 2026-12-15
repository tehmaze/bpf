package cbpf

import (
	"encoding/binary"
	"math/rand/v2"
)

// Packet types for [Metadata.PktType], as PACKET_* in <linux/if_packet.h>.
const (
	// PktHost is a packet addressed to the local host.
	PktHost = 0

	// PktBroadcast is a link-layer broadcast.
	PktBroadcast = 1

	// PktMulticast is a link-layer multicast.
	PktMulticast = 2

	// PktOtherHost is a packet addressed to another host (promiscuous mode).
	PktOtherHost = 3

	// PktOutgoing is a packet originated by the local host.
	PktOutgoing = 4

	// PktLoopback is a packet looped back by the local host.
	PktLoopback = 5

	// PktUser is a packet that went to user space.
	PktUser = 6

	// PktKernel is a packet that originated in the kernel.
	PktKernel = 7
)

// Metadata is the part of the Linux sk_buff that the ancillary loads
// (SKF_AD_*, [LoadExtension]) read, as in convert_bpf_extensions in
// net/core/filter.c. On Linux these values describe the packet as received
// by the socket; here the caller supplies them with [WithMetadata] (defaults
// for a [VM]) or per run with [VM.RunMeta].
//
// The zero Metadata is a freshly zeroed sk_buff: every field reads as 0, no
// network header is known and there is no net_device. That is also what a VM
// without [WithMetadata] sees.
type Metadata struct {
	// Protocol is the EtherType in host byte order (SKF_AD_PROTOCOL; the
	// kernel returns ntohs(skb->protocol)). With a VLAN tag carried in
	// metadata (see VLANPresent) it is the encapsulated, inner EtherType.
	Protocol uint16

	// PktType is the packet type, one of the Pkt constants
	// (SKF_AD_PKTTYPE). Only the low three bits are used, as in the kernel
	// (PKT_TYPE_MAX).
	PktType uint8

	// IfIndex is the receiving interface index (SKF_AD_IFINDEX). Zero means
	// that the packet has no net_device, which real interfaces never have
	// (indexes start at 1): in that case, as in the kernel, an IFINDEX or
	// HATYPE load ends the program at once and the verdict is the current
	// accumulator, not zero (the converted program's EXIT returns R0, which
	// is register A).
	IfIndex uint32

	// Mark is the packet mark (SKF_AD_MARK, skb->mark).
	Mark uint32

	// Queue is the hardware queue mapping (SKF_AD_QUEUE).
	Queue uint16

	// HAType is the ARPHRD_* type of the receiving device (SKF_AD_HATYPE).
	// Like IfIndex it needs a device, so see IfIndex.
	HAType uint16

	// RXHash is the receive hash (SKF_AD_RXHASH, skb->hash).
	RXHash uint32

	// CPU is the value SKF_AD_CPU yields (the processor id).
	CPU uint32

	// VLANTag is the TCI of a VLAN tag held in metadata (SKF_AD_VLAN_TAG):
	// priority, DEI and VLAN ID, as in skb->vlan_tci.
	VLANTag uint16

	// VLANPresent declares that a VLAN tag is held in metadata, outside the
	// packet bytes, as Linux does for hardware-accelerated or stripped
	// tags. SKF_AD_VLAN_TAG_PRESENT yields 1 if VLANPresent is set or if
	// VLANTag or VLANProto is non-zero, because the kernel tests
	// skb->vlan_all, the 32 bits of both fields together. Set VLANPresent
	// for a tag whose TCI is 0 and whose VLANProto is not provided.
	VLANPresent bool

	// VLANProto is the tag's TPID, normally 0x8100 or 0x88a8, in host byte
	// order (SKF_AD_VLAN_TPID).
	VLANProto uint16

	// PayloadOffset is the value of SKF_AD_PAY_OFFSET. The kernel computes
	// it with the flow dissector (skb_get_poff): the offset of the first
	// byte after the transport header. If PayloadOffset is non-zero it is
	// used as given. If it is zero, the offset is computed from the packet
	// bytes with a small dissector.
	//
	// The dissector walks Ethernet (and in-band 802.1Q/802.1ad tags, which
	// are skipped unless a tag is held in metadata), IPv4 and IPv6 with
	// hop-by-hop, routing, destination-options and fragment extension
	// headers, and then adds the header size of TCP (data offset), UDP,
	// UDPLite, ICMP, ICMPv6, IGMP, DCCP or SCTP. Non-first fragments get
	// the offset of the fragment payload. It yields 0 if the headers are
	// truncated, as the kernel does when dissection fails. It does not
	// parse tunnels, MPLS, PPPoE or other encapsulations that the kernel
	// dissects, for which it yields 0 where the kernel yields an offset.
	// When HasNetworkOffset is set it starts at NetworkOffset with Protocol,
	// otherwise at an Ethernet header at the start of the packet. As in the
	// kernel, the result is not clamped to the packet length.
	PayloadOffset uint32

	// NetworkOffset is the index of the network header in the packet bytes,
	// the target of the SKF_NET_OFF negative offsets. It is honoured only
	// if HasNetworkOffset is set, because zero is a valid offset (raw IP
	// captures); otherwise SKF_NET_OFF loads fail like in a kernel skb
	// without a network header. SKF_LL_OFF loads are relative to the
	// start of the packet and need no metadata.
	NetworkOffset int

	// HasNetworkOffset says that NetworkOffset is set.
	HasNetworkOffset bool

	// Rand supplies SKF_AD_RANDOM. If nil, [math/rand/v2.Uint32] is used.
	Rand func() uint32
}

// ancillary executes the ancillary load number ad (SKF_AD_*) with the
// accumulator a and index x. It returns the new accumulator. exit means the
// program ends immediately with that value.
func ancillary(ad uint32, pkt []byte, md *Metadata, a, x uint32) (res uint32, exit bool) {
	switch ad {
	case skfAdProtocol:
		return uint32(md.Protocol), false
	case skfAdPkttype:
		return uint32(md.PktType & 7), false
	case skfAdIfindex:
		if md.IfIndex == 0 {
			return a, true
		}
		return md.IfIndex, false
	case skfAdNlattr:
		return nlattr(pkt, a, x, false), false
	case skfAdNlattrNest:
		return nlattr(pkt, a, x, true), false
	case skfAdMark:
		return md.Mark, false
	case skfAdQueue:
		return uint32(md.Queue), false
	case skfAdHatype:
		if md.IfIndex == 0 {
			return a, true
		}
		return uint32(md.HAType), false
	case skfAdRxhash:
		return md.RXHash, false
	case skfAdCPU:
		return md.CPU, false
	case skfAdAluXorX:
		return a ^ x, false
	case skfAdVlanTag:
		return uint32(md.VLANTag), false
	case skfAdVlanTagPresent:
		if md.VLANPresent || md.VLANTag != 0 || md.VLANProto != 0 {
			return 1, false
		}
		return 0, false
	case skfAdPayOffset:
		if md.PayloadOffset != 0 {
			return md.PayloadOffset, false
		}
		return payloadOffset(pkt, md), false
	case skfAdRandom:
		if md.Rand != nil {
			return md.Rand(), false
		}
		return rand.Uint32(), false
	case skfAdVlanTPID:
		return uint32(md.VLANProto), false
	}
	return 0, false // unreachable: Validate admits only the cases above
}

// SKF_AD_* numbers, as in <linux/filter.h>.
const (
	skfAdProtocol       = 0
	skfAdPkttype        = 4
	skfAdIfindex        = 8
	skfAdNlattr         = 12
	skfAdNlattrNest     = 16
	skfAdMark           = 20
	skfAdQueue          = 24
	skfAdHatype         = 28
	skfAdRxhash         = 32
	skfAdCPU            = 36
	skfAdAluXorX        = 40
	skfAdVlanTag        = 44
	skfAdVlanTagPresent = 48
	skfAdPayOffset      = 52
	skfAdRandom         = 56
	skfAdVlanTPID       = 60
)

// nlHdrLen is NLA_HDRLEN, the size of struct nlattr.
const nlHdrLen = 4

// nlattr implements __skb_get_nlattr and __skb_get_nlattr_nest in
// net/core/filter.c: it searches the netlink attribute stream that starts at
// pkt[a:] for attribute type x and returns its offset, or 0. With nest, the
// attribute at a is a container whose payload is searched instead. Attribute
// headers are in host byte order, as in the kernel.
func nlattr(pkt []byte, a, x uint32, nest bool) uint32 {
	n := uint64(len(pkt))
	if n < nlHdrLen || uint64(a) > n-nlHdrLen {
		return 0
	}
	start, end := int(a), len(pkt)
	if nest {
		nlLen := int(binary.NativeEndian.Uint16(pkt[start:]))
		if !nlaOK(nlLen, end-start) { // nla_ok(nla, skb->len - a)
			return 0
		}
		// nla_find_nested: nla_find(nla_data(nla), nla_len(nla), x)
		start, end = start+nlHdrLen, start+nlLen
	}
	return nlaFind(pkt, start, end, x)
}

// nlaOK is nla_ok for an attribute with length field nlLen in a stream with
// rem bytes left.
func nlaOK(nlLen, rem int) bool {
	return rem >= nlHdrLen && nlLen >= nlHdrLen && nlLen <= rem
}

// nlaFind is nla_find over pkt[start:end]: the offset of the first attribute
// whose type, without the NLA_F_NESTED and NLA_F_NET_BYTEORDER flags, is
// typ, or 0 if there is none or the stream is malformed.
func nlaFind(pkt []byte, start, end int, typ uint32) uint32 {
	for off := start; end-off >= nlHdrLen; {
		nlLen := int(binary.NativeEndian.Uint16(pkt[off:]))
		if !nlaOK(nlLen, end-off) {
			return 0
		}
		if uint32(binary.NativeEndian.Uint16(pkt[off+2:])&^(1<<15|1<<14)) == typ {
			return uint32(off)
		}
		off += (nlLen + 3) &^ 3 // NLA_ALIGN; end-off may go negative, ending the loop
	}
	return 0
}

// payloadOffset is a small version of skb_get_poff: the dissector of
// Metadata.PayloadOffset.
func payloadOffset(pkt []byte, md *Metadata) uint32 {
	nh := 14
	proto := uint16(0)
	if md.HasNetworkOffset {
		nh, proto = md.NetworkOffset, md.Protocol
		if nh < 0 {
			return 0
		}
	} else {
		if len(pkt) < 14 {
			return 0
		}
		proto = binary.BigEndian.Uint16(pkt[12:])
	}
	// A header that starts outside the packet is truncated, and a huge
	// NetworkOffset must not overflow the bounds arithmetic below.
	if nh > len(pkt) {
		return 0
	}
	// In-band VLAN tags are part of the data unless metadata carries one.
	tagInBand := !md.VLANPresent && md.VLANTag == 0 && md.VLANProto == 0
	for i := 0; i < 15 && tagInBand && (proto == 0x8100 || proto == 0x88a8); i++ {
		if nh+4 > len(pkt) {
			return 0
		}
		proto = binary.BigEndian.Uint16(pkt[nh+2:])
		nh += 4
	}
	var ipProto byte
	var frag, firstFrag bool
	switch proto {
	case 0x0800:
		if nh+20 > len(pkt) {
			return 0
		}
		ihl := int(pkt[nh] & 0xf)
		if ihl < 5 {
			return 0
		}
		ipProto = pkt[nh+9]
		fo := binary.BigEndian.Uint16(pkt[nh+6:])
		if fo&(0x2000|0x1fff) != 0 { // ip_is_fragment
			frag, firstFrag = true, fo&0x1fff == 0
		}
		nh += ihl * 4
	case 0x86dd:
		if nh+40 > len(pkt) {
			return 0
		}
		ipProto = pkt[nh+6]
		nh += 40
	ext:
		for i := 0; i < 15; i++ {
			switch ipProto {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if nh+2 > len(pkt) {
					return 0
				}
				next := pkt[nh]
				nh += (int(pkt[nh+1]) + 1) * 8
				ipProto = next
			case 44: // fragment
				if nh+8 > len(pkt) {
					return 0
				}
				fo := binary.BigEndian.Uint16(pkt[nh+2:])
				frag, firstFrag = true, fo&0xfff8 == 0
				ipProto = pkt[nh]
				nh += 8
				if !firstFrag {
					return uint32(nh)
				}
			default:
				break ext
			}
		}
	default:
		return 0
	}
	if frag && !firstFrag {
		return uint32(nh)
	}
	// __skb_get_poff
	switch ipProto {
	case 6: // TCP
		if nh+13 > len(pkt) {
			return uint32(nh)
		}
		return uint32(nh + max(20, int(pkt[nh+12]&0xf0)>>2))
	case 17, 136, 1, 58, 2: // UDP, UDPLite, ICMP, ICMPv6, IGMP: 8 bytes
		return uint32(nh + 8)
	case 33: // DCCP
		return uint32(nh + 12)
	case 132: // SCTP
		return uint32(nh + 12)
	}
	return uint32(nh)
}

// WithMetadata sets the default [Metadata] of a VM, which [VM.Run] and
// [VM.RunPacket] use, and [VM.RunMeta] with a nil Metadata. The value is
// copied, so later changes to md do not affect the VM; its Rand function,
// if any, is called concurrently if the VM is.
func WithMetadata(md *Metadata) Option {
	return func(c *config) {
		if md != nil {
			c.meta = *md
		}
	}
}
