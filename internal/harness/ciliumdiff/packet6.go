package ciliumdiff

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// Protocol and extension header numbers of the IPv6 next header field.
const (
	ipv6HopByHop  = 0
	ipv6DestOpts  = 60
	ipv6TCP       = 6
	ipv6ICMPv6    = 58 // IPPROTO_ICMPV6 of the uapi
	etherTypeIPv6 = 0x86dd
)

// ICMPv6 message types that the IPv6 plan sends.
const (
	icmp6EchoRequest       = 128
	icmp6NeighborSolicit   = 135
	icmp6NeighborAdvert    = 136
	icmp6OptSourceLinkAddr = 1
)

// ExtHdr is an IPv6 extension header of the hop-by-hop or the destination
// options kind: Kind is its own protocol number (0 or 60) and Options is the
// option area after the two-byte header. The builder pads the area with a
// PadN option to a multiple of eight bytes in all, so that the header's
// length field is valid, and sets the next header field of the chain.
type ExtHdr struct {
	Kind    byte
	Options []byte
}

// bytes returns the header with next as its next header field. The header is
// 2 + len(Options) bytes, then PadN (option type 1, length n, n zero bytes)
// or Pad1 (one zero byte) up to a multiple of eight.
func (e ExtHdr) bytes(next byte) []byte {
	b := append([]byte{next, 0}, e.Options...)
	switch pad := (8 - len(b)%8) % 8; pad {
	case 0:
	case 1:
		b = append(b, 0)
	default:
		b = append(b, 1, byte(pad-2))
		b = append(b, make([]byte, pad-2)...)
	}
	b[1] = byte(len(b)/8 - 1)
	return b
}

// ipv6Frame builds an Ethernet frame around an IPv6 packet: the headers, the
// extension headers in order, then the upper-layer message. csum is the
// offset of the message's checksum field; it is filled in with the sum over
// the pseudo-header of RFC 8200 section 8.1 for the upper-layer protocol.
func ipv6Frame(srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, hop byte, ext []ExtHdr, proto byte, msg []byte, csum int) []byte {
	var chain []byte
	for i, e := range ext {
		next := proto
		if i+1 < len(ext) {
			next = ext[i+1].Kind
		}
		chain = append(chain, e.bytes(next)...)
	}
	first := proto
	if len(ext) > 0 {
		first = ext[0].Kind
	}
	b := make([]byte, 14+40, 14+40+len(chain)+len(msg))
	copy(b[0:], dstMAC)
	copy(b[6:], srcMAC)
	binary.BigEndian.PutUint16(b[12:], etherTypeIPv6)
	ip := b[14:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(chain)+len(msg)))
	ip[6] = first
	ip[7] = hop
	if ip[7] == 0 {
		ip[7] = 64
	}
	s, d := src.As16(), dst.As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	b = append(b, chain...)
	off := len(b)
	b = append(b, msg...)
	m := b[off:]
	acc := sum(s[:], 0)
	acc = sum(d[:], acc)
	acc += uint32(len(m)) + uint32(proto)
	binary.BigEndian.PutUint16(m[csum:], 0)
	binary.BigEndian.PutUint16(m[csum:], ^fold(sum(m, acc)))
	return b
}

// TCPv6 describes an IPv6 TCP segment without payload, with the extension
// headers that stand between the IPv6 header and the segment.
type TCPv6 struct {
	SrcMAC, DstMAC net.HardwareAddr
	Src, Dst       netip.Addr
	SrcPort        uint16
	DstPort        uint16
	Flags          byte
	Seq, Ack       uint32
	HopLimit       byte
	Ext            []ExtHdr
}

// Frame returns the Ethernet frame: 14 bytes of Ethernet, 40 of IPv6, the
// extension headers and 20 of TCP, with the checksum over the IPv6
// pseudo-header.
func (p TCPv6) Frame() []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], p.SrcPort)
	binary.BigEndian.PutUint16(tcp[2:], p.DstPort)
	binary.BigEndian.PutUint32(tcp[4:], p.Seq)
	binary.BigEndian.PutUint32(tcp[8:], p.Ack)
	tcp[12] = 5 << 4
	tcp[13] = p.Flags
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	return ipv6Frame(p.SrcMAC, p.DstMAC, p.Src, p.Dst, p.HopLimit, p.Ext, ipv6TCP, tcp, 16)
}

// ICMPv6 describes an ICMPv6 message. Body follows the four bytes of type,
// code and checksum: for an echo request the identifier, the sequence number
// and the data; for a neighbour solicitation the reserved word, the target
// and the options.
type ICMPv6 struct {
	SrcMAC, DstMAC net.HardwareAddr
	Src, Dst       netip.Addr
	Type, Code     byte
	Body           []byte
	HopLimit       byte
}

// Frame returns the Ethernet frame with the checksum over the IPv6
// pseudo-header.
func (p ICMPv6) Frame() []byte {
	msg := append([]byte{p.Type, p.Code, 0, 0}, p.Body...)
	return ipv6Frame(p.SrcMAC, p.DstMAC, p.Src, p.Dst, p.HopLimit, nil, ipv6ICMPv6, msg, 2)
}

// EchoRequestV6 returns an ICMPv6 echo request with an identifier, a
// sequence number and eight bytes of data.
func EchoRequestV6(srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, id, seq uint16) ICMPv6 {
	body := make([]byte, 4+8)
	binary.BigEndian.PutUint16(body[0:], id)
	binary.BigEndian.PutUint16(body[2:], seq)
	copy(body[4:], "abcdefgh")
	return ICMPv6{SrcMAC: srcMAC, DstMAC: dstMAC, Src: src, Dst: dst, Type: icmp6EchoRequest, Body: body}
}

// NeighborSolicitation returns the ICMPv6 neighbour solicitation that src
// sends for target, with its link-layer address as the source option. It goes
// to the solicited-node multicast address of the target, from the multicast
// MAC address of that group, with the hop limit 255 that the protocol
// requires.
func NeighborSolicitation(srcMAC net.HardwareAddr, src, target netip.Addr) ICMPv6 {
	t := target.As16()
	group := netip.AddrFrom16([16]byte{0xff, 0x02, 11: 1, 0xff, t[13], t[14], t[15]})
	g := group.As16()
	body := make([]byte, 4, 4+16+8)
	body = append(body, t[:]...)
	body = append(body, icmp6OptSourceLinkAddr, 1)
	body = append(body, srcMAC...)
	return ICMPv6{
		SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x33, 0x33, g[12], g[13], g[14], g[15]},
		Src: src, Dst: group, Type: icmp6NeighborSolicit, Body: body, HopLimit: 255,
	}
}
