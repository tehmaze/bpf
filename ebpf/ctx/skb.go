package ctx

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const ethHeader = 14

// Values of __sk_buff.pkt_type that the Ethernet receive path assigns.
const (
	pktHost      = 0
	pktMulticast = 2
	pktOtherHost = 3
)

// Address families of __sk_buff.family.
const (
	afINET  = 2
	afINET6 = 10
)

// SKB is the context of the program types that see a socket buffer, struct
// __sk_buff: socket filters, tc classifiers and actions, cgroup skb
// programs and the others that share it. Which fields can be read and
// written depends on the program type, see [Lookup].
//
// The packet is an Ethernet frame. As in the kernel's BPF_PROG_TEST_RUN,
// the data of tc programs starts at the Ethernet header, and the data of
// socket filters and cgroup skb programs starts after it, at the network
// header, with the Ethernet header in front of it where only the legacy
// loads with SKF_LL_OFF reach it.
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

	// Kernel is the release whose helpers the context models; zero is the
	// newest. See [Versioned].
	Kernel bpf.KernelVersion

	// Sk is the socket of the packet, skb->sk: what bpf_get_socket_cookie
	// reads. nil means the packet has none. The sk field of __sk_buff
	// stays NULL for programs.
	Sk *Socket

	// Csum is skb->csum and CsumComplete says whether skb->ip_summed is
	// CHECKSUM_COMPLETE, the one state in which bpf_csum_update works. A
	// new context has neither, like the kernel's test run.
	Csum         uint32
	CsumComplete bool

	// Tunnel is the tunnel metadata of the packet, what bpf_skb_get_tunnel_key
	// reads and bpf_skb_set_tunnel_key replaces. nil means the packet has
	// none, as in the kernel's test run.
	Tunnel *TunnelKey

	// Encapsulation is skb->encapsulation: the packet has been through
	// bpf_skb_adjust_room with an encapsulation flag, and a second such
	// call fails with -EALREADY. A new context does not have it.
	Encapsulation bool

	// Redirect is the target of the last bpf_redirect call of the run, nil
	// when the program made none. The helper does not move the packet; the
	// host reads the target after the run.
	Redirect *Redirect

	// AtIngress is skb->tc_at_ingress: the program runs on a tc ingress
	// hook, where bpf_sk_assign works. A new context does not have it.
	AtIngress bool

	// Assigned is the socket that bpf_sk_assign gave the packet, nil when
	// it made no assignment. The host delivers the packet to it. A
	// successful assignment also sets Sk, which bpf_get_socket_cookie
	// reads.
	Assigned *Socket

	typ  progs.Type
	buf  []byte
	data int
	net  int
}

// NewSKB returns the context of a program of type t for a copy of pkt, an
// Ethernet frame. Protocol is set from the EtherType, as the kernel's
// BPF_PROG_TEST_RUN sets it: the 16 bits as they are in the frame, so that a
// little-endian program compares it with bpf_htons(ETH_P_IP). PktType
// follows the destination address as eth_type_trans classifies it for the
// loopback device (multicast and broadcast frames, the device's own
// all-zero address or another host), Ifindex is that of the loopback device,
// 1, and Family follows the protocol for IPv4 and IPv6. WireLen is 0 as in
// the test run. A frame shorter than an Ethernet header has no protocol.
func NewSKB(t progs.Type, pkt []byte) *SKB {
	s := &SKB{typ: t, buf: append([]byte(nil), pkt...), Ifindex: 1}
	s.net = min(ethHeader, len(s.buf))
	if t == progs.TypeSchedCLS || t == progs.TypeSchedACT {
		s.data = 0
	} else {
		s.data = s.net
	}
	if len(s.buf) >= ethHeader {
		s.Protocol = uint32(binary.LittleEndian.Uint16(s.buf[12:]))
		dst := s.buf[:6]
		// The loopback device has no broadcast address set, so a broadcast
		// frame counts as multicast (the oracle saw 2 on every kernel).
		switch {
		case dst[0]&1 != 0:
			s.PktType = pktMulticast
		case isZero(dst):
			s.PktType = pktHost
		default:
			s.PktType = pktOtherHost
		}
		switch binary.BigEndian.Uint16(s.buf[12:]) {
		case 0x0800:
			s.Family = afINET
		case 0x86dd:
			s.Family = afINET6
		}
	}
	return s
}

// PushHead makes room for n bytes in front of the data, as bpf_skb_change_head
// does: n zero bytes, which become the start of the data and the new link
// layer header, and the network header keeps its place relative to the
// payload. It does not check the size.
func (s *SKB) PushHead(n int) {
	grown := make([]byte, 0, len(s.buf)+n)
	grown = append(grown, s.buf[:s.data]...)
	grown = append(grown, make([]byte, n)...)
	s.buf = append(grown, s.buf[s.data:]...)
	s.net += n
}

// InsertRoom makes room for n zero bytes at off, an index in [SKB.Packet]
// (so 14 for the first byte after the Ethernet header of a tc program), as
// bpf_skb_adjust_room and bpf_skb_change_proto do: the bytes in front of off
// stay where they are relative to the start of the data and the rest moves
// back. It does not check the size. An off below 0 counts as 0 and one past
// the end of the packet puts the n zero bytes at the end, so that the packet
// is always n bytes longer; a negative n does nothing.
func (s *SKB) InsertRoom(off, n int) {
	if n <= 0 {
		return
	}
	off = max(0, min(off, len(s.buf)))
	grown := make([]byte, 0, len(s.buf)+n)
	grown = append(grown, s.buf[:off]...)
	grown = append(grown, make([]byte, n)...)
	s.buf = append(grown, s.buf[off:]...)
}

// RemoveRoom cuts the n bytes at off, an index in [SKB.Packet]: the bytes in
// front of off stay and the rest moves forward. It does not check the size. A
// range that passes either end of the packet is cut to the packet, and an n
// of 0 or less does nothing.
func (s *SKB) RemoveRoom(off, n int) {
	if n <= 0 {
		return
	}
	off = max(0, min(off, len(s.buf)))
	n = min(n, len(s.buf)-off)
	s.buf = append(s.buf[:off:off], s.buf[off+n:]...)
}

// ResizeTail makes the data n bytes long, as bpf_skb_change_tail does: the
// packet is cut at n, or grown with zero bytes. It does not check the size.
func (s *SKB) ResizeTail(n int) {
	end := s.data + n
	if end <= len(s.buf) {
		s.buf = s.buf[:end]
		return
	}
	s.buf = append(s.buf, make([]byte, end-len(s.buf))...)
}

// RedirectKind says which helper recorded a [Redirect].
type RedirectKind uint8

// Kinds of redirect. The zero value is bpf_redirect.
const (
	// RedirectDevice is bpf_redirect: the packet goes to the device, and
	// the program has set its link layer header.
	RedirectDevice RedirectKind = iota

	// RedirectNeigh is bpf_redirect_neigh: the packet goes to the device
	// after the kernel has filled in the link layer header from the
	// neighbour table, for the next hop in [Redirect.Nexthop] or, without
	// one, the route of the packet.
	RedirectNeigh

	// RedirectPeer is bpf_redirect_peer: the packet goes to the ingress
	// path of the peer of the device, a veth, skipping the backlog queue.
	RedirectPeer
)

// Redirect is the target a bpf_redirect, bpf_redirect_neigh or
// bpf_redirect_peer call recorded.
type Redirect struct {
	// Ifindex is the interface to send the packet to.
	Ifindex uint32

	// Flags are the flags of the call; BPF_F_INGRESS (1) sends the packet
	// to the ingress path of the interface instead of its egress. The other
	// two helpers accept none.
	Flags uint64

	// Kind is the helper that made the redirect.
	Kind RedirectKind

	// NexthopFamily is the nh_family of the struct bpf_redir_neigh that a
	// bpf_redirect_neigh call passed, 0 when it passed none. Nexthop is
	// its address, valid when the family is AF_INET (2) or AF_INET6 (10).
	NexthopFamily uint32
	Nexthop       netip.Addr
}

// TunnelKey is the tunnel metadata of a packet, struct ip_tunnel_info as the
// tunnel key helpers see it. Src and Dst are the outer addresses as four
// words each, every word the host-order number of a network-order word, as
// the program sees them in struct bpf_tunnel_key: an IPv4 address is Src[0].
// bpf_skb_set_tunnel_key stores the key's remote address as Dst and its local
// address as Src, and bpf_skb_get_tunnel_key returns Src as the remote
// address, as the kernel does, so a set followed by a get swaps them.
type TunnelKey struct {
	// ID is the tunnel id, the VNI of a VXLAN tunnel.
	ID uint32

	// IPv6 says that the outer addresses are IPv6.
	IPv6 bool

	// Src and Dst are the outer addresses.
	Src, Dst [4]uint32

	// TOS and TTL are the outer type of service and time to live.
	TOS, TTL uint8

	// Label is the IPv6 flow label, 20 bits.
	Label uint32

	// Flags are the flags the key was set with.
	Flags uint64

	// Opts are the tunnel options, the Geneve or VXLAN-GBP option bytes
	// that bpf_skb_set_tunnel_opt stores and bpf_skb_get_tunnel_opt reads,
	// a multiple of four bytes; empty means the metadata has none. A host
	// sets them on a received packet's metadata and reads the ones a
	// program set.
	Opts []byte

	// Received says that the host gave the packet this metadata, as the
	// tunnel device does on a received packet, rather than the program
	// making it with bpf_skb_set_tunnel_key. The kernel keeps the program's
	// metadata in a per-CPU object that bpf_skb_set_tunnel_opt alone may
	// change, so on Received metadata that helper fails with -EINVAL, as it
	// does on a packet without metadata; bpf_skb_get_tunnel_opt reads both.
	Received bool
}

// TunnelFlags returns the tunnel flags of the key as the kernel keeps them
// (TUNNEL_CSUM, TUNNEL_KEY and the others) and bpf_skb_get_tunnel_key returns
// them with BPF_F_TUNINFO_FLAGS: a set key has the checksum, key and no-cache
// bits, less the ones that BPF_F_ZERO_CSUM_TX and BPF_F_NO_TUNNEL_KEY remove,
// plus those of BPF_F_DONT_FRAGMENT and BPF_F_SEQ_NUMBER.
func (t *TunnelKey) TunnelFlags() uint16 {
	f := uint16(0x0001 | 0x0004 | 0x2000)
	if t.Flags&(1<<1) != 0 {
		f &^= 0x0001
	}
	if t.Flags&(1<<2) != 0 {
		f |= 0x0100
	}
	if t.Flags&(1<<3) != 0 {
		f |= 0x0008
	}
	if t.Flags&(1<<4) != 0 {
		f &^= 0x0004
	}
	return f
}

func isZero(mac []byte) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}

// KernelVersion returns the release that the context models.
func (s *SKB) KernelVersion() bpf.KernelVersion { return s.Kernel }

// Data returns the packet from data to data_end. It aliases the context's
// buffer.
func (s *SKB) Data() []byte { return s.buf[s.data:] }

// Offsets returns the indexes in [SKB.Packet] where the legacy packet loads
// start: data, the link layer header (SKF_LL_OFF) and the network header
// (SKF_NET_OFF).
func (s *SKB) Offsets() (data, link, network int) { return s.data, 0, s.net }

// Layout returns the layout of __sk_buff for the program type.
func (s *SKB) Layout() *Layout {
	l, _ := Lookup(s.typ, 0)
	return l
}

// Packet returns the frame and whether the program may write it: only tc
// programs write the packet directly.
func (s *SKB) Packet() ([]byte, bool) {
	return s.buf, s.typ == progs.TypeSchedCLS || s.typ == progs.TypeSchedACT
}

// word returns the 32-bit word of the struct at off, a multiple of 4.
func (s *SKB) word(off uint32) uint32 {
	switch {
	case off == skbLen:
		return uint32(len(s.buf) - s.data)
	case off == skbPktType:
		return s.PktType
	case off == skbMark:
		return s.Mark
	case off == skbQueueMapping:
		return s.QueueMapping
	case off == skbProtocol:
		return s.Protocol
	case off == skbVlanPresent:
		return s.VlanPresent
	case off == skbVlanTCI:
		return s.VlanTCI
	case off == skbVlanProto:
		return s.VlanProto
	case off == skbPriority:
		return s.Priority
	case off == skbIngressIfindex:
		return s.IngressIfindex
	case off == skbIfindex:
		return s.Ifindex
	case off == skbTCIndex:
		return s.TCIndex
	case off >= skbCB && off < skbHash:
		return s.CB[(off-skbCB)/4]
	case off == skbHash:
		return s.Hash
	case off == skbTCClassid:
		return s.TCClassid
	case off == skbData:
		return uint32(s.data)
	case off == skbDataEnd:
		return uint32(len(s.buf))
	case off == skbNapiID:
		return s.NapiID
	case off == skbFamily:
		// The test run of releases before 5.10 leaves the family of the
		// fake socket unset (the oracle saw 0 on 5.4 and 2 on 5.10).
		if !s.Kernel.IsZero() && s.Kernel.Compare(bpf.KernelVersion{Major: 5, Minor: 10}) < 0 {
			return 0
		}
		return s.Family
	case off == skbRemoteIP4:
		return s.RemoteIP4
	case off == skbLocalIP4:
		return s.LocalIP4
	case off >= skbRemoteIP6 && off < skbLocalIP6:
		return s.RemoteIP6[(off-skbRemoteIP6)/4]
	case off >= skbLocalIP6 && off < skbRemotePort:
		return s.LocalIP6[(off-skbLocalIP6)/4]
	case off == skbRemotePort:
		return s.RemotePort
	case off == skbLocalPort:
		return s.LocalPort
	case off == skbDataMeta:
		return uint32(s.data)
	case off == skbTstamp:
		return uint32(s.Tstamp)
	case off == skbTstamp+4:
		return uint32(s.Tstamp >> 32)
	case off == skbWireLen:
		return s.WireLen
	case off == skbGSOSegs:
		return s.GSOSegs
	case off == skbGSOSize:
		return s.GSOSize
	}
	return 0
}

// setWord stores the 32-bit word of the struct at off, a multiple of 4.
// Words that no program type may write are ignored.
func (s *SKB) setWord(off, v uint32) {
	switch {
	case off == skbMark:
		s.Mark = v
	case off == skbQueueMapping:
		s.QueueMapping = v
	case off == skbPriority:
		s.Priority = v
	case off == skbTCIndex:
		s.TCIndex = v
	case off >= skbCB && off < skbHash:
		s.CB[(off-skbCB)/4] = v
	case off == skbTCClassid:
		s.TCClassid = v
	case off == skbTstamp:
		s.Tstamp = s.Tstamp&^0xffffffff | uint64(v)
	case off == skbTstamp+4:
		s.Tstamp = s.Tstamp&0xffffffff | uint64(v)<<32
	}
}

// Load returns the value of a load of size bytes at off, the little-endian
// bytes of the struct. The packet pointers are offsets into the buffer that
// [SKB.Packet] returns, and sk is always NULL: there is no socket model.
func (s *SKB) Load(off, size uint32) (Value, error) {
	switch off {
	case skbData:
		return Value{Kind: KindPacket, V: uint64(s.data)}, nil
	case skbDataEnd:
		return Value{Kind: KindPacketEnd, V: uint64(len(s.buf))}, nil
	case skbDataMeta:
		return Value{Kind: KindPacketMeta, V: uint64(s.data)}, nil
	case skbSk:
		return Value{Kind: KindSocketOrNull}, nil
	case skbHwtstamp:
		return Value{}, nil
	case skbTstampType:
		return Value{}, nil
	}
	if off >= skbSize || off+size > skbSize {
		return Value{}, fmt.Errorf("%w: __sk_buff load of %d bytes at %d", ErrAccess, size, off)
	}
	var v uint64
	switch size {
	case 8:
		v = uint64(s.word(off)) | uint64(s.word(off+4))<<32
	default:
		w := uint64(s.word(off &^ 3))
		shift := 8 * (off & 3)
		v = w >> shift & (1<<(8*size) - 1)
	}
	return Value{V: v}, nil
}

// Store writes the low size bytes of v at off.
func (s *SKB) Store(off, size uint32, v uint64) error {
	if off >= skbSize || off+size > skbSize {
		return fmt.Errorf("%w: __sk_buff store of %d bytes at %d", ErrAccess, size, off)
	}
	switch size {
	case 8:
		s.setWord(off, uint32(v))
		s.setWord(off+4, uint32(v>>32))
	case 4:
		s.setWord(off, uint32(v))
	default:
		shift := 8 * (off & 3)
		mask := uint32(1<<(8*size)-1) << shift
		w := s.word(off &^ 3)
		s.setWord(off&^3, w&^mask|uint32(v)<<shift&mask)
	}
	return nil
}
