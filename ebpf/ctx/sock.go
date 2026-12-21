package ctx

import (
	"encoding/binary"
	"net/netip"
	"sync"
)

// Address families and protocols of [Socket].
const (
	// AFInet and AFInet6 are the values of AF_INET and AF_INET6.
	AFInet  uint32 = 2
	AFInet6 uint32 = 10

	// SockStream and SockDgram are SOCK_STREAM and SOCK_DGRAM.
	SockStream uint32 = 1
	SockDgram  uint32 = 2

	// ProtoTCP and ProtoUDP are IPPROTO_TCP and IPPROTO_UDP.
	ProtoTCP uint32 = 6
	ProtoUDP uint32 = 17
)

// TCP states, the values of bpf_sock.state. UDP sockets use TCPClose when
// they are not connected and TCPEstablished when they are.
const (
	TCPEstablished uint32 = 1
	TCPSynSent     uint32 = 2
	TCPSynRecv     uint32 = 3
	TCPFinWait1    uint32 = 4
	TCPFinWait2    uint32 = 5
	TCPTimeWait    uint32 = 6
	TCPClose       uint32 = 7
	TCPCloseWait   uint32 = 8
	TCPLastAck     uint32 = 9
	TCPListen      uint32 = 10
	TCPClosing     uint32 = 11

	// TCPNewSynRecv is the state of a request socket: a connection whose
	// handshake is not finished. The kernel does not hand it out as a full
	// socket.
	TCPNewSynRecv uint32 = 12
)

// Sizes of the images that [Socket.SockImage] and [Socket.TCPSockImage]
// return.
const (
	// SockImageSize is sizeof(struct bpf_sock).
	SockImageSize = 80

	// TCPSockImageSize is sizeof(struct bpf_tcp_sock).
	TCPSockImageSize = 112
)

// TCPInfo holds the fields of struct bpf_tcp_sock that a program reads
// through the pointer of bpf_tcp_sock. The names are the uapi names in
// Go style.
type TCPInfo struct {
	SndCwnd, SrttUs, RttMin, SndSsthresh, RcvNxt, SndNxt, SndUna uint32
	MssCache, EcnFlags, RateDelivered, RateIntervalUs            uint32
	PacketsOut, RetransOut, TotalRetrans, SegsIn, DataSegsIn     uint32
	SegsOut, DataSegsOut, LostOut, SackedOut                     uint32
	BytesReceived, BytesAcked                                    uint64
	DsackDups, Delivered, DeliveredCE, IcskRetransmits           uint32
}

// Socket is a socket that the socket helpers (bpf_sk_lookup_tcp and its
// relatives) can find in [Env.Sockets]. It describes one struct sock of the
// modelled machine: what a program reads as struct bpf_sock and, for TCP
// sockets, as struct bpf_tcp_sock.
//
// A Socket must not be changed after the first run that uses it: the images
// that the programs read are built once.
type Socket struct {
	// Family is AFInet or AFInet6, Type SockStream or SockDgram and
	// Protocol ProtoTCP or ProtoUDP.
	Family, Type, Protocol uint32

	// LocalIP and LocalPort are the bound address and port, RemoteIP and
	// RemotePort those of the peer; ports are in host byte order. A
	// listener or an unconnected UDP socket has no peer: leave RemoteIP
	// invalid and RemotePort zero. An invalid or unspecified LocalIP is
	// the wildcard address.
	LocalIP, RemoteIP     netip.Addr
	LocalPort, RemotePort uint16

	// State is a TCP state number: TCPListen for a listener, TCPEstablished
	// for a connection, TCPNewSynRecv for a request socket, TCPTimeWait
	// for a time-wait socket. For UDP see the constants.
	State uint32

	// V6Only is IPV6_V6ONLY of an AF_INET6 socket. Without it, a socket
	// bound to the wildcard or to a v4-mapped address also receives IPv4
	// traffic and is found by an IPv4 tuple.
	V6Only bool

	// BoundDev is bound_dev_if, Mark and Priority the socket's mark and
	// priority, and RxQueueMapping rx_queue_mapping (-1 when no queue was
	// recorded).
	BoundDev, Mark, Priority uint32
	RxQueueMapping           int32

	// NetNS is the ID that the program's network namespace has for the
	// socket's namespace. Zero is the program's own namespace; a lookup
	// that passes the ID N above zero as netns finds the sockets with
	// NetNS N.
	NetNS uint32

	// Addr is the address of the struct sock in [Env.Kernel], which
	// bpf_skc_to_tcp_sock returns for a TCP socket and
	// bpf_skc_to_tcp_request_sock for a request socket. Zero means the
	// helpers return NULL.
	Addr uint64

	// Cookie is what bpf_get_socket_cookie returns for the socket: the
	// kernel generates it when it is first asked for, so a model names
	// the value its program should see. Zero is a valid value for the
	// model, though a kernel never hands it out.
	Cookie uint64

	// TCP are the counters of a TCP socket.
	TCP TCPInfo

	mu        sync.Mutex
	destroyed bool
	sock      []byte
	tcp       []byte
	sockOnce  bool
}

// Destroy aborts the socket, as bpf_sock_destroy does: the owner sees
// ECONNABORTED on its next operation and a TCP peer gets a reset. It is the
// state change that the kfunc makes, and may be called by the host as well.
// It is safe for concurrent use; the socket's images do not change.
func (s *Socket) Destroy() {
	s.mu.Lock()
	s.destroyed = true
	s.mu.Unlock()
}

// Destroyed reports whether [Socket.Destroy] was called, which a host reads
// after a run to learn which sockets a program aborted.
func (s *Socket) Destroyed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.destroyed
}

// SockImage returns the socket as struct bpf_sock, 80 bytes, as a program
// reads it with plain loads: the addresses and the destination port in
// network byte order (src_port is in host order, dst_port a 16-bit field
// followed by 2 bytes of padding), the other fields in host order. The
// image is built once; callers must not modify it.
//
// Known divergence: when a socket has no receive queue mapping, the
// kernel's rewritten load of rx_queue_mapping yields -1 as a 64-bit value,
// so even a 4-byte load sets all 64 bits. A load from the image
// zero-extends and yields 0xffffffff. Programs that treat the field as the
// __s32 it is see the same value.
func (s *Socket) SockImage() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sockOnce {
		return s.sock
	}
	b := make([]byte, SockImageSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], s.BoundDev)
	le.PutUint32(b[4:], s.Family)
	le.PutUint32(b[8:], s.Type)
	le.PutUint32(b[12:], s.Protocol)
	le.PutUint32(b[16:], s.Mark)
	le.PutUint32(b[20:], s.Priority)
	// An IPv4 TCP socket with a peer (connected or accepted) shows both
	// addresses v4-mapped in the ip6 fields, as observed on kernels 6.19
	// to 7.3; listeners and UDP sockets show zero there.
	mapped := s.Family == AFInet && s.Protocol == ProtoTCP && s.RemoteIP.IsValid()
	putAddr(b[24:28], b[28:44], s.LocalIP, s.Family, mapped)
	le.PutUint32(b[44:], uint32(s.LocalPort))
	binary.BigEndian.PutUint16(b[48:], s.RemotePort)
	putAddr(b[52:56], b[56:72], s.RemoteIP, s.Family, mapped)
	le.PutUint32(b[72:], s.State)
	le.PutUint32(b[76:], uint32(s.RxQueueMapping))
	s.sock, s.sockOnce = b, true
	// The TCP image is built together, under the same lock.
	t := make([]byte, TCPSockImageSize)
	i := &s.TCP
	for off, v := range []uint32{
		i.SndCwnd, i.SrttUs, i.RttMin, i.SndSsthresh, i.RcvNxt, i.SndNxt, i.SndUna,
		i.MssCache, i.EcnFlags, i.RateDelivered, i.RateIntervalUs,
		i.PacketsOut, i.RetransOut, i.TotalRetrans, i.SegsIn, i.DataSegsIn,
		i.SegsOut, i.DataSegsOut, i.LostOut, i.SackedOut,
	} {
		le.PutUint32(t[off*4:], v)
	}
	le.PutUint64(t[80:], i.BytesReceived)
	le.PutUint64(t[88:], i.BytesAcked)
	le.PutUint32(t[96:], i.DsackDups)
	le.PutUint32(t[100:], i.Delivered)
	le.PutUint32(t[104:], i.DeliveredCE)
	le.PutUint32(t[108:], i.IcskRetransmits)
	s.tcp = t
	return b
}

// TCPSockImage returns the TCP counters as struct bpf_tcp_sock, 112 bytes,
// in host byte order. The image is built once; callers must not modify it.
func (s *Socket) TCPSockImage() []byte {
	s.SockImage()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcp
}

// putAddr writes an address as the kernel's sock fields hold it: the four
// bytes of an IPv4 address in ip4, the sixteen of an IPv6 address in ip6,
// each in network byte order. A socket of the other family has zero there;
// a v4-mapped address of an AF_INET6 socket fills ip4 too.
func putAddr(ip4, ip6 []byte, a netip.Addr, family uint32, mapped bool) {
	if !a.IsValid() {
		return
	}
	if mapped && a.Is4() {
		b := a.As4()
		copy(ip4, b[:])
		ip6[10], ip6[11] = 0xff, 0xff
		copy(ip6[12:], b[:])
		return
	}
	if a.Is4() || a.Is4In6() {
		b := a.Unmap().As4()
		copy(ip4, b[:])
		if a.Is4() {
			return
		}
	}
	if family == AFInet6 {
		b := a.As16()
		copy(ip6, b[:])
	}
}

// IsFull reports whether the socket is a full socket: not a request or a
// time-wait socket.
func (s *Socket) IsFull() bool {
	return s.State != TCPNewSynRecv && s.State != TCPTimeWait
}

// SocketTuple is the address pair of a lookup, struct bpf_sock_tuple: the
// source (the peer of the socket) and the destination (the socket's own
// address) of a packet. The ports are in host byte order.
type SocketTuple struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
}

// ParseSocketTuple decodes struct bpf_sock_tuple of the given size: 12 bytes
// for IPv4 (source address, destination address, source port, destination
// port) and 36 for IPv6. Any other size, or a buffer shorter than the size,
// reports false. The ports are converted to host order.
func ParseSocketTuple(b []byte) (SocketTuple, bool) {
	switch len(b) {
	case 12:
		return SocketTuple{
			Src:     netip.AddrFrom4([4]byte(b[0:4])),
			Dst:     netip.AddrFrom4([4]byte(b[4:8])),
			SrcPort: binary.BigEndian.Uint16(b[8:]),
			DstPort: binary.BigEndian.Uint16(b[10:]),
		}, true
	case 36:
		return SocketTuple{
			Src:     netip.AddrFrom16([16]byte(b[0:16])),
			Dst:     netip.AddrFrom16([16]byte(b[16:32])),
			SrcPort: binary.BigEndian.Uint16(b[32:]),
			DstPort: binary.BigEndian.Uint16(b[34:]),
		}, true
	}
	return SocketTuple{}, false
}

// FindSocket looks up the socket that the kernel's lookup finds for t in the
// network namespace with ID netns (zero for the program's own), among
// [Env.Sockets] of protocol proto (ProtoTCP or ProtoUDP). It returns nil
// when there is none.
//
// TCP finds an established, request or time-wait socket by its full address
// pair first, and a listener by its local port and address otherwise (an
// exact address beats the wildcard). UDP finds the socket bound to the
// destination port that matches best: a connected socket needs the source
// to be its peer, and an exact local address beats the wildcard.
func (e *Env) FindSocket(proto uint32, t SocketTuple, netns uint32) *Socket {
	if e == nil {
		return nil
	}
	var best *Socket
	bestScore := -1
	for _, s := range e.Sockets {
		if s == nil || s.Protocol != proto || s.NetNS != netns || s.LocalPort != t.DstPort || !familyMatches(s, t) {
			continue
		}
		score := -1
		switch {
		case proto == ProtoTCP && s.State != TCPListen:
			// An established lookup needs the whole tuple to agree.
			if addrEqual(s.RemoteIP, t.Src, t) && s.RemotePort == t.SrcPort && addrEqual(s.LocalIP, t.Dst, t) {
				score = 1000
			}
		case proto == ProtoTCP:
			score = localScore(s, t)
		default:
			score = localScore(s, t)
			if score >= 0 && (s.RemoteIP.IsValid() || s.RemotePort != 0) {
				if !addrEqual(s.RemoteIP, t.Src, t) || s.RemotePort != t.SrcPort {
					score = -1
				} else {
					score += 4
				}
			}
		}
		if score > bestScore {
			best, bestScore = s, score
		}
	}
	return best
}

// ListenerOf returns the listener that a request socket belongs to: the
// TCP listener that accepts its local address and port. It returns nil when
// there is none.
func (e *Env) ListenerOf(s *Socket) *Socket {
	if e == nil || s == nil {
		return nil
	}
	t := SocketTuple{Dst: s.LocalIP, DstPort: s.LocalPort}
	var best *Socket
	bestScore := -1
	for _, l := range e.Sockets {
		if l == nil || l.Protocol != ProtoTCP || l.State != TCPListen || l.NetNS != s.NetNS || l.LocalPort != s.LocalPort || !familyMatches(l, t) {
			continue
		}
		if sc := localScore(l, t); sc > bestScore {
			best, bestScore = l, sc
		}
	}
	return best
}

// familyMatches reports whether s can be the socket of a packet of the
// tuple's family. An AF_INET6 socket that is not V6Only takes IPv4 packets
// too; an AF_INET socket never takes IPv6 ones.
func familyMatches(s *Socket, t SocketTuple) bool {
	v4 := isV4Tuple(t)
	switch s.Family {
	case AFInet:
		return v4
	case AFInet6:
		return !v4 || !s.V6Only
	}
	return false
}

// isV4Tuple reports whether the tuple was decoded from an IPv4 tuple.
func isV4Tuple(t SocketTuple) bool { return t.Dst.Is4() }

// addrEqual compares the address of a socket with one of the tuple. An IPv4
// tuple compares with the socket's address as an IPv4 address, so that a
// v4-mapped address matches; an IPv6 tuple compares exactly.
func addrEqual(sockAddr, tupleAddr netip.Addr, t SocketTuple) bool {
	if !sockAddr.IsValid() {
		return !tupleAddr.IsValid()
	}
	if isV4Tuple(t) {
		return sockAddr.Unmap() == tupleAddr
	}
	return sockAddr == tupleAddr
}

// localScore is the score of a socket's local address for the tuple's
// destination: 2 for an exact address, 1 for the wildcard, -1 for another.
func localScore(s *Socket, t SocketTuple) int {
	if !s.LocalIP.IsValid() || s.LocalIP.IsUnspecified() {
		return 1
	}
	if addrEqual(s.LocalIP, t.Dst, t) {
		return 2
	}
	return -1
}
