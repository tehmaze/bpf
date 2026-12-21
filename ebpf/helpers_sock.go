package ebpf

import (
	"bytes"
	"fmt"
	"math"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the socket helpers in helpers_sock.go.
const (
	// HelperSkLookupTCP is bpf_sk_lookup_tcp(ctx, tuple, tuple_size,
	// netns, flags).
	HelperSkLookupTCP int32 = 84

	// HelperSkLookupUDP is bpf_sk_lookup_udp(ctx, tuple, tuple_size,
	// netns, flags).
	HelperSkLookupUDP int32 = 85

	// HelperSkRelease is bpf_sk_release(sock).
	HelperSkRelease int32 = 86

	// HelperSkFullsock is bpf_sk_fullsock(sk).
	HelperSkFullsock int32 = 95

	// HelperTCPSock is bpf_tcp_sock(sk).
	HelperTCPSock int32 = 96

	// HelperGetListenerSock is bpf_get_listener_sock(sk).
	HelperGetListenerSock int32 = 98

	// HelperSkcLookupTCP is bpf_skc_lookup_tcp(ctx, tuple, tuple_size,
	// netns, flags).
	HelperSkcLookupTCP int32 = 99

	// HelperSkAssign is bpf_sk_assign(ctx, sk, flags), from Linux 5.7.
	HelperSkAssign int32 = 124

	// HelperSkcToTCPSock is bpf_skc_to_tcp_sock(sk).
	HelperSkcToTCPSock int32 = 137
)

// bpf_sock_tuple sizes: the IPv4 and IPv6 variants.
const (
	sockTupleV4 = 12
	sockTupleV6 = 36
)

func init() {
	registrars = append(registrars, registerSockHelpers)
	// The helpers that take a socket pointer have no prototype: there is
	// no ArgKind for it yet.
	lookup := [5]ArgKind{ArgPtrToCtx, ArgPtrToMem, ArgConstSize, ArgAnything, ArgAnything}
	addProtos(
		HelperProto{ID: HelperSkLookupTCP, Name: "sk_lookup_tcp", Ret: RetPtrToSocketOrNull, Args: lookup},
		HelperProto{ID: HelperSkLookupUDP, Name: "sk_lookup_udp", Ret: RetPtrToSocketOrNull, Args: lookup},
		HelperProto{ID: HelperSkcLookupTCP, Name: "skc_lookup_tcp", Ret: RetPtrToSocketOrNull, Args: lookup},
	)
}

// registerSockHelpers installs the socket helpers into a default set. They
// find sockets among [ctx.Env.Sockets].
//
//	84 bpf_sk_lookup_tcp   pointer to the socket as struct bpf_sock, or NULL
//	85 bpf_sk_lookup_udp   the same for UDP
//	99 bpf_skc_lookup_tcp  like 84, but also returns request and
//	                       time-wait sockets (5.2)
//	86 bpf_sk_release      0
//	95 bpf_sk_fullsock     the socket as struct bpf_sock, NULL for a
//	                       request or time-wait socket (5.1)
//	96 bpf_tcp_sock        the socket as struct bpf_tcp_sock, NULL for a
//	                       socket that is not a full TCP socket (5.1)
//	98 bpf_get_listener_sock  the socket as struct bpf_sock if it is a
//	                       listener, the listener of a request socket,
//	                       otherwise NULL (5.1)
//	124 bpf_sk_assign      0 or an error, see below (5.7)
//	137 bpf_skc_to_tcp_sock  [ctx.Socket.Addr] for a full TCP socket,
//	                       otherwise NULL (5.9)
//
// The lookups read the tuple at the second argument, whose size must be 12
// (struct bpf_sock_tuple with an IPv4 address pair) or 36 (IPv6); any
// other size gives NULL, as do non-zero flags. The netns argument is
// BPF_F_CURRENT_NETNS (any value whose low 32 bits as a signed number are
// negative) for the current namespace, or the ID of another one, which must
// be at most INT_MAX; an ID above that gives NULL, and so does the ID 0
// (the model has no namespace with that ID).
//
// The TCP lookup matches the kernel's __inet_lookup: an established,
// request or time-wait socket whose address pair equals the tuple wins over
// a listener on the destination port and address, the exact address over
// the wildcard. bpf_sk_lookup_tcp turns a request socket into its listener
// and finds nothing for a time-wait socket; bpf_skc_lookup_tcp returns them
// as they are. The UDP lookup scores the bound sockets, as udp4_lib_lookup
// does. A socket bound to a device is found regardless of the packet's
// device.
//
// bpf_sk_assign gives a packet at tc ingress to a socket that a lookup found:
// it needs a [ctx.SKB] with [ctx.SKB.AtIngress] and checks, in this order,
// that flags is 0 (-EINVAL), that the program runs at tc ingress
// (-EOPNOTSUPP), that the socket is in the program's network namespace
// ([ctx.Socket.NetNS] 0, else -ENETUNREACH) and that it is a TCP or UDP
// socket (-ESOCKTNOSUPPORT). Success sets [ctx.SKB.Assigned] and
// [ctx.SKB.Sk] and returns 0. The kernels refuse a socket with SO_REUSEPORT
// from 5.7 until a later release with -ESOCKTNOSUPPORT; the model does not
// know the option and never refuses on it. The bpf_sk_lookup program type
// has a helper with this number and other semantics, which has no model.
//
// The pointers are to read-only images of struct bpf_sock and struct
// bpf_tcp_sock, see [ctx.Socket.SockImage]; the same socket has the same
// pointer during a run. A store to them fails the run. Reference counting is
// the verifier's business: bpf_sk_release does nothing at run time.
func registerSockHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkLookupTCP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoTCP, false) })
	h.Register(HelperSkLookupUDP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoUDP, false) })
	h.Register(HelperSkcLookupTCP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoTCP, true) })
	h.Register(HelperSkAssign, helperSkAssign)
	h.Register(HelperSkRelease, func(*Call) (uint64, error) { return 0, nil })
	h.Register(HelperSkFullsock, func(c *Call) (uint64, error) {
		s, _, err := c.sockArg()
		if s == nil || err != nil || !s.IsFull() {
			return 0, err
		}
		return c.sockPtr(s.SockImage())
	})
	h.Register(HelperTCPSock, func(c *Call) (uint64, error) {
		s, _, err := c.sockArg()
		if s == nil || err != nil || !isFullTCP(s) {
			return 0, err
		}
		return c.sockPtr(s.TCPSockImage())
	})
	h.Register(HelperGetListenerSock, helperGetListenerSock)
	h.Register(HelperSkcToTCPSock, func(c *Call) (uint64, error) {
		s, _, err := c.sockArg()
		if s == nil || err != nil || !isFullTCP(s) {
			return 0, err
		}
		return s.Addr, nil
	})
}

func isFullTCP(s *ctx.Socket) bool {
	return s.IsFull() && s.Protocol == ctx.ProtoTCP && s.Type == ctx.SockStream
}

// sockPtr maps an image into the guest, read-only.
func (c *Call) sockPtr(img []byte) (uint64, error) {
	return c.m.mapRegion(img, false)
}

// sockArg resolves the socket that r1 points to: the pointer that a socket
// helper returned, to either image. A NULL pointer gives a nil socket; any
// other pointer fails the run, where the verifier would have refused the
// program.
func (c *Call) sockArg() (s *ctx.Socket, tcp bool, err error) {
	return c.sockAt(c.R1)
}

// sockAt is sockArg for the pointer p. It also finds the socket of a
// context that has one, such as the sk field of struct bpf_sock_addr.
func (c *Call) sockAt(p uint64) (s *ctx.Socket, tcp bool, err error) {
	if p == 0 {
		return nil, false, nil
	}
	id := p >> 32
	if uint32(p) == 0 && id < uint64(len(c.m.regions)) {
		if buf := c.m.regions[id].buf; len(buf) > 0 {
			socks := c.Env().Sockets
			if h, ok := c.Context().(ctx.SocketHolder); ok && h.Socket() != nil {
				socks = append([]*ctx.Socket{h.Socket()}, socks...)
			}
			for _, s := range socks {
				if s == nil {
					continue
				}
				if sameBytes(buf, s.SockImage()) {
					return s, false, nil
				}
				if sameBytes(buf, s.TCPSockImage()) {
					return s, true, nil
				}
			}
		}
	}
	return nil, false, fmt.Errorf("%w: %#x is not a socket", bpf.ErrInvalidProgram, p)
}

func sameBytes(a, b []byte) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

func helperGetListenerSock(c *Call) (uint64, error) {
	s, _, err := c.sockArg()
	if s == nil || err != nil {
		return 0, err
	}
	if s.State == ctx.TCPNewSynRecv {
		s = c.Env().ListenerOf(s)
	}
	if s == nil || s.State != ctx.TCPListen {
		return 0, nil
	}
	return c.sockPtr(s.SockImage())
}

func helperSockLookup(c *Call, proto uint32, common bool) (uint64, error) {
	size, netns, flags := c.R3, c.R4, c.R5
	if size != sockTupleV4 && size != sockTupleV6 {
		return 0, nil
	}
	raw, err := c.Bytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	if flags != 0 {
		return 0, nil
	}
	var id uint32
	switch {
	case int32(netns) < 0:
		// BPF_F_CURRENT_NETNS.
	case netns > math.MaxInt32 || netns == 0:
		return 0, nil
	default:
		id = uint32(netns)
	}
	t, ok := ctx.ParseSocketTuple(bytes.Clone(raw))
	if !ok {
		return 0, nil
	}
	env := c.Env()
	s := env.FindSocket(proto, t, id)
	if s == nil {
		return 0, nil
	}
	if proto == ctx.ProtoTCP && !common {
		switch s.State {
		case ctx.TCPNewSynRecv:
			s = env.ListenerOf(s)
		case ctx.TCPTimeWait:
			s = nil
		}
		if s == nil {
			return 0, nil
		}
	}
	return c.sockPtr(s.SockImage())
}

const (
	eOPNOTSUPP      = 95
	eNETUNREACH     = 101
	eSOCKTNOSUPPORT = 94
)

func helperSkAssign(c *Call) (uint64, error) {
	s, err := skbOf(c, "sk_assign")
	if err != nil {
		return 0, err
	}
	sk, _, err := c.sockAt(c.R2)
	if err != nil {
		return 0, err
	}
	if sk == nil {
		return 0, fmt.Errorf("%w: bpf_sk_assign of a NULL socket", bpf.ErrInvalidProgram)
	}
	switch {
	case c.R3 != 0:
		return negErrno(eINVAL), nil
	case !s.AtIngress:
		return negErrno(eOPNOTSUPP), nil
	case sk.NetNS != 0:
		return negErrno(eNETUNREACH), nil
	case sk.Protocol != ctx.ProtoTCP && sk.Protocol != ctx.ProtoUDP:
		return negErrno(eSOCKTNOSUPPORT), nil
	}
	s.Assigned, s.Sk = sk, sk
	return 0, nil
}
