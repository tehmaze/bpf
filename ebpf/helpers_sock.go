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
// The pointers are to read-only images of struct bpf_sock and struct
// bpf_tcp_sock, see [ctx.Socket.SockImage]; the same socket has the same
// pointer during a run. A store to them fails the run. Reference counting is
// the verifier's business: bpf_sk_release does nothing at run time.
func registerSockHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkLookupTCP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoTCP, false) })
	h.Register(HelperSkLookupUDP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoUDP, false) })
	h.Register(HelperSkcLookupTCP, func(c *Call) (uint64, error) { return helperSockLookup(c, ctx.ProtoTCP, true) })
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
	p := c.R1
	if p == 0 {
		return nil, false, nil
	}
	id := p >> 32
	if uint32(p) == 0 && id < uint64(len(c.m.regions)) {
		if buf := c.m.regions[id].buf; len(buf) > 0 {
			for _, s := range c.Env().Sockets {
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
