package ctx

import (
	"bytes"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/progs"
)

const (
	// sockoptBufMax is the most bytes of an option value that the kernel
	// shows a program: PAGE_SIZE on the architectures of the oracle (4 KiB
	// pages).
	sockoptBufMax = 4096

	// sockoptBufMin is the least bytes a setsockopt program can reach through
	// optval: the oracle saw a 4-byte value reach 16 bytes (zeros after the
	// value) but not 31 or 32, on every release from Linux 5.4. The exact
	// size between 16 and 30 is decided by the byte-by-byte ladder of the
	// next sweep.
	sockoptBufMin = 16
)

// Sockopt is the context of a BPF_PROG_TYPE_CGROUP_SOCKOPT program, struct
// bpf_sockopt, at the setsockopt hook (before the kernel applies the option)
// or the getsockopt hook (after the kernel produced the value). The program
// reads sk, level, optname and optlen, and reads and writes the value
// through optval and optval_end, which it uses like packet data: it checks
// optval + n against optval_end before it touches n bytes. A setsockopt
// program may change level, optname and optlen; a getsockopt program may
// change optlen and retval. After the run, the fields and [Sockopt.Optval]
// hold what the program left.
//
// The program returns 1 to let the call proceed and 0 to refuse it with
// EPERM, see [CgroupVerdict]; for getsockopt pass [Sockopt.Retval] as the
// retval argument. In a getsockopt program the retval field and the helpers
// bpf_get_retval and bpf_set_retval are the same value, [Sockopt.Retval],
// not [Env.Retval].
//
// The program sees at most 4096 bytes of the value (one page), and at
// setsockopt at least 32: optval_end is optval plus the length of the value
// given to [NewSockopt] clamped to that range, with zeros after a short value,
// while optlen keeps the length that the caller gave. What the kernel does with the
// optlen that a program leaves, and with the value after a program that
// changed it, is the host's business and is not modelled here.
type Sockopt struct {
	// Level and Optname are the arguments of the call; a setsockopt program
	// may change them.
	Level, Optname int32

	// Optlen is the optlen field. At setsockopt it is the length of the
	// value that the caller passed, at getsockopt the length of the value
	// the kernel produced. [NewSockopt] sets it to len(optval).
	Optlen int32

	// Retval is the retval field of a getsockopt program: the return value
	// of the kernel's getsockopt, 0 or a negative errno, which the program
	// may change. It is 0 at setsockopt and not visible there.
	Retval int32

	at  progs.AttachType
	sk  *Socket
	buf []byte
}

var (
	_ Context      = (*Sockopt)(nil)
	_ SocketHolder = (*Sockopt)(nil)
)

// NewSockopt returns the context of a program at hook at (the attach type
// cgroup_getsockopt or cgroup_setsockopt) for a call on socket sk. optval is
// the option's value: the bytes the caller passes to setsockopt, or at
// getsockopt the buffer the kernel's value is in, whose length is the size of
// the caller's buffer. The context copies at most 4096 bytes of it, the part
// the program can see, and pads a setsockopt value to 16. nil sk makes a TCP socket. It fails with
// [ErrAttachType] for any other attach type.
func NewSockopt(at progs.AttachType, sk *Socket, level, optname int32, optval []byte) (*Sockopt, error) {
	if at != progs.AttachCgroupGetsockopt && at != progs.AttachCgroupSetsockopt {
		return nil, fmt.Errorf("%w: cgroup_sockopt has no hook %v", ErrAttachType, at)
	}
	if sk == nil {
		sk = &Socket{Family: AFInet, Type: SockStream, Protocol: ProtoTCP}
	}
	s := &Sockopt{
		Level: level, Optname: optname, Optlen: int32(min(len(optval), 1<<31-1)),
		at: at, sk: sk, buf: bytes.Clone(optval[:min(len(optval), sockoptBufMax)]),
	}
	if at == progs.AttachCgroupSetsockopt && len(s.buf) < sockoptBufMin {
		s.buf = append(s.buf, make([]byte, sockoptBufMin-len(s.buf))...)
	}
	return s, nil
}

// Socket returns the socket that the sk field points to.
func (s *Sockopt) Socket() *Socket { return s.sk }

// Optval returns the part of the value that the program could see, as the
// program left it. It aliases the context.
func (s *Sockopt) Optval() []byte { return s.buf }

// Layout returns the layout of struct bpf_sockopt for the hook.
func (s *Sockopt) Layout() *Layout {
	if s.at == progs.AttachCgroupGetsockopt {
		return getsockoptLayout
	}
	return setsockoptLayout
}

// Packet returns the value, which optval and optval_end point into, and
// that the program may write.
func (s *Sockopt) Packet() ([]byte, bool) { return s.buf, true }

// Load returns the value of a load of size bytes at off. A load of sk gives
// [KindSocket], of optval and optval_end the packet pointers into
// [Sockopt.Packet].
func (s *Sockopt) Load(off, size uint32) (Value, error) {
	switch off {
	case sockoptSk:
		return Value{Kind: KindSocket}, nil
	case sockoptOptval:
		return Value{Kind: KindPacket}, nil
	case sockoptOptvalEnd:
		return Value{Kind: KindPacketEnd, V: uint64(len(s.buf))}, nil
	case sockoptLevel:
		return Value{V: uint64(uint32(s.Level))}, nil
	case sockoptOptname:
		return Value{V: uint64(uint32(s.Optname))}, nil
	case sockoptOptlen:
		return Value{V: uint64(uint32(s.Optlen))}, nil
	case sockoptRetval:
		if s.at == progs.AttachCgroupGetsockopt {
			return Value{V: uint64(uint32(s.Retval))}, nil
		}
	}
	return Value{}, fmt.Errorf("%w: bpf_sockopt load of %d bytes at %d", ErrAccess, size, off)
}

// Store writes the low size bytes of v at off.
func (s *Sockopt) Store(off, size uint32, v uint64) error {
	if size != 4 {
		return fmt.Errorf("%w: bpf_sockopt store of %d bytes at %d", ErrAccess, size, off)
	}
	n := int32(uint32(v))
	switch off {
	case sockoptLevel:
		s.Level = n
	case sockoptOptname:
		s.Optname = n
	case sockoptOptlen:
		s.Optlen = n
	case sockoptRetval:
		if s.at == progs.AttachCgroupGetsockopt {
			s.Retval = n
			return nil
		}
		return fmt.Errorf("%w: bpf_sockopt store of %d bytes at %d", ErrAccess, size, off)
	default:
		return fmt.Errorf("%w: bpf_sockopt store of %d bytes at %d", ErrAccess, size, off)
	}
	return nil
}
