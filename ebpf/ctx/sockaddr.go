package ctx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// ErrAttachType reports an attach type that the context does not exist for:
// a cgroup_sock_addr hook that the kernel does not have, or a cgroup_sock
// attach type other than create, release and post_bind.
var ErrAttachType = errors.New("ctx: no such cgroup hook")

// AFUnix is the value of AF_UNIX, the user_family of the unix hooks.
const AFUnix uint32 = 1

// SocketHolder is implemented by contexts that carry a socket the program
// reaches: the sk field of struct bpf_sock_addr, and the struct bpf_sock of
// a cgroup sock program, which is the socket itself. The helpers that take
// the context (bpf_get_socket_cookie) read the socket through it.
type SocketHolder interface {
	// Socket returns the socket of the context.
	Socket() *Socket
}

// SockAddr is the context of a BPF_PROG_TYPE_CGROUP_SOCK_ADDR program, struct
// bpf_sock_addr: the address that a system call passes to bind, connect,
// sendmsg or recvmsg, or that getpeername or getsockname returns, with the
// socket it concerns. Which fields a program may read and write depends on
// the hook (the attach type), see [Lookup]. After the run, [SockAddr.AddrPort]
// and [SockAddr.MsgSrc] return what the program left in the fields.
//
// The address is in the program's view, user_ip4, user_ip6 and user_port,
// which hold network byte order bytes in the low bytes of each word as a
// little-endian load sees them: a program compares user_port with
// bpf_htons(port). A 4-byte store to user_port keeps the low 16 bits.
//
// The return value of the program is 1 to allow the system call and 0 to
// fail it with EPERM; recvmsg, getpeername and getsockname programs must
// return 1. [CgroupVerdict] maps the return value to the error of the
// system call.
type SockAddr struct {
	// UserFamily is user_family, the family of the address that the caller
	// passed. [NewSockAddr] sets AF_INET for the IPv4 hooks, AF_INET6 for
	// the IPv6 hooks and AF_UNIX for the unix hooks.
	UserFamily uint32

	// Kernel is the release the context models, see [Versioned].
	Kernel bpf.KernelVersion

	at   progs.AttachType
	fam  int
	sk   *Socket
	ip4  uint32
	ip6  [4]uint32
	port uint32
	msg4 uint32
	msg6 [4]uint32
}

var (
	_ Context      = (*SockAddr)(nil)
	_ Versioned    = (*SockAddr)(nil)
	_ SocketHolder = (*SockAddr)(nil)
)

// NewSockAddr returns the context of a program at hook at for the call on
// socket sk with the address addr: the address and port of the sockaddr that
// the caller passed (connect, bind, sendmsg), or of the peer (recvmsg,
// getpeername) or the local end (getsockname). The address must be of the
// hook's family; an IPv6 hook takes a v4-mapped address as it is. The unix
// hooks have no address, and addr is ignored. sk is the socket as the program
// reads it through sk and in family, type and protocol; nil makes a socket of
// the hook's family: a TCP one, or a UDP one for the sendmsg and recvmsg
// hooks.
//
// It fails with [ErrAttachType] for any other attach type than those of
// cgroup_sock_addr programs.
func NewSockAddr(at progs.AttachType, sk *Socket, addr netip.AddrPort) (*SockAddr, error) {
	l, ok := sockAddrLayouts[at]
	if !ok || l == nil {
		return nil, fmt.Errorf("%w: cgroup_sock_addr has no hook %v", ErrAttachType, at)
	}
	s := &SockAddr{at: at}
	var fam int
	for _, h := range addrHooks {
		if h.at == at {
			fam = h.family
		}
	}
	s.fam = fam
	switch fam {
	case 4:
		s.UserFamily = AFInet
		a := addr.Addr().Unmap()
		if !a.Is4() && a.IsValid() {
			return nil, fmt.Errorf("%w: %v is not an IPv4 address for hook %v", ErrAttachType, addr.Addr(), at)
		}
		if a.IsValid() {
			b := a.As4()
			s.ip4 = binary.LittleEndian.Uint32(b[:])
		}
	case 6:
		s.UserFamily = AFInet6
		if a := addr.Addr(); a.IsValid() {
			b := a.As16()
			for i := range s.ip6 {
				s.ip6[i] = binary.LittleEndian.Uint32(b[4*i:])
			}
		}
	default:
		s.UserFamily = AFUnix
	}
	if fam != 0 {
		s.port = uint32(addr.Port()>>8 | addr.Port()<<8)
	}
	if sk == nil {
		sk = &Socket{Family: AFInet, Type: SockStream, Protocol: ProtoTCP}
		if fam == 6 {
			sk.Family = AFInet6
		}
		switch at {
		case progs.AttachCgroupUDP4Sendmsg, progs.AttachCgroupUDP6Sendmsg,
			progs.AttachCgroupUDP4Recvmsg, progs.AttachCgroupUDP6Recvmsg:
			sk.Type, sk.Protocol = SockDgram, ProtoUDP
		}
	}
	s.sk = sk
	return s, nil
}

// AttachType returns the hook of the context.
func (s *SockAddr) AttachType() progs.AttachType { return s.at }

// Socket returns the socket that the sk field points to.
func (s *SockAddr) Socket() *Socket { return s.sk }

// KernelVersion returns the release set in [SockAddr.Kernel].
func (s *SockAddr) KernelVersion() bpf.KernelVersion { return s.Kernel }

// AddrPort returns the address and port in user_ip4 or user_ip6 and
// user_port: what the system call uses after a program rewrote them. A unix
// hook gives the zero value.
func (s *SockAddr) AddrPort() netip.AddrPort {
	port := uint16(s.port)
	port = port>>8 | port<<8
	switch s.fam {
	case 4:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], s.ip4)
		return netip.AddrPortFrom(netip.AddrFrom4(b), port)
	case 6:
		var b [16]byte
		for i, w := range s.ip6 {
			binary.LittleEndian.PutUint32(b[4*i:], w)
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), port)
	}
	return netip.AddrPort{}
}

// MsgSrc returns msg_src_ip4 or msg_src_ip6: the source address that a
// sendmsg call asked for (IP_PKTINFO) or that a program set, the zero Addr
// for a hook without the field.
func (s *SockAddr) MsgSrc() netip.Addr {
	switch s.at {
	case progs.AttachCgroupUDP4Sendmsg:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], s.msg4)
		return netip.AddrFrom4(b)
	case progs.AttachCgroupUDP6Sendmsg:
		var b [16]byte
		for i, w := range s.msg6 {
			binary.LittleEndian.PutUint32(b[4*i:], w)
		}
		return netip.AddrFrom16(b)
	}
	return netip.Addr{}
}

// SetMsgSrc sets msg_src_ip4 or msg_src_ip6 before a run, as the system call
// does from the control message. It does nothing for a hook without the
// field or an address of the wrong family.
func (s *SockAddr) SetMsgSrc(a netip.Addr) {
	switch {
	case s.at == progs.AttachCgroupUDP4Sendmsg && a.Unmap().Is4():
		b := a.Unmap().As4()
		s.msg4 = binary.LittleEndian.Uint32(b[:])
	case s.at == progs.AttachCgroupUDP6Sendmsg && a.IsValid():
		b := a.As16()
		for i := range s.msg6 {
			s.msg6[i] = binary.LittleEndian.Uint32(b[4*i:])
		}
	}
}

// Layout returns the layout of struct bpf_sock_addr for the hook.
func (s *SockAddr) Layout() *Layout { return sockAddrLayouts[s.at] }

// Packet returns nil: the context has no packet.
func (s *SockAddr) Packet() ([]byte, bool) { return nil, false }

// word returns the 32-bit word of the struct at off, a multiple of 4.
func (s *SockAddr) word(off uint32) uint32 {
	switch {
	case off == sockAddrUserFamily:
		return s.UserFamily
	case off == sockAddrUserIP4:
		return s.ip4
	case off >= sockAddrUserIP6 && off < sockAddrUserPort:
		return s.ip6[(off-sockAddrUserIP6)/4]
	case off == sockAddrUserPort:
		return s.port
	case off == sockAddrFamily:
		return s.sk.Family
	case off == sockAddrType:
		return s.sk.Type
	case off == sockAddrProtocol:
		return s.sk.Protocol
	case off == sockAddrMsgSrcIP4:
		return s.msg4
	case off >= sockAddrMsgSrcIP6 && off < sockAddrMsgSrcIP6+16:
		return s.msg6[(off-sockAddrMsgSrcIP6)/4]
	}
	return 0
}

func (s *SockAddr) setWord(off, v uint32) {
	switch {
	case off == sockAddrUserIP4:
		s.ip4 = v
	case off >= sockAddrUserIP6 && off < sockAddrUserPort:
		s.ip6[(off-sockAddrUserIP6)/4] = v
	case off == sockAddrUserPort:
		s.port = v & 0xffff
	case off == sockAddrMsgSrcIP4:
		s.msg4 = v
	case off >= sockAddrMsgSrcIP6 && off < sockAddrMsgSrcIP6+16:
		s.msg6[(off-sockAddrMsgSrcIP6)/4] = v
	}
}

// Load returns the value of a load of size bytes at off, the little-endian
// bytes of the struct. A load of sk gives [KindSocket].
func (s *SockAddr) Load(off, size uint32) (Value, error) {
	if off == sockAddrSk {
		return Value{Kind: KindSocket}, nil
	}
	if off >= sockAddrSk || off+size > sockAddrSk {
		return Value{}, fmt.Errorf("%w: bpf_sock_addr load of %d bytes at %d", ErrAccess, size, off)
	}
	return Value{V: loadWords(s.word, off, size)}, nil
}

// Store writes the low size bytes of v at off.
func (s *SockAddr) Store(off, size uint32, v uint64) error {
	if off >= sockAddrSk || off+size > sockAddrSk {
		return fmt.Errorf("%w: bpf_sock_addr store of %d bytes at %d", ErrAccess, size, off)
	}
	storeWords(s.word, s.setWord, off, size, v)
	return nil
}

// loadWords assembles a little-endian load of size bytes at off from the
// 32-bit words that word returns.
func loadWords(word func(uint32) uint32, off, size uint32) uint64 {
	if size == 8 {
		return uint64(word(off)) | uint64(word(off+4))<<32
	}
	w := uint64(word(off &^ 3))
	return w >> (8 * (off & 3)) & (1<<(8*size) - 1)
}

// storeWords is the inverse of loadWords.
func storeWords(word func(uint32) uint32, set func(off, v uint32), off, size uint32, v uint64) {
	switch size {
	case 8:
		set(off, uint32(v))
		set(off+4, uint32(v>>32))
	case 4:
		set(off, uint32(v))
	default:
		shift := 8 * (off & 3)
		mask := uint32(1<<(8*size)-1) << shift
		set(off&^3, word(off&^3)&^mask|uint32(v)<<shift&mask)
	}
}

// Errno values that the verdict of a cgroup hook can have.
const (
	errnoEPERM = 1
)

// CgroupVerdict returns what a cgroup sock or sock_addr hook does to the
// system call after the program returned ret, with retval the value that
// bpf_set_retval left in [Env.Retval] (0 when it was never called). The
// kernel's bpf_prog_run_array_cg runs each program with the hook's return
// value in its run context: when the program returns an even number (0), the
// return value becomes -EPERM unless a program set an error with
// bpf_set_retval (a number from -4095 to -1); the other bits of ret, shifted
// right by one, are flags that bind hooks read. The system call fails
// with the returned errno when it is not 0. Before Linux 5.18, which has
// bpf_set_retval, any program that returned 0 gave -EPERM.
func CgroupVerdict(ret uint64, retval int32) (errno int32, flags uint32) {
	flags = uint32(ret >> 1)
	if ret&1 == 0 && (retval >= 0 || retval < -4095) {
		retval = -errnoEPERM
	}
	return retval, flags
}
