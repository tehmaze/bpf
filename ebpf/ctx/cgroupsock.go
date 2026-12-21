package ctx

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// CgroupSock is the context of a BPF_PROG_TYPE_CGROUP_SOCK program: the
// socket itself, as struct bpf_sock, at one of the hooks that run when a
// socket is created, released or bound (the attach types
// cgroup_inet_sock_create, cgroup_inet_sock_release, cgroup_inet4_post_bind
// and cgroup_inet6_post_bind). The create and release hooks may write
// bound_dev_if, mark and priority; [CgroupSock.BoundDev], [CgroupSock.Mark]
// and [CgroupSock.Priority] return what the program left there. The post_bind
// hooks read the address the socket was bound to and write nothing.
//
// The program returns 1 to allow the operation and 0 to fail it with EPERM,
// see [CgroupVerdict]; for post_bind a refusal makes bind fail and undoes it.
//
// The context starts from [Socket.SockImage] of the socket and copies it, so
// that the stores of the program do not change the Socket.
type CgroupSock struct {
	// Kernel is the release the context models, see [Versioned].
	Kernel bpf.KernelVersion

	at  progs.AttachType
	sk  *Socket
	img []byte
}

var (
	_ Context      = (*CgroupSock)(nil)
	_ Versioned    = (*CgroupSock)(nil)
	_ SocketHolder = (*CgroupSock)(nil)
)

// NewCgroupSock returns the context of a program at hook at for the socket
// sk. It fails with [ErrAttachType] for an attach type that is not one of
// the four hooks above; attach type 0 counts as cgroup_inet_sock_create, as
// the kernel loads a cgroup sock program without an expected attach type.
func NewCgroupSock(at progs.AttachType, sk *Socket) (*CgroupSock, error) {
	if _, ok := cgroupSockLayouts[at]; !ok {
		return nil, fmt.Errorf("%w: cgroup_sock has no hook %v", ErrAttachType, at)
	}
	if at == 0 {
		at = progs.AttachCgroupInetSockCreate
	}
	if sk == nil {
		sk = &Socket{Family: AFInet, Type: SockStream, Protocol: ProtoTCP}
	}
	return &CgroupSock{at: at, sk: sk, img: bytes.Clone(sk.SockImage())}, nil
}

// AttachType returns the hook of the context.
func (c *CgroupSock) AttachType() progs.AttachType { return c.at }

// Socket returns the socket the context was made from, which the program's
// stores do not change.
func (c *CgroupSock) Socket() *Socket { return c.sk }

// KernelVersion returns the release set in [CgroupSock.Kernel].
func (c *CgroupSock) KernelVersion() bpf.KernelVersion { return c.Kernel }

// BoundDev returns bound_dev_if as the program left it.
func (c *CgroupSock) BoundDev() uint32 { return binary.LittleEndian.Uint32(c.img[sockBoundDevIf:]) }

// Mark returns the socket's mark as the program left it.
func (c *CgroupSock) Mark() uint32 { return binary.LittleEndian.Uint32(c.img[sockMark:]) }

// Priority returns the socket's priority as the program left it.
func (c *CgroupSock) Priority() uint32 { return binary.LittleEndian.Uint32(c.img[sockPriority:]) }

// Layout returns the layout of struct bpf_sock for the hook.
func (c *CgroupSock) Layout() *Layout { return cgroupSockLayouts[c.at] }

// Packet returns nil: the context has no packet.
func (c *CgroupSock) Packet() ([]byte, bool) { return nil, false }

// Load returns the little-endian value of size bytes at off in the image.
func (c *CgroupSock) Load(off, size uint32) (Value, error) {
	if uint64(off)+uint64(size) > uint64(len(c.img)) {
		return Value{}, fmt.Errorf("%w: bpf_sock load of %d bytes at %d", ErrAccess, size, off)
	}
	var b [8]byte
	copy(b[:], c.img[off:off+size])
	return Value{V: binary.LittleEndian.Uint64(b[:])}, nil
}

// Store writes the low size bytes of v at off in the image.
func (c *CgroupSock) Store(off, size uint32, v uint64) error {
	if uint64(off)+uint64(size) > uint64(len(c.img)) {
		return fmt.Errorf("%w: bpf_sock store of %d bytes at %d", ErrAccess, size, off)
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	copy(c.img[off:off+size], b[:size])
	return nil
}
