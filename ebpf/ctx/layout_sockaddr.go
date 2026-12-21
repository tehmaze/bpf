package ctx

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Offsets of the fields of struct bpf_sock_addr (include/uapi/linux/bpf.h).
const (
	sockAddrUserFamily = 0
	sockAddrUserIP4    = 4
	sockAddrUserIP6    = 8
	sockAddrUserPort   = 24
	sockAddrFamily     = 28
	sockAddrType       = 32
	sockAddrProtocol   = 36
	sockAddrMsgSrcIP4  = 40
	sockAddrMsgSrcIP6  = 44
	sockAddrSk         = 64
	sockAddrSize       = 72
)

// Offsets of the fields of struct bpf_sock, the context of the cgroup sock
// programs.
const (
	sockBoundDevIf     = 0
	sockFamily         = 4
	sockType           = 8
	sockProtocol       = 12
	sockMark           = 16
	sockPriority       = 20
	sockSrcIP4         = 24
	sockSrcIP6         = 28
	sockSrcPort        = 44
	sockDstPort        = 48
	sockDstIP4         = 52
	sockDstIP6         = 56
	sockState          = 72
	sockRxQueueMapping = 76
)

// The releases that introduced the attach types of the cgroup sock programs
// and the fields of struct bpf_sock, from the uapi header of each release.
// Where two releases of the oracle's list could hold a change, the earlier
// is written and the oracle decides.
var (
	sockV417 = bpf.KernelVersion{Major: 4, Minor: 17}
	sockV418 = bpf.KernelVersion{Major: 4, Minor: 18}
	sockV420 = bpf.KernelVersion{Major: 4, Minor: 20}
	sockV51  = bpf.KernelVersion{Major: 5, Minor: 1}
	sockV52  = bpf.KernelVersion{Major: 5, Minor: 2}
	sockV58  = bpf.KernelVersion{Major: 5, Minor: 8}
	sockV59  = bpf.KernelVersion{Major: 5, Minor: 9}
	sockV510 = bpf.KernelVersion{Major: 5, Minor: 10}
	sockV67  = bpf.KernelVersion{Major: 6, Minor: 7}
)

// addrHook describes the attach type of a cgroup_sock_addr program.
type addrHook struct {
	at    progs.AttachType
	since bpf.KernelVersion

	// family is 4 or 6 for the INET hooks and 0 for the unix ones.
	family int

	// sendmsg says the hook has msg_src_ip4 or msg_src_ip6.
	sendmsg bool
}

var addrHooks = []addrHook{
	{progs.AttachCgroupInet4Bind, bpf.KernelVersion{}, 4, false},
	{progs.AttachCgroupInet6Bind, bpf.KernelVersion{}, 6, false},
	{progs.AttachCgroupInet4Connect, bpf.KernelVersion{}, 4, false},
	{progs.AttachCgroupInet6Connect, bpf.KernelVersion{}, 6, false},
	{progs.AttachCgroupUDP4Sendmsg, sockV418, 4, true},
	{progs.AttachCgroupUDP6Sendmsg, sockV418, 6, true},
	{progs.AttachCgroupUDP4Recvmsg, sockV52, 4, false},
	{progs.AttachCgroupUDP6Recvmsg, sockV52, 6, false},
	{progs.AttachCgroupInet4Getpeername, sockV58, 4, false},
	{progs.AttachCgroupInet6Getpeername, sockV58, 6, false},
	{progs.AttachCgroupInet4Getsockname, sockV58, 4, false},
	{progs.AttachCgroupInet6Getsockname, sockV58, 6, false},
	{progs.AttachCgroupUnixConnect, sockV67, 0, false},
	{progs.AttachCgroupUnixSendmsg, sockV67, 0, false},
	{progs.AttachCgroupUnixRecvmsg, sockV67, 0, false},
	{progs.AttachCgroupUnixGetpeername, sockV67, 0, false},
	{progs.AttachCgroupUnixGetsockname, sockV67, 0, false},
}

// sockAddrLayout builds the layout of struct bpf_sock_addr for a hook, after
// the kernel's sock_addr_is_valid_access. A program reads user_family,
// family, type and protocol with whole 4-byte loads and never writes them.
// It reads the address of the hook's family (user_ip4, or the 16 bytes of
// user_ip6) with 1-, 2- and 4-byte loads, plus 8-byte loads of user_ip6, and
// writes it with 4-byte stores, plus 8-byte stores of user_ip6. user_port
// takes whole loads and stores; whether it takes narrow loads is not known,
// so the model refuses them. Sendmsg hooks have msg_src_ip4 or msg_src_ip6
// that act the same way as the address; the 8-byte access of msg_src_ip6
// reaches the words 1 and 2 only, since the field starts at offset 44.
// sk is a socket pointer, read with an 8-byte load. Unix hooks have no
// address fields. Every field starts at the release that has the hook, and
// the 8-byte accesses at 4.18.
func sockAddrLayout(h addrHook) *Layout {
	l := &Layout{Type: progs.TypeCgroupSockAddr, Struct: "bpf_sock_addr", Size: sockAddrSize}
	add := func(f Field) {
		f.Read = true
		f.Since = h.since
		l.Fields = append(l.Fields, f)
	}
	ip6 := func(name string, off uint32) {
		add(Field{Name: name, Off: off, Size: 16, Write: true, Narrow: narrow12 | narrowWord, Wide: true, WideSince: laterRelease(h.since, sockV418)})
	}
	add(Field{Name: "user_family", Off: sockAddrUserFamily, Size: 4})
	switch h.family {
	case 4:
		add(Field{Name: "user_ip4", Off: sockAddrUserIP4, Size: 4, Write: true, Narrow: narrow12})
	case 6:
		ip6("user_ip6", sockAddrUserIP6)
	}
	if h.family != 0 {
		add(Field{Name: "user_port", Off: sockAddrUserPort, Size: 4, Write: true})
	}
	add(Field{Name: "family", Off: sockAddrFamily, Size: 4})
	add(Field{Name: "type", Off: sockAddrType, Size: 4})
	add(Field{Name: "protocol", Off: sockAddrProtocol, Size: 4})
	if h.sendmsg && h.family == 4 {
		add(Field{Name: "msg_src_ip4", Off: sockAddrMsgSrcIP4, Size: 4, Write: true, Narrow: narrow12})
	}
	if h.sendmsg && h.family == 6 {
		ip6("msg_src_ip6", sockAddrMsgSrcIP6)
	}
	add(Field{Name: "sk", Off: sockAddrSk, Size: 8, Kind: KindSocket})
	return l
}

// sockHook describes the attach type of a cgroup_sock program.
type sockHook struct {
	at    progs.AttachType
	since bpf.KernelVersion

	// create is set for the hooks that run on a socket that is not bound
	// yet or no more (create and release), where bound_dev_if, mark and
	// priority are there to read and write.
	create bool

	// postBind is 4 or 6 for the post_bind hooks, which see the address
	// the socket was bound to.
	postBind int
}

var sockHooks = []sockHook{
	{progs.AttachCgroupInetSockCreate, bpf.KernelVersion{}, true, 0},
	{progs.AttachCgroupInetSockRelease, sockV59, true, 0},
	{progs.AttachCgroupInet4PostBind, sockV417, false, 4},
	{progs.AttachCgroupInet6PostBind, sockV417, false, 6},
}

// cgroupSockLayout builds the layout of struct bpf_sock for a hook, after the
// kernel's sock_filter_is_valid_access: bound_dev_if, mark and priority
// only in the create and release hooks, with whole 4-byte loads and stores;
// src_ip4, src_ip6 and src_port only in the post_bind hooks of their family,
// read-only; the other fields read-only in every hook. src_ip4 and src_ip6
// take 1- and 2-byte loads, dst_port a 2-byte one, and every other field
// whole loads. Whether dst_port also takes 1-byte and 4-byte loads and the
// other fields narrow ones is not known, and the model refuses them.
func cgroupSockLayout(h sockHook) *Layout {
	l := &Layout{Type: progs.TypeCgroupSock, Struct: "bpf_sock", Size: SockImageSize}
	add := func(f Field, since bpf.KernelVersion) {
		f.Read = true
		f.Kind = KindScalar
		f.Since = laterRelease(since, h.since)
		l.Fields = append(l.Fields, f)
	}
	zero := bpf.KernelVersion{}
	if h.create {
		add(Field{Name: "bound_dev_if", Off: sockBoundDevIf, Size: 4, Write: true}, zero)
	}
	add(Field{Name: "family", Off: sockFamily, Size: 4}, zero)
	add(Field{Name: "type", Off: sockType, Size: 4}, zero)
	add(Field{Name: "protocol", Off: sockProtocol, Size: 4}, zero)
	if h.create {
		add(Field{Name: "mark", Off: sockMark, Size: 4, Write: true}, zero)
		add(Field{Name: "priority", Off: sockPriority, Size: 4, Write: true}, zero)
	}
	switch h.postBind {
	case 4:
		add(Field{Name: "src_ip4", Off: sockSrcIP4, Size: 4, Narrow: narrow12}, zero)
	case 6:
		add(Field{Name: "src_ip6", Off: sockSrcIP6, Size: 16, Narrow: narrow12 | narrowWord}, zero)
	}
	if h.postBind != 0 {
		add(Field{Name: "src_port", Off: sockSrcPort, Size: 4}, zero)
	}
	add(Field{Name: "dst_port", Off: sockDstPort, Size: 2, Narrow: 1 << 1}, sockV420)
	add(Field{Name: "dst_ip4", Off: sockDstIP4, Size: 4}, sockV420)
	add(Field{Name: "dst_ip6", Off: sockDstIP6, Size: 16, Narrow: narrowWord}, sockV420)
	add(Field{Name: "state", Off: sockState, Size: 4}, sockV51)
	add(Field{Name: "rx_queue_mapping", Off: sockRxQueueMapping, Size: 4}, sockV510)
	return l
}

// sockAddrLayouts and cgroupSockLayouts are the layouts by attach type.
var (
	sockAddrLayouts   = map[progs.AttachType]*Layout{}
	cgroupSockLayouts = map[progs.AttachType]*Layout{}
)

func init() {
	for _, h := range addrHooks {
		sockAddrLayouts[h.at] = sockAddrLayout(h)
	}
	for _, h := range sockHooks {
		cgroupSockLayouts[h.at] = cgroupSockLayout(h)
	}
	// A cgroup sock program without an expected attach type is a
	// sock_create program, as old loaders made them. A cgroup sock_addr
	// program has no such default.
	cgroupSockLayouts[0] = cgroupSockLayouts[progs.AttachCgroupInetSockCreate]
	lookups = append(lookups, lookupSockAddr)
}

func lookupSockAddr(t progs.Type, at progs.AttachType) (*Layout, bool) {
	switch t {
	case progs.TypeCgroupSockAddr:
		l, ok := sockAddrLayouts[at]
		return l, ok
	case progs.TypeCgroupSock:
		l, ok := cgroupSockLayouts[at]
		return l, ok
	}
	return nil, false
}
