package ctx

import "github.com/tehmaze/bpf/ebpf/progs"

// Offsets of the fields of struct bpf_sockopt (include/uapi/linux/bpf.h).
const (
	sockoptSk        = 0
	sockoptOptval    = 8
	sockoptOptvalEnd = 16
	sockoptLevel     = 24
	sockoptOptname   = 28
	sockoptOptlen    = 32
	sockoptRetval    = 36
	sockoptSize      = 40
)

// sockoptLayout returns the context of a BPF_PROG_TYPE_CGROUP_SOCKOPT
// program at a getsockopt (get true) or setsockopt hook. sk is the socket,
// never NULL; optval and optval_end bound the option's value, which the
// program reads and writes like packet data. A setsockopt program may
// change level, optname and optlen; a getsockopt program may change optlen
// and reads and writes retval, which a setsockopt program cannot reach.
func sockoptLayout(get bool) *Layout {
	fs := []Field{
		{Name: "sk", Off: sockoptSk, Size: 8, Kind: KindSocket, Read: true},
		{Name: "optval", Off: sockoptOptval, Size: 8, Kind: KindPacket, Read: true},
		{Name: "optval_end", Off: sockoptOptvalEnd, Size: 8, Kind: KindPacketEnd, Read: true},
		{Name: "level", Off: sockoptLevel, Size: 4, Read: true, Write: !get},
		{Name: "optname", Off: sockoptOptname, Size: 4, Read: true, Write: !get},
		{Name: "optlen", Off: sockoptOptlen, Size: 4, Read: true, Write: true},
	}
	if get {
		fs = append(fs, Field{Name: "retval", Off: sockoptRetval, Size: 4, Read: true, Write: true})
	}
	return &Layout{Type: progs.TypeCgroupSockopt, Struct: "bpf_sockopt", Size: sockoptSize, Fields: fs}
}

var (
	getsockoptLayout = sockoptLayout(true)
	setsockoptLayout = sockoptLayout(false)
)

func init() {
	lookups = append(lookups, lookupSockopt)
}

// lookupSockopt answers for cgroup sockopt programs. The kernel loads them
// only with one of the two hooks as the expected attach type.
func lookupSockopt(t progs.Type, at progs.AttachType) (*Layout, bool) {
	if t != progs.TypeCgroupSockopt {
		return nil, false
	}
	switch at {
	case progs.AttachCgroupGetsockopt:
		return getsockoptLayout, true
	case progs.AttachCgroupSetsockopt:
		return setsockoptLayout, true
	}
	return nil, false
}
