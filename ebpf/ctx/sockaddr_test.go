package ctx_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

var newest bpf.KernelVersion

func kv(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }

func TestLookupCgroupSockHooks(t *testing.T) {
	if l, ok := ctx.Lookup(progs.TypeCgroupSock, 0); !ok || l != mustLookup(t, progs.TypeCgroupSock, progs.AttachCgroupInetSockCreate) {
		t.Error("a cgroup sock program without an attach type is not sock_create")
	}
	if _, ok := ctx.Lookup(progs.TypeCgroupSockAddr, 0); ok {
		t.Error("cgroup sock_addr has a layout without an attach type")
	}
	if _, ok := ctx.Lookup(progs.TypeCgroupSock, progs.AttachCgroupInet4Bind); ok {
		t.Error("cgroup sock has a layout for bind4")
	}
	for _, at := range []progs.AttachType{
		progs.AttachCgroupInet4Bind, progs.AttachCgroupInet6Bind, progs.AttachCgroupInet4Connect, progs.AttachCgroupInet6Connect,
		progs.AttachCgroupUDP4Sendmsg, progs.AttachCgroupUDP6Sendmsg, progs.AttachCgroupUDP4Recvmsg, progs.AttachCgroupUDP6Recvmsg,
		progs.AttachCgroupInet4Getpeername, progs.AttachCgroupInet6Getpeername, progs.AttachCgroupInet4Getsockname,
		progs.AttachCgroupInet6Getsockname, progs.AttachCgroupUnixConnect, progs.AttachCgroupUnixSendmsg,
		progs.AttachCgroupUnixRecvmsg, progs.AttachCgroupUnixGetpeername, progs.AttachCgroupUnixGetsockname,
	} {
		if _, ok := ctx.Lookup(progs.TypeCgroupSockAddr, at); !ok {
			t.Errorf("no sock_addr layout for %v", at)
		}
	}
}

func TestSockAddrLayoutAccess(t *testing.T) {
	type acc struct {
		off, size uint32
		write     bool
		ok        bool
		fsize     uint32
	}
	for _, tc := range []struct {
		name string
		at   progs.AttachType
		do   []acc
	}{
		{"connect4", progs.AttachCgroupInet4Connect, []acc{
			{4, 4, false, true, 4}, {4, 2, false, true, 4}, {6, 1, false, true, 4}, {4, 4, true, true, 4}, {4, 2, true, false, 0},
			{24, 4, true, true, 4}, {24, 2, false, true, 4}, {24, 2, true, false, 0}, {25, 1, false, true, 4}, {26, 2, false, true, 4}, {25, 2, false, false, 0}, {0, 4, true, false, 0}, {8, 4, false, false, 0},
			{40, 4, false, false, 0}, {64, 8, false, true, 8}, {64, 4, false, false, 0}, {60, 4, false, false, 0},
		}},
		{"connect6", progs.AttachCgroupInet6Connect, []acc{
			{8, 4, false, true, 4}, {20, 4, true, true, 4}, {8, 8, false, true, 8}, {16, 8, true, true, 8},
			{12, 8, false, false, 0}, {8, 2, true, false, 0}, {10, 2, false, true, 4}, {4, 4, false, false, 0},
		}},
		{"sendmsg6", progs.AttachCgroupUDP6Sendmsg, []acc{
			{44, 4, true, true, 4}, {48, 8, false, true, 8}, {56, 8, false, false, 0}, {52, 8, false, false, 0}, {40, 4, false, false, 0},
		}},
		{"sendmsg4", progs.AttachCgroupUDP4Sendmsg, []acc{{40, 4, true, true, 4}, {44, 4, false, false, 0}}},
		{"unix connect", progs.AttachCgroupUnixConnect, []acc{{0, 4, false, true, 4}, {4, 4, false, false, 0}, {24, 4, false, true, 4}, {24, 4, true, true, 4}, {26, 1, false, true, 4}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := mustLookup(t, progs.TypeCgroupSockAddr, tc.at)
			for _, a := range tc.do {
				f, err := l.Access(a.off, a.size, a.write, newest)
				if (err == nil) != a.ok {
					t.Errorf("access %d bytes at %d (write %v): err = %v, want ok = %v", a.size, a.off, a.write, err, a.ok)
					continue
				}
				if err == nil && f.Size != a.fsize {
					t.Errorf("access %d bytes at %d (write %v): converted size %d, want %d", a.size, a.off, a.write, f.Size, a.fsize)
				}
				if err != nil && !errors.Is(err, ctx.ErrAccess) {
					t.Errorf("error %v does not wrap ErrAccess", err)
				}
			}
		})
	}
}

func TestCgroupSockLayoutAccess(t *testing.T) {
	for _, tc := range []struct {
		name  string
		at    progs.AttachType
		off   uint32
		size  uint32
		write bool
		ok    bool
	}{
		{"create mark write", progs.AttachCgroupInetSockCreate, 16, 4, true, true},
		{"release bound_dev_if write", progs.AttachCgroupInetSockRelease, 0, 4, true, true},
		{"release priority narrow", progs.AttachCgroupInetSockRelease, 20, 2, false, false},
		{"family is read-only", progs.AttachCgroupInetSockCreate, 4, 4, true, false},
		{"post_bind4 has no mark", progs.AttachCgroupInet4PostBind, 16, 4, false, false},
		{"post_bind4 src_ip4", progs.AttachCgroupInet4PostBind, 24, 1, false, true},
		{"post_bind4 src_ip4 write", progs.AttachCgroupInet4PostBind, 24, 4, true, false},
		{"post_bind4 has no src_ip6", progs.AttachCgroupInet4PostBind, 28, 4, false, false},
		{"post_bind6 src_ip6 word", progs.AttachCgroupInet6PostBind, 40, 4, false, true},
		{"post_bind6 src_port", progs.AttachCgroupInet6PostBind, 44, 4, false, true},
		{"create has no src_port", progs.AttachCgroupInetSockCreate, 44, 4, false, false},
		{"dst_port halfword", progs.AttachCgroupInetSockRelease, 48, 2, false, true},
		{"dst_port byte", progs.AttachCgroupInetSockRelease, 48, 1, false, true},
		{"dst_port second byte", progs.AttachCgroupInetSockRelease, 49, 1, false, true},
		{"dst_port padding byte", progs.AttachCgroupInetSockRelease, 50, 1, false, false},
		{"dst_port odd halfword", progs.AttachCgroupInetSockRelease, 50, 2, false, false},
		{"family second byte", progs.AttachCgroupInetSockCreate, 5, 1, false, false},
		{"family high halfword", progs.AttachCgroupInetSockCreate, 6, 2, false, false},
		{"dst_ip4 third byte", progs.AttachCgroupInetSockCreate, 54, 1, false, true},
		{"dst_ip4 odd halfword", progs.AttachCgroupInetSockCreate, 53, 2, false, false},
		{"dst_port whole", progs.AttachCgroupInetSockRelease, 48, 4, false, true},
		{"state", progs.AttachCgroupInetSockRelease, 72, 4, false, true},
		{"state byte", progs.AttachCgroupInetSockRelease, 72, 1, false, true},
		{"family halfword", progs.AttachCgroupInetSockCreate, 4, 2, false, true},
		{"dst_ip6 doubleword", progs.AttachCgroupInetSockCreate, 56, 8, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := mustLookup(t, progs.TypeCgroupSock, tc.at)
			_, err := l.Access(tc.off, tc.size, tc.write, newest)
			if (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok = %v", err, tc.ok)
			}
		})
	}
}

func TestSockAddrReleases(t *testing.T) {
	// The oracle saw the 8-byte access and sk refused on 4.19 and accepted
	// from 5.4, the user_port narrow loads from 5.10, and the unix hooks
	// from 6.12.
	cases := []struct {
		name      string
		at        progs.AttachType
		off, size uint32
		write     bool
		v         bpf.KernelVersion
		ok        bool
	}{
		{"recvmsg4 on 4.19", progs.AttachCgroupUDP4Recvmsg, 4, 4, false, kv(4, 19), true},
		{"connect6 8-byte load on 4.19", progs.AttachCgroupInet6Connect, 8, 8, false, kv(4, 19), false},
		{"connect6 8-byte store on 4.19", progs.AttachCgroupInet6Connect, 8, 8, true, kv(4, 19), false},
		{"connect6 8-byte load on 5.4", progs.AttachCgroupInet6Connect, 8, 8, false, kv(5, 4), true},
		{"connect4 sk on 4.19", progs.AttachCgroupInet4Connect, 64, 8, false, kv(4, 19), false},
		{"connect4 sk on 5.4", progs.AttachCgroupInet4Connect, 64, 8, false, kv(5, 4), true},
		{"sendmsg6 msg_src_ip6 8-byte on 4.19", progs.AttachCgroupUDP6Sendmsg, 48, 8, false, kv(4, 19), false},
		{"user_port narrow on 5.4", progs.AttachCgroupInet4Connect, 24, 2, false, kv(5, 4), false},
		{"user_port narrow on 5.10", progs.AttachCgroupInet4Connect, 24, 2, false, kv(5, 10), true},
		{"user_port whole on 4.19", progs.AttachCgroupInet4Connect, 24, 4, false, kv(4, 19), true},
		{"getpeername4 on 5.4", progs.AttachCgroupInet4Getpeername, 4, 4, false, kv(5, 4), false},
		{"getpeername4 on 5.10", progs.AttachCgroupInet4Getpeername, 4, 4, false, kv(5, 10), true},
		{"unix connect on 6.6", progs.AttachCgroupUnixConnect, 0, 4, false, kv(6, 6), false},
		{"unix connect on 6.12", progs.AttachCgroupUnixConnect, 0, 4, false, kv(6, 12), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := mustLookup(t, progs.TypeCgroupSockAddr, tc.at)
			_, err := l.Access(tc.off, tc.size, tc.write, tc.v)
			if (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok = %v", err, tc.ok)
			}
		})
	}
}

func TestSockAddrAddrPort(t *testing.T) {
	for _, ap := range []string{"10.1.2.3:8080", "10.1.2.3:1"} {
		s, err := ctx.NewSockAddr(progs.AttachCgroupInet4Connect, nil, netip.MustParseAddrPort(ap))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.AddrPort(); got != netip.MustParseAddrPort(ap) {
			t.Errorf("AddrPort = %v, want %v", got, ap)
		}
		// user_port is the port in network order.
		v, _ := s.Load(24, 4)
		port := netip.MustParseAddrPort(ap).Port()
		if want := uint64(port>>8 | port<<8); v.V != want {
			t.Errorf("user_port = %#x, want %#x", v.V, want)
		}
	}
	s, _ := ctx.NewSockAddr(progs.AttachCgroupInet6Connect, nil, netip.MustParseAddrPort("[2001:db8::7]:99"))
	if got := s.AddrPort(); got != netip.MustParseAddrPort("[2001:db8::7]:99") {
		t.Errorf("AddrPort = %v", got)
	}
	if _, err := ctx.NewSockAddr(progs.AttachCgroupInet4Connect, nil, netip.MustParseAddrPort("[2001:db8::7]:99")); !errors.Is(err, ctx.ErrAttachType) {
		t.Errorf("IPv6 address on an IPv4 hook: %v", err)
	}
	if _, err := ctx.NewSockAddr(progs.AttachCgroupInetEgress, nil, netip.AddrPort{}); err == nil {
		t.Error("created a sock_addr context for egress")
	}
}

func TestCgroupVerdict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ret    uint64
		retval int32
		errno  int32
		flags  uint32
	}{
		{"allow", 1, 0, 0, 0},
		{"deny", 0, 0, -1, 0},
		{"deny with an error", 0, -111, -111, 0},
		{"deny with a positive retval", 0, 5, -1, 0},
		{"deny with a huge negative retval", 0, -5000, -1, 0},
		{"allow with flags", 3, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errno, flags := ctx.CgroupVerdict(tc.ret, tc.retval)
			if errno != tc.errno || flags != tc.flags {
				t.Errorf("CgroupVerdict(%d, %d) = %d, %d; want %d, %d", tc.ret, tc.retval, errno, flags, tc.errno, tc.flags)
			}
		})
	}
}
