//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The oracle tests of this file compare bpf_fib_lookup, bpf_redirect_neigh
// and bpf_redirect_peer with the kernel's. The test builds a routing setup
// in the guest with rtnetlink (two dummy devices, or veth pairs or vxlan
// devices where the kernel has no dummy driver; addresses; gateway, blackhole, unreachable and
// prohibit routes; a route in table 100; permanent neighbour entries), and
// the interpreter gets the same setup as ctx.Env.Routes, Neighbours and
// Devices, with the ifindexes and MAC addresses read back from the kernel.
// Every case compares the return code and all 64 bytes of struct
// bpf_fib_lookup after the call.
//
// The kernel facts that the interpreter models are in helpers_fib.go; the
// gates of the flags and of mtu_result are what these tests saw on the
// pinned stable kernels, which carry backports.

// Layout of the netlink messages, from <linux/rtnetlink.h>, <linux/if_link.h>
// and <linux/neighbour.h>.
const (
	nlVethInfoPeer = 1 // VETH_INFO_PEER

	// IFLA_VXLAN_* attributes.
	nlVxlanID       = 1
	nlVxlanLearning = 7
	nlVxlanPort     = 15

	nlRTAXLockMTU = 1 << unix.RTAX_MTU

	fibDevA = "fibt0"
	fibDevB = "fibt1"
)

// nlAttr is one netlink attribute, padded to 4 bytes.
func nlAttr(typ uint16, data ...[]byte) []byte {
	n := 4
	for _, d := range data {
		n += len(d)
	}
	b := make([]byte, 4, (n+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(n))
	binary.NativeEndian.PutUint16(b[2:], typ)
	for _, d := range data {
		b = append(b, d...)
	}
	return append(b, make([]byte, (n+3)&^3-n)...)
}

func nlStr(s string) []byte { return append([]byte(s), 0) }

func nlU32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func nlCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// nlRequest sends one rtnetlink request and waits for the acknowledgement.
func nlRequest(typ, flags uint16, body []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	msg := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(16+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], 1)
	msg = append(msg, body...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		for b := buf[:n]; len(b) >= 16; {
			l := int(binary.NativeEndian.Uint32(b))
			if l < 16 || l > len(b) {
				return errors.New("short netlink message")
			}
			if binary.NativeEndian.Uint16(b[4:]) == unix.NLMSG_ERROR && l >= 20 {
				if e := int32(binary.NativeEndian.Uint32(b[16:])); e != 0 {
					return syscall.Errno(-e)
				}
				return nil
			}
			b = b[(l+3)&^3:]
		}
	}
}

// nlIfinfo is struct ifinfomsg.
func nlIfinfo(index int32, flags, change uint32) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

func nlAddrBytes(a netip.Addr) []byte { return a.AsSlice() }

func nlFamily(a netip.Addr) byte {
	if a.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// fibLink is a device the test created.
type fibLink struct {
	name  string
	index uint32
	mac   [6]byte
	mtu   uint32
}

// newFibLink creates a dummy device, a veth pair or a vxlan device, with the given MAC
// address and MTU, and brings it up. It returns false when the kernel has
// no such driver. A vxlan device is an Ethernet device with ARP; its hard
// header is 14 bytes like Ethernet's, and its needed_headroom does not enter
// the MTU checks of the helper, which use dev->mtu and hard_header_len.
func newFibLink(t *testing.T, name string, id uint32, mac [6]byte, mtu uint32) (fibLink, bool) {
	t.Helper()
	attrs := nlCat(nlAttr(unix.IFLA_IFNAME, nlStr(name)), nlAttr(unix.IFLA_ADDRESS, mac[:]), nlAttr(unix.IFLA_MTU, nlU32(mtu)))
	create := func(info []byte) error {
		return nlRequest(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, nlCat(nlIfinfo(0, 0, 0), attrs, nlAttr(unix.IFLA_LINKINFO, info)))
	}
	peer := name + "p"
	err := create(nlAttr(unix.IFLA_INFO_KIND, nlStr("dummy")))
	veth := false
	dummyErr := err
	if err != nil {
		veth = true
		peerMsg := nlCat(nlIfinfo(0, 0, 0), nlAttr(unix.IFLA_IFNAME, nlStr(peer)), nlAttr(unix.IFLA_MTU, nlU32(mtu)))
		err = create(nlCat(nlAttr(unix.IFLA_INFO_KIND, nlStr("veth")), nlAttr(unix.IFLA_INFO_DATA, nlAttr(nlVethInfoPeer, peerMsg))))
	}
	vethErr := err
	if err != nil {
		// The ci-kernels have neither driver; they have vxlan from 5.10, an
		// Ethernet device with ARP that needs a VNI, no learning and a port.
		veth = false
		port := binary.BigEndian.AppendUint16(nil, 4789)
		err = create(nlCat(nlAttr(unix.IFLA_INFO_KIND, nlStr("vxlan")), nlAttr(unix.IFLA_INFO_DATA,
			nlAttr(nlVxlanID, nlU32(id)), nlAttr(nlVxlanLearning, []byte{0}), nlAttr(nlVxlanPort, port))))
	}
	if err != nil {
		t.Logf("no device kind here: dummy: %v, veth: %v, vxlan: %v", dummyErr, vethErr, err)
		return fibLink{}, false
	}
	t.Cleanup(func() {
		_ = nlRequest(unix.RTM_DELLINK, 0, nlCat(nlIfinfo(0, 0, 0), nlAttr(unix.IFLA_IFNAME, nlStr(name))))
	})
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("created %s but cannot find it: %v", name, err)
	}
	up := func(index int) {
		if err := nlRequest(unix.RTM_NEWLINK, 0, nlIfinfo(int32(index), unix.IFF_UP, unix.IFF_UP)); err != nil {
			t.Fatalf("bringing up index %d: %v", index, err)
		}
	}
	up(ifc.Index)
	if veth {
		if p, err := net.InterfaceByName(peer); err == nil {
			up(p.Index)
		}
	}
	l := fibLink{name: name, index: uint32(ifc.Index), mtu: uint32(ifc.MTU)}
	copy(l.mac[:], ifc.HardwareAddr)
	return l, true
}

func nlAddAddr(t *testing.T, l fibLink, p netip.Prefix) {
	t.Helper()
	a := p.Addr()
	b := []byte{nlFamily(a), byte(p.Bits()), unix.IFA_F_NODAD, unix.RT_SCOPE_UNIVERSE}
	b = binary.NativeEndian.AppendUint32(b, l.index)
	b = append(b, nlAttr(unix.IFA_LOCAL, nlAddrBytes(a))...)
	b = append(b, nlAttr(unix.IFA_ADDRESS, nlAddrBytes(a))...)
	if err := nlRequest(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b); err != nil {
		t.Fatalf("address %v on %s: %v", p, l.name, err)
	}
}

// nlRoute is one route to add.
type nlRoute struct {
	dst     netip.Prefix
	typ     uint8
	gw      netip.Addr
	oif     uint32
	prefsrc netip.Addr
	table   uint32
	mtuLock uint32
}

func nlAddRoute(t *testing.T, r nlRoute) {
	t.Helper()
	table := byte(unix.RT_TABLE_MAIN)
	if r.table != 0 && r.table < 256 {
		table = byte(r.table)
	}
	typ := r.typ
	if typ == 0 {
		typ = unix.RTN_UNICAST
	}
	b := []byte{nlFamily(r.dst.Addr()), byte(r.dst.Bits()), 0, 0, table, unix.RTPROT_STATIC, unix.RT_SCOPE_UNIVERSE, typ, 0, 0, 0, 0}
	b = append(b, nlAttr(unix.RTA_DST, nlAddrBytes(r.dst.Addr()))...)
	if r.gw.IsValid() {
		b = append(b, nlAttr(unix.RTA_GATEWAY, nlAddrBytes(r.gw))...)
	}
	if r.oif != 0 {
		b = append(b, nlAttr(unix.RTA_OIF, nlU32(r.oif))...)
	}
	if r.prefsrc.IsValid() {
		b = append(b, nlAttr(unix.RTA_PREFSRC, nlAddrBytes(r.prefsrc))...)
	}
	if r.table >= 256 {
		b = append(b, nlAttr(unix.RTA_TABLE, nlU32(r.table))...)
	}
	if r.mtuLock != 0 {
		b = append(b, nlAttr(unix.RTA_METRICS,
			nlAttr(unix.RTAX_LOCK, nlU32(nlRTAXLockMTU)), nlAttr(unix.RTAX_MTU, nlU32(r.mtuLock)))...)
	}
	if err := nlRequest(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b); err != nil {
		t.Fatalf("route %+v: %v", r, err)
	}
	// A route without a device (blackhole, unreachable, prohibit) and one
	// in another table outlive the links, and the next test would find them.
	t.Cleanup(func() { _ = nlRequest(unix.RTM_DELROUTE, 0, b) })
}

func nlAddNeigh(t *testing.T, l fibLink, a netip.Addr, mac [6]byte) {
	t.Helper()
	b := []byte{nlFamily(a), 0, 0, 0}
	b = binary.NativeEndian.AppendUint32(b, l.index)
	b = binary.NativeEndian.AppendUint16(b, unix.NUD_PERMANENT)
	b = append(b, 0, 0)
	b = append(b, nlAttr(unix.NDA_DST, nlAddrBytes(a))...)
	b = append(b, nlAttr(unix.NDA_LLADDR, mac[:])...)
	if err := nlRequest(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, b); err != nil {
		t.Fatalf("neighbour %v on %s: %v", a, l.name, err)
	}
}

func setSysctl(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// fibNet is the guest's routing setup and the interpreter's copy of it.
type fibNet struct {
	a, b fibLink
	env  *ctx.Env
}

var fibMAC = func(last byte) [6]byte { return [6]byte{0xaa, 0, 0, 0, 0, last} }

// setupFibNet builds the setup, or skips the test.
func setupFibNet(t *testing.T) *fibNet {
	t.Helper()
	needDisposableMaps(t)
	a, ok := newFibLink(t, fibDevA, 4201, [6]byte{2, 0, 0, 0, 0xfb, 1}, 1400)
	if !ok {
		t.Skip("the kernel has none of the device kinds dummy, veth and vxlan")
	}
	b, ok := newFibLink(t, fibDevB, 4202, [6]byte{2, 0, 0, 0, 0xfb, 2}, 1500)
	if !ok {
		t.Skip("the kernel has none of the device kinds dummy, veth and vxlan")
	}
	pf := netip.MustParsePrefix
	pa := netip.MustParseAddr
	addrsA := []netip.Prefix{pf("10.77.0.1/24"), pf("fd00:77::1/64")}
	addrsB := []netip.Prefix{pf("10.78.0.1/24"), pf("fd00:78::1/64")}
	for _, p := range addrsA {
		nlAddAddr(t, a, p)
	}
	for _, p := range addrsB {
		nlAddAddr(t, b, p)
	}
	// Forwarding on for the first device only.
	setSysctl(t, "/proc/sys/net/ipv4/conf/"+fibDevA+"/forwarding", "1")
	setSysctl(t, "/proc/sys/net/ipv4/conf/"+fibDevB+"/forwarding", "0")
	setSysctl(t, "/proc/sys/net/ipv6/conf/"+fibDevA+"/forwarding", "1")
	setSysctl(t, "/proc/sys/net/ipv6/conf/"+fibDevB+"/forwarding", "0")

	type routeSpec struct {
		r  nlRoute
		to ctx.Route
	}
	var specs []routeSpec
	add := func(dst string, typ uint8, gw string, oif fibLink, src string, table, mtu, metric uint32) {
		r := nlRoute{dst: pf(dst), typ: typ, oif: oif.index, table: table, mtuLock: mtu}
		to := ctx.Route{Dst: pf(dst), Ifindex: oif.index, Table: table, MTU: mtu, Metric: metric}
		if gw != "" {
			r.gw, to.Gateway = pa(gw), pa(gw)
		}
		if src != "" {
			r.prefsrc, to.Src = pa(src), pa(src)
		}
		switch typ {
		case unix.RTN_BLACKHOLE:
			to.Type = ctx.RouteBlackhole
		case unix.RTN_UNREACHABLE:
			to.Type = ctx.RouteUnreachable
		case unix.RTN_PROHIBIT:
			to.Type = ctx.RouteProhibit
		}
		specs = append(specs, routeSpec{r, to})
	}
	none := fibLink{}
	// IPv4 routes use the kernel's default metric 0, IPv6 routes 1024.
	add("10.88.0.0/24", 0, "10.77.0.254", a, "", 0, 0, 0)
	add("10.88.1.0/24", 0, "10.77.0.253", a, "", 0, 0, 0)
	add("10.55.0.0/24", 0, "10.77.0.254", a, "10.77.0.1", 0, 0, 0)
	add("10.44.0.0/24", 0, "10.77.0.254", a, "", 0, 1000, 0)
	add("10.66.0.0/24", 0, "10.77.0.254", a, "", 100, 0, 0)
	add("10.99.0.0/24", unix.RTN_BLACKHOLE, "", none, "", 0, 0, 0)
	add("10.99.1.0/24", unix.RTN_UNREACHABLE, "", none, "", 0, 0, 0)
	add("10.99.2.0/24", unix.RTN_PROHIBIT, "", none, "", 0, 0, 0)
	add("fd00:88::/64", 0, "fd00:77::fe", a, "", 0, 0, 1024)
	add("fd00:88:1::/64", 0, "fd00:77::fd", a, "", 0, 0, 1024)
	add("fd00:44::/64", 0, "fd00:77::fe", a, "", 0, 1000, 1024)
	add("fd00:99::/64", unix.RTN_BLACKHOLE, "", none, "", 0, 0, 1024)
	add("fd00:99:1::/64", unix.RTN_UNREACHABLE, "", none, "", 0, 0, 1024)
	add("fd00:99:2::/64", unix.RTN_PROHIBIT, "", none, "", 0, 0, 1024)
	env := &ctx.Env{
		Devices: []ctx.Device{
			{Ifindex: a.index, MTU: a.mtu, HardHeaderLen: 14, MAC: a.mac, Forwarding: true, Forwarding6: true, Addrs: addrsA},
			{Ifindex: b.index, MTU: b.mtu, HardHeaderLen: 14, MAC: b.mac, Addrs: addrsB},
		},
		// The connected routes that the addresses made.
		Routes: []ctx.Route{
			{Dst: pf("10.77.0.0/24"), Ifindex: a.index},
			{Dst: pf("10.78.0.0/24"), Ifindex: b.index},
			{Dst: pf("fd00:77::/64"), Ifindex: a.index, Metric: 256},
			{Dst: pf("fd00:78::/64"), Ifindex: b.index, Metric: 256},
		},
	}
	for _, s := range specs {
		nlAddRoute(t, s.r)
		env.Routes = append(env.Routes, s.to)
	}
	neigh := func(l fibLink, addr string, last byte) {
		nlAddNeigh(t, l, pa(addr), fibMAC(last))
		env.Neighbours = append(env.Neighbours, ctx.Neighbour{Ifindex: l.index, Addr: pa(addr), MAC: fibMAC(last)})
	}
	neigh(a, "10.77.0.5", 5)
	neigh(a, "10.77.0.254", 0xfe)
	neigh(a, "fd00:77::5", 0x65)
	neigh(a, "fd00:77::fe", 0x6e)
	neigh(b, "10.78.0.5", 0x15)
	return &fibNet{a: a, b: b, env: env}
}

// fibIn is the input half of struct bpf_fib_lookup.
type fibIn struct {
	family  byte
	ifindex uint32
	src     string
	dst     string
	totLen  uint16
	tbid    uint32 // also the mark, which is at 52
	mark    uint32
}

func (f fibIn) bytes() [64]byte {
	var p [64]byte
	d := netip.MustParseAddr(f.dst)
	p[0] = f.family
	if p[0] == 0 {
		p[0] = unix.AF_INET
		if d.Is6() {
			p[0] = unix.AF_INET6
		}
	}
	binary.NativeEndian.PutUint16(p[6:], f.totLen)
	binary.NativeEndian.PutUint32(p[8:], f.ifindex)
	if f.src != "" {
		copy(p[16:], netip.MustParseAddr(f.src).AsSlice())
	}
	copy(p[32:], d.AsSlice())
	binary.NativeEndian.PutUint32(p[48:], f.tbid)
	binary.NativeEndian.PutUint32(p[52:], f.mark)
	return p
}

// fibBody calls bpf_fib_lookup with the struct built on the stack at fp-64
// and records the result in slot 0 and the 64 bytes after the call in slots
// 1 to 8.
func fibBody(in [64]byte, plen int32, flags uint64) []ebpf.Instruction {
	var body []ebpf.Instruction
	for i := 0; i < 64; i += 4 {
		body = append(body, ebpf.StW(ebpf.R10, int16(i-64), int32(binary.NativeEndian.Uint32(in[i:]))))
	}
	body = append(body, metaCall(ebpf.HelperFibLookup, 0,
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -64), ebpf.Mov64Imm(ebpf.R3, plen), metaImm64(ebpf.R4, flags))...)
	for i := range 8 {
		body = append(body, ebpf.LdxDW(ebpf.R2, ebpf.R10, int16(8*i-64)), metaStore(1+i, ebpf.R2))
	}
	return body
}

func fibCases(n *fibNet) []struct {
	name  string
	in    fibIn
	plen  int32
	flags uint64
	frame []byte
} {
	a, b := n.a.index, n.b.index
	const (
		direct = ebpf.FibLookupDirect
		output = ebpf.FibLookupOutput
		skip   = ebpf.FibLookupSkipNeigh
		tbid   = ebpf.FibLookupTBID
		isrc   = ebpf.FibLookupSrc
		mark   = ebpf.FibLookupMark
	)
	v4 := func(dst string) fibIn { return fibIn{ifindex: a, src: "10.77.0.1", dst: dst} }
	v6 := func(dst string) fibIn { return fibIn{ifindex: a, src: "fd00:77::1", dst: dst} }
	big := metaFrame(1500, 6, "10.0.0.1", "10.0.0.2", 1000, 80)
	with := func(f fibIn, edit func(*fibIn)) fibIn { edit(&f); return f }
	type tc = struct {
		name  string
		in    fibIn
		plen  int32
		flags uint64
		frame []byte
	}
	return []tc{
		{"direct route", v4("10.77.0.5"), 64, 0, nil},
		{"gateway route", v4("10.88.0.9"), 64, 0, nil},
		{"direct route without neighbour", v4("10.77.0.7"), 64, 0, nil},
		{"gateway route without neighbour", v4("10.88.1.9"), 64, 0, nil},
		{"blackhole", v4("10.99.0.1"), 64, 0, nil},
		{"unreachable", v4("10.99.1.1"), 64, 0, nil},
		{"prohibit", v4("10.99.2.1"), 64, 0, nil},
		{"local destination", v4("10.77.0.1"), 64, 0, nil},
		{"local destination of the other device", v4("10.78.0.1"), 64, 0, nil},
		{"no route", v4("172.31.0.1"), 64, 0, nil},
		{"forwarding off", with(v4("10.77.0.5"), func(f *fibIn) { f.ifindex = b }), 64, 0, nil},
		{"forwarding off, output lookup", with(v4("10.77.0.5"), func(f *fibIn) { f.ifindex = b }), 64, output, nil},
		{"direct flag", v4("10.77.0.5"), 64, direct, nil},
		{"direct and output", v4("10.88.0.9"), 64, direct | output, nil},
		{"tot_len at the device mtu", with(v4("10.77.0.5"), func(f *fibIn) { f.totLen = 1400 }), 64, 0, nil},
		{"tot_len above the device mtu", with(v4("10.77.0.5"), func(f *fibIn) { f.totLen = 1401 }), 64, 0, nil},
		{"tot_len above the route mtu", with(v4("10.44.0.9"), func(f *fibIn) { f.totLen = 1001 }), 64, 0, nil},
		{"tot_len at the route mtu", with(v4("10.44.0.9"), func(f *fibIn) { f.totLen = 1000 }), 64, 0, nil},
		{"packet above the device mtu", v4("10.77.0.5"), 64, 0, big},
		{"skip neighbour", v4("10.77.0.5"), 64, skip, nil},
		{"skip neighbour, no neighbour", v4("10.77.0.7"), 64, skip, nil},
		{"skip neighbour, gateway", v4("10.88.1.9"), 64, skip, nil},
		{"table by id", with(v4("10.66.0.9"), func(f *fibIn) { f.tbid = 100 }), 64, direct | tbid, nil},
		{"table by id, main table route", with(v4("10.88.0.9"), func(f *fibIn) { f.tbid = 100 }), 64, direct | tbid, nil},
		{"table by id, no such table", with(v4("10.66.0.9"), func(f *fibIn) { f.tbid = 999 }), 64, direct | tbid, nil},
		{"table by id, main", with(v4("10.88.0.9"), func(f *fibIn) { f.tbid = 254 }), 64, direct | tbid, nil},
		{"table by id without direct", with(v4("10.88.0.9"), func(f *fibIn) { f.tbid = 100 }), 64, tbid, nil},
		{"source from the route", v4("10.55.0.9"), 64, isrc, nil},
		{"source from the device", v4("10.88.0.9"), 64, isrc, nil},
		{"mark", with(v4("10.88.0.9"), func(f *fibIn) { f.mark = 7 }), 64, mark, nil},
		{"unknown flag", v4("10.77.0.5"), 64, 1 << 6, nil},
		{"unknown flag 1<<31", v4("10.77.0.5"), 64, 1 << 31, nil},
		{"flag above 32 bits", v4("10.77.0.5"), 64, 1 << 32, nil},
		{"plen 63", v4("10.77.0.5"), 63, 0, nil},
		{"plen 0", v4("10.77.0.5"), 0, 0, nil},
		{"plen -1", v4("10.77.0.5"), -1, 0, nil},
		{"plen 64 and bad flag", v4("10.77.0.5"), 64, 1 << 7, nil},
		{"family 0", with(v4("10.77.0.5"), func(f *fibIn) { f.family = 0xff }), 64, 0, nil},
		{"family 3", with(v4("10.77.0.5"), func(f *fibIn) { f.family = 3 }), 64, 0, nil},
		{"unknown device", with(v4("10.77.0.5"), func(f *fibIn) { f.ifindex = 9999 }), 64, 0, nil},
		{"device 0", with(v4("10.77.0.5"), func(f *fibIn) { f.ifindex = 0 }), 64, 0, nil},

		{"v6 direct route", v6("fd00:77::5"), 64, 0, nil},
		{"v6 gateway route", v6("fd00:88::9"), 64, 0, nil},
		{"v6 direct route without neighbour", v6("fd00:77::7"), 64, 0, nil},
		{"v6 gateway route without neighbour", v6("fd00:88:1::9"), 64, 0, nil},
		{"v6 blackhole", v6("fd00:99::1"), 64, 0, nil},
		{"v6 unreachable", v6("fd00:99:1::1"), 64, 0, nil},
		{"v6 prohibit", v6("fd00:99:2::1"), 64, 0, nil},
		{"v6 local destination", v6("fd00:77::1"), 64, 0, nil},
		{"v6 no route", v6("fd00:ee::1"), 64, 0, nil},
		{"v6 link-local destination", v6("fe80::1"), 64, 0, nil},
		{"v6 multicast destination", v6("ff02::1"), 64, 0, nil},
		{"v6 forwarding off", with(v6("fd00:77::5"), func(f *fibIn) { f.ifindex = b }), 64, 0, nil},
		{"v6 forwarding off, output lookup", with(v6("fd00:77::5"), func(f *fibIn) { f.ifindex = b }), 64, output, nil},
		{"v6 tot_len above the device mtu", with(v6("fd00:77::5"), func(f *fibIn) { f.totLen = 1401 }), 64, 0, nil},
		{"v6 tot_len above the route mtu", with(v6("fd00:44::9"), func(f *fibIn) { f.totLen = 1001 }), 64, 0, nil},
		{"v6 skip neighbour", v6("fd00:88:1::9"), 64, skip, nil},
		{"v6 source from the device", v6("fd00:88::9"), 64, isrc, nil},
		{"v6 packet above the device mtu", v6("fd00:77::5"), 64, 0, metaFrameV6(1500, "fd00::1", "fd00::2", 1000, 80)},
	}
}

// TestOracleFibLookup compares bpf_fib_lookup in a tc program, on the
// kernel's routing setup that this test builds: the return code and every
// byte of struct bpf_fib_lookup after the call, for routes through a
// gateway and direct ones, missing neighbours, blackhole, unreachable and
// prohibit routes, local destinations, a device with forwarding off, MTU
// checks, each flag, bad arguments, and the IPv6 variants.
//
// Flags that a kernel does not know give -EINVAL, which the interpreter
// reproduces from the kernel version (fibSkipNeighSince and the other gates);
// a divergence on one release is the evidence for moving a gate.
func TestOracleFibLookup(t *testing.T) {
	n := setupFibNet(t)
	k, _ := RunningKernel()
	for _, tc := range fibCases(n) {
		t.Run(tc.name, func(t *testing.T) {
			frame := tc.frame
			if frame == nil {
				frame = metaTCPFrame
			}
			kr := metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperFibLookup, frame: frame,
				body: fibBody(tc.in.bytes(), tc.plen, tc.flags), env: n.env})
			if kr != nil {
				t.Logf("kernel: %s", fibRetName(int64(kr.slots[0])))
			}
		})
	}
}

// TestOracleFibLookupXDP compares bpf_fib_lookup in an XDP program: a
// success, which also shows the MTU the XDP path returns in mtu_result even
// without tot_len, and a packet length above the MTU, a missing neighbour
// and the forwarding check.
func TestOracleFibLookupXDP(t *testing.T) {
	n := setupFibNet(t)
	k, _ := RunningKernel()
	a, b := n.a.index, n.b.index
	for _, tc := range []struct {
		name  string
		in    fibIn
		flags uint64
	}{
		{"success", fibIn{ifindex: a, src: "10.77.0.1", dst: "10.77.0.5"}, 0},
		{"success through a gateway", fibIn{ifindex: a, src: "10.77.0.1", dst: "10.88.0.9"}, 0},
		{"tot_len above the mtu", fibIn{ifindex: a, src: "10.77.0.1", dst: "10.77.0.5", totLen: 1401}, 0},
		{"no neighbour", fibIn{ifindex: a, src: "10.77.0.1", dst: "10.77.0.7"}, 0},
		{"forwarding off", fibIn{ifindex: b, src: "10.77.0.1", dst: "10.77.0.5"}, 0},
		{"route mtu", fibIn{ifindex: a, src: "10.77.0.1", dst: "10.44.0.9", totLen: 1001}, 0},
		{"v6 success", fibIn{ifindex: a, src: "fd00:77::1", dst: "fd00:77::5"}, 0},
		{"v6 tot_len above the mtu", fibIn{ifindex: a, src: "fd00:77::1", dst: "fd00:77::5", totLen: 1401}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kr := metaRun(t, k, metaCase{typ: progs.TypeXDP, helper: ebpf.HelperFibLookup, frame: metaTCPFrame,
				body: fibBody(tc.in.bytes(), 64, tc.flags), env: n.env, noPacket: true})
			if kr != nil {
				t.Logf("kernel: %s", fibRetName(int64(kr.slots[0])))
			}
		})
	}
}

func fibRetName(r int64) string {
	names := []string{"SUCCESS", "BLACKHOLE", "UNREACHABLE", "PROHIBIT", "NOT_FWDED", "FWD_DISABLED", "UNSUPP_LWT", "NO_NEIGH", "FRAG_NEEDED", "NO_SRC_ADDR"}
	if r >= 0 && int(r) < len(names) {
		return names[r]
	}
	return fmt.Sprint(r)
}

// TestOracleRedirectNeighPeer compares the return value of bpf_redirect_neigh
// and bpf_redirect_peer in a tc test run for good and bad flags and plen. The
// target of the redirect is not visible from a test run; the interpreter's
// unit tests check what it records.
func TestOracleRedirectNeighPeer(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	const params = -32 // the struct bpf_redir_neigh on the stack
	setup := func(family int32) []ebpf.Instruction {
		out := []ebpf.Instruction{ebpf.StW(ebpf.R10, params, family)}
		for off := int16(4); off < 24; off += 4 {
			out = append(out, ebpf.StW(ebpf.R10, params+off, 0x0a000001))
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		family int32
		ifx    int32
		plen   int32
		flags  uint64
		null   bool
	}{
		{"v4 next hop", 2, 1, 20, 0, false},
		{"v6 next hop", 10, 1, 20, 0, false},
		{"unknown family", 7, 1, 20, 0, false},
		{"larger struct", 2, 1, 24, 0, false},
		{"no next hop", 2, 1, 0, 0, true},
		{"unknown device", 2, 9999, 20, 0, false},
		{"device 0", 2, 0, 0, 0, true},
		{"flags 1", 2, 1, 20, 1, false},
		{"flags 1<<32", 2, 1, 20, 1 << 32, false},
		{"plen 19", 2, 1, 19, 0, false},
		{"plen 1", 2, 1, 1, 0, false},
		{"plen -1", 2, 1, -1, 0, false},
		{"flags without next hop", 2, 1, 0, 1, true},
	} {
		t.Run("neigh/"+tc.name, func(t *testing.T) {
			body := setup(tc.family)
			arg := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R1, tc.ifx), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, params)}
			if tc.null {
				arg[1], arg[2] = ebpf.Mov64Imm(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R5, 0)
			}
			arg = append(arg, ebpf.Mov64Imm(ebpf.R3, tc.plen), metaImm64(ebpf.R4, tc.flags))
			body = append(body, metaCall(ebpf.HelperRedirectNeigh, 0, arg...)...)
			metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperRedirectNeigh, frame: metaTCPFrame, body: body, noPacket: true})
		})
	}
	for _, tc := range []struct {
		name  string
		ifx   int32
		flags uint64
	}{
		{"loopback", 1, 0},
		{"unknown device", 9999, 0},
		{"device 0", 0, 0},
		{"flags 1", 1, 1},
		{"flags 1<<32", 1, 1 << 32},
		{"flags 2", 1, 2},
		{"flags 3", 1, 3},
		{"flags 4", 1, 4},
	} {
		t.Run("peer/"+tc.name, func(t *testing.T) {
			body := metaCall(ebpf.HelperRedirectPeer, 0, ebpf.Mov64Imm(ebpf.R1, tc.ifx), metaImm64(ebpf.R2, tc.flags))
			metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperRedirectPeer, frame: metaTCPFrame, body: body, noPacket: true})
		})
	}
}
