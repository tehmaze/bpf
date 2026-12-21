//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// bpf_sk_assign works on a packet that is at tc ingress. The oracle tests of
// this file load one tc program that looks up a listening socket on the
// loopback interface for a fixed address and calls bpf_sk_assign on it, for
// the packets whose UDP destination port is a fixed one, and records the
// helper's result and whether the lookup found the socket in an array map.
// TestOracleSkAssignTestRun runs it with BPF_PROG_TEST_RUN and records what
// the kernel makes of a test run (whether it is "at ingress"); the second
// test attaches the program to the ingress of lo, with a TCX link from 6.6 or
// else a clsact qdisc built with rtnetlink, and sends real datagrams.

const (
	skAssignSlots = 2 * 8

	// slot 0 is the result of bpf_sk_assign, slot 1 is 1 when the lookup
	// found the socket.
)

// skAssignProgram is the tc program. helper is the lookup helper (TCP or UDP
// listener), listenPort the port of the socket to find and matchPort the UDP
// destination port of the packets it acts on.
func skAssignProgram(helper int32, listenPort, matchPort uint16, flags int32) []ebpf.Instruction {
	const (
		r6, r7, r8, r9 = ebpf.R6, ebpf.R7, ebpf.R8, ebpf.R9
		fp             = ebpf.R10
	)
	lo := int32(binary.LittleEndian.Uint32([]byte{127, 0, 0, 1}))
	ports := int32(binary.LittleEndian.Uint32([]byte{0, 1, byte(listenPort >> 8), byte(listenPort)}))
	body := []ebpf.Instruction{
		ebpf.Mov64Reg(r6, ebpf.R1),
		ebpf.StW(fp, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, fp),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JeqImm(ebpf.R0, 0, 0), // to done
		ebpf.Mov64Reg(r9, ebpf.R0),
		// bytes 12 to 37 of the frame: ethertype, protocol, UDP ports
		ebpf.Mov64Reg(ebpf.R1, r6),
		ebpf.Mov64Imm(ebpf.R2, 12),
		ebpf.Mov64Reg(ebpf.R3, fp),
		ebpf.Add64Imm(ebpf.R3, -40),
		ebpf.Mov64Imm(ebpf.R4, 26),
		ebpf.CallImm(ebpf.HelperSkbLoadBytes),
		ebpf.JneImm(ebpf.R0, 0, 0), // to done
		ebpf.LdxH(ebpf.R2, fp, -40),
		ebpf.JneImm(ebpf.R2, 0x0008, 0), // not IPv4
		ebpf.LdxB(ebpf.R2, fp, -40+11),
		ebpf.JneImm(ebpf.R2, 17, 0), // not UDP
		ebpf.LdxH(ebpf.R2, fp, -40+24),
		ebpf.JneImm(ebpf.R2, int32(matchPort>>8|matchPort<<8), 0), // not the port
		ebpf.StW(fp, -64, lo),
		ebpf.StW(fp, -60, lo),
		ebpf.StW(fp, -56, ports),
		ebpf.Mov64Reg(ebpf.R1, r6),
		ebpf.Mov64Reg(ebpf.R2, fp),
		ebpf.Add64Imm(ebpf.R2, -64),
		ebpf.Mov64Imm(ebpf.R3, 12),
		ebpf.Mov64Imm(ebpf.R4, -1), // BPF_F_CURRENT_NETNS
		ebpf.Mov64Imm(ebpf.R5, 0),
		ebpf.CallImm(helper),
		ebpf.JeqImm(ebpf.R0, 0, 0), // to done
		ebpf.Mov64Reg(r7, ebpf.R0),
		ebpf.StW(r9, 8, 1),
		ebpf.Mov64Reg(ebpf.R1, r6),
		ebpf.Mov64Reg(ebpf.R2, r7),
		ebpf.Mov64Imm(ebpf.R3, flags),
		ebpf.CallImm(ebpf.HelperSkAssign),
		ebpf.Mov64Reg(r8, ebpf.R0),
		ebpf.StxDW(r9, r8, 0),
		ebpf.Mov64Reg(ebpf.R1, r7),
		ebpf.CallImm(ebpf.HelperSkRelease),
	}
	// The jumps marked "to done" and the compares land on the final two
	// instructions. Offsets count slots, and a map load takes two.
	slot := make([]int, len(body)+1)
	for i, in := range body {
		slot[i+1] = slot[i] + in.Slots()
	}
	for i, in := range body {
		if in.Op&0x07 == 0x05 && in.Op != ebpf.OpCall && in.Op != ebpf.OpExit {
			body[i].Off = int16(slot[len(body)] - slot[i+1])
		}
	}
	return append(body, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// skAssignFrame is the Ethernet frame the program acts on: a UDP datagram
// from 127.0.0.1 to 127.0.0.1:dport.
func skAssignFrame(sport, dport uint16) []byte {
	b := make([]byte, 14+20+8+1)
	copy(b[0:], []byte{2, 0, 0, 0, 0, 1})
	copy(b[6:], []byte{2, 0, 0, 0, 0, 2})
	b[12], b[13] = 0x08, 0x00
	ip := b[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], 20+8+1)
	copy(ip[12:], []byte{127, 0, 0, 1})
	copy(ip[16:], []byte{127, 0, 0, 1})
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], 8+1)
	return b
}

// skAssignModel runs the program in the interpreter on frame and returns its
// two slots.
func skAssignModel(t *testing.T, prog []ebpf.Instruction, frame []byte, atIngress bool, socks ...*ctx.Socket) (slots [2]uint64, s *ctx.SKB) {
	t.Helper()
	arr := maps.NewArray(skAssignSlots, 1)
	vm, err := ebpf.New(prog, ebpf.WithMaps(arr))
	if err != nil {
		t.Fatal(err)
	}
	s = ctx.NewSKB(progs.TypeSchedCLS, frame)
	s.AtIngress = atIngress
	if _, err := vm.RunContext(s, &ctx.Env{Sockets: socks}); err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	v := arr.Lookup(make([]byte, 4))
	return [2]uint64{binary.LittleEndian.Uint64(v), binary.LittleEndian.Uint64(v[8:])}, s
}

func loadSkAssign(t *testing.T, prog []ebpf.Instruction) (*Program, *kmap) {
	t.Helper()
	spec := ProgramSpec{
		Type: ProgSchedCLS, Instructions: prog,
		Maps: []MapSpec{{Name: "assign", Type: maps.TypeArray, KeySize: 4, ValueSize: skAssignSlots, MaxEntries: 1}},
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("kernel refused the program: %v\n%s", res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, &kmap{fd: p.maps[0], keySize: 4, valueSize: skAssignSlots}
}

func skAssignKernelSlots(t *testing.T, m *kmap) [2]uint64 {
	t.Helper()
	b, errno := m.lookup(make([]byte, 4), skAssignSlots)
	if errno != 0 {
		t.Fatalf("reading the map: %v", errno)
	}
	return [2]uint64{binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])}
}

func needSkAssign(t *testing.T) {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if since, ok := ebpf.HelperSince(ebpf.HelperSkAssign); ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no bpf_sk_assign", k)
	}
	upLoopback(t)
}

// TestOracleSkAssignTestRun runs the sk_assign program with BPF_PROG_TEST_RUN
// for a TCP listener, a UDP socket and a nonzero flags argument, and compares
// the slots with the interpreter's. The kernel's test run decides whether a
// run is at tc ingress: when it answers -EOPNOTSUPP, the interpreter must too
// with ctx.SKB.AtIngress unset, and the case that follows the ingress rules
// (flags before ingress) must give -EINVAL. The kernel's answer is logged
// as the fact for ctx.SKB.AtIngress's default.
func TestOracleSkAssignTestRun(t *testing.T) {
	needSkAssign(t)
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	tcpPort := uint16(lis.Addr().(*net.TCPAddr).Port)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	udpPort := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	tcpSock := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP,
		LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: tcpPort, State: ctx.TCPListen}
	udpSock := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockDgram, Protocol: ctx.ProtoUDP,
		LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: udpPort, State: ctx.TCPClose}

	const match = 41999
	frame := skAssignFrame(5555, match)
	for _, tc := range []struct {
		name   string
		helper int32
		port   uint16
		flags  int32
	}{
		{"tcp listener", ebpf.HelperSkLookupTCP, tcpPort, 0},
		{"udp socket", ebpf.HelperSkLookupUDP, udpPort, 0},
		{"flags", ebpf.HelperSkLookupUDP, udpPort, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog := skAssignProgram(tc.helper, tc.port, match, tc.flags)
			p, m := loadSkAssign(t, prog)
			if _, err := p.TestRunWith(TestRunOptions{Data: frame, Repeat: 1}); err != nil {
				t.Skipf("kernel cannot test-run a tc program: %v", err)
			}
			kernel := skAssignKernelSlots(t, m)
			notIngress := int64(kernel[0]) == -int64(syscall.EOPNOTSUPP)
			t.Logf("kernel %v: found %d, bpf_sk_assign = %d (at ingress: %v)", mustKernel(), kernel[1], int64(kernel[0]), !notIngress)
			model, _ := skAssignModel(t, prog, frame, !notIngress, tcpSock, udpSock)
			if model != kernel {
				t.Errorf("the interpreter has slots %v, the kernel %v", model, kernel)
			}
		})
	}
}

func mustKernel() any {
	k, _ := RunningKernel()
	return k
}

// Constants of rtnetlink for the tc filter.
const (
	rtmNewQdisc  = 36
	rtmDelQdisc  = 37
	rtmNewFilter = 44

	tcaKind    = 1
	tcaOptions = 2

	tcaBPFFD    = 6
	tcaBPFName  = 7
	tcaBPFFlags = 8

	tcaBPFFlagActDirect = 1

	tcHClsact     = 0xfffffff1
	tcHMinIngress = 0xfffffff2
)

func tcAttr(typ uint16, data []byte) []byte {
	n := 4 + len(data)
	b := make([]byte, (n+3)&^3)
	binary.LittleEndian.PutUint16(b, uint16(n))
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func tcU32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// tcRequest sends one rtnetlink request with a tcmsg for the loopback device
// and returns the errno of the acknowledgement.
func tcRequest(typ, flags uint16, handle, parent, info uint32, attrs ...[]byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	msg := make([]byte, 16+20)
	binary.LittleEndian.PutUint16(msg[4:], typ)
	binary.LittleEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	binary.LittleEndian.PutUint32(msg[16+4:], 1) // ifindex of lo
	binary.LittleEndian.PutUint32(msg[16+8:], handle)
	binary.LittleEndian.PutUint32(msg[16+12:], parent)
	binary.LittleEndian.PutUint32(msg[16+16:], info)
	for _, a := range attrs {
		msg = append(msg, a...)
	}
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n >= 20 && binary.LittleEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
		if e := int32(binary.LittleEndian.Uint32(buf[16:])); e != 0 {
			return syscall.Errno(-e)
		}
	}
	return nil
}

// attachTCIngress adds a clsact qdisc to lo and the program as a direct-action
// bpf filter at ingress, and removes the qdisc (and with it the filter) when
// the test ends. A kernel without clsact or cls_bpf skips the test.
func attachTCIngress(t *testing.T, p *Program) {
	t.Helper()
	err := tcRequest(rtmNewQdisc, unix.NLM_F_CREATE|unix.NLM_F_EXCL, 0xffff0000, tcHClsact, 0, tcAttr(tcaKind, []byte("clsact\x00")))
	if err != nil && !errors.Is(err, syscall.EEXIST) {
		t.Skipf("cannot add a clsact qdisc to lo: %v", err)
	}
	t.Cleanup(func() {
		_ = tcRequest(rtmDelQdisc, 0, 0xffff0000, tcHClsact, 0, tcAttr(tcaKind, []byte("clsact\x00")))
	})
	opts := append(tcAttr(tcaBPFFD, tcU32(uint32(p.fd))), tcAttr(tcaBPFName, []byte("assign\x00"))...)
	opts = append(opts, tcAttr(tcaBPFFlags, tcU32(tcaBPFFlagActDirect))...)
	info := uint32(1)<<16 | uint32(unix.ETH_P_ALL>>8|unix.ETH_P_ALL<<8)&0xffff
	err = tcRequest(rtmNewFilter, unix.NLM_F_CREATE, 0, tcHMinIngress, info,
		tcAttr(tcaKind, []byte("bpf\x00")), tcAttr(tcaOptions, opts))
	if err != nil {
		t.Skipf("cannot add a bpf filter at ingress: %v", err)
	}
}

// attachTCXIngress is the attach type of a TCX link at ingress (BPF_TCX_INGRESS,
// Linux 6.6): it needs no qdisc, so it works on kernels built without clsact.
const attachTCXIngress = 46

// tcxSince is the first release with TCX links.
var tcxSince = bpf.KernelVersion{Major: 6, Minor: 6}

// attachTCX links the program at the ingress of lo with BPF_LINK_CREATE and
// closes the link when the test ends. It reports false when the kernel is
// older than 6.6, and skips the test when the kernel refuses the link.
func attachTCX(t *testing.T, p *Program) bool {
	t.Helper()
	if k, _ := RunningKernel(); !k.AtLeast(tcxSince) {
		return false
	}
	attr := bpfLinkCreateAttr{ProgFD: uint32(p.fd), TargetFD: 1, AttachType: attachTCXIngress} //nolint:gosec // descriptor, ifindex of lo
	fd, errno := bpfSyscall(unix.BPF_LINK_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		t.Skipf("cannot link the program at tcx ingress of lo: %v", errno)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return true
}

// TestOracleSkAssignIngress attaches the program at the ingress of lo, with a
// TCX link from Linux 6.6 and otherwise a clsact qdisc, and sends datagrams to a port nothing listens on. With
// flags 0 the program assigns the datagram to a UDP socket bound to another
// port, and that socket receives it; with a nonzero flags argument the
// helper fails with -EINVAL and nothing is delivered. The interpreter, set
// to be at ingress, must give the same helper results.
func TestOracleSkAssignIngress(t *testing.T) {
	needSkAssign(t)
	rx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rx.Close() }()
	rxPort := uint16(rx.LocalAddr().(*net.UDPAddr).Port)
	rxSock := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockDgram, Protocol: ctx.ProtoUDP,
		LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: rxPort, State: ctx.TCPClose}
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	match := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	for _, tc := range []struct {
		name    string
		flags   int32
		deliver bool
	}{
		{"assign", 0, true},
		{"flags", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog := skAssignProgram(ebpf.HelperSkLookupUDP, rxPort, match, tc.flags)
			p, m := loadSkAssign(t, prog)
			if !attachTCX(t, p) {
				attachTCIngress(t, p)
			}

			tx, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(match)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Close() }()
			if _, err := tx.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			_ = rx.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 16)
			n, _, rerr := rx.ReadFrom(buf)
			if delivered := rerr == nil && n == 1; delivered != tc.deliver {
				t.Errorf("delivered = %v (%v), want %v", delivered, rerr, tc.deliver)
			}

			kernel := skAssignKernelSlots(t, m)
			sport := uint16(tx.LocalAddr().(*net.UDPAddr).Port)
			model, s := skAssignModel(t, prog, skAssignFrame(sport, match), true, rxSock)
			if model != kernel {
				t.Errorf("the interpreter has slots %v, the kernel %v", model, kernel)
			}
			if (s.Assigned != nil) != tc.deliver {
				t.Errorf("the interpreter assigned %v, want delivery %v", s.Assigned, tc.deliver)
			}
		})
	}
}
