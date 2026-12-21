//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// sockField is one field of struct bpf_sock or struct bpf_tcp_sock that the
// oracle program copies into the result map.
type sockField struct {
	name string
	off  int16
	size ebpf.Size

	// set stores the kernel's value of a tcp_sock field in the
	// interpreter's socket (nil for bpf_sock fields).
	set func(*ctx.TCPInfo, uint64)
}

// width is the size of the field in bytes.
func (f sockField) width() int {
	switch f.size {
	case ebpf.SizeB:
		return 1
	case ebpf.SizeH:
		return 2
	case ebpf.SizeW:
		return 4
	}
	return 8
}

var bpfSockFields = []sockField{
	{name: "bound_dev_if", off: 0, size: ebpf.SizeW},
	{name: "family", off: 4, size: ebpf.SizeW},
	{name: "type", off: 8, size: ebpf.SizeW},
	{name: "protocol", off: 12, size: ebpf.SizeW},
	{name: "mark", off: 16, size: ebpf.SizeW},
	{name: "priority", off: 20, size: ebpf.SizeW},
	{name: "src_ip4", off: 24, size: ebpf.SizeW},
	{name: "src_ip6[0]", off: 28, size: ebpf.SizeW},
	{name: "src_ip6[1]", off: 32, size: ebpf.SizeW},
	{name: "src_ip6[2]", off: 36, size: ebpf.SizeW},
	{name: "src_ip6[3]", off: 40, size: ebpf.SizeW},
	{name: "src_port", off: 44, size: ebpf.SizeW},
	{name: "dst_port", off: 48, size: ebpf.SizeH},
	{name: "dst_ip4", off: 52, size: ebpf.SizeW},
	{name: "dst_ip6[0]", off: 56, size: ebpf.SizeW},
	{name: "dst_ip6[1]", off: 60, size: ebpf.SizeW},
	{name: "dst_ip6[2]", off: 64, size: ebpf.SizeW},
	{name: "dst_ip6[3]", off: 68, size: ebpf.SizeW},
	{name: "state", off: 72, size: ebpf.SizeW},
	{name: "rx_queue_mapping", off: 76, size: ebpf.SizeW},
}

var bpfTCPSockFields = []sockField{
	{"snd_cwnd", 0, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SndCwnd = uint32(v) }},
	{"srtt_us", 4, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SrttUs = uint32(v) }},
	{"rtt_min", 8, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.RttMin = uint32(v) }},
	{"snd_ssthresh", 12, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SndSsthresh = uint32(v) }},
	{"rcv_nxt", 16, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.RcvNxt = uint32(v) }},
	{"snd_nxt", 20, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SndNxt = uint32(v) }},
	{"snd_una", 24, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SndUna = uint32(v) }},
	{"mss_cache", 28, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.MssCache = uint32(v) }},
	{"ecn_flags", 32, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.EcnFlags = uint32(v) }},
	{"rate_delivered", 36, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.RateDelivered = uint32(v) }},
	{"rate_interval_us", 40, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.RateIntervalUs = uint32(v) }},
	{"packets_out", 44, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.PacketsOut = uint32(v) }},
	{"retrans_out", 48, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.RetransOut = uint32(v) }},
	{"total_retrans", 52, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.TotalRetrans = uint32(v) }},
	{"segs_in", 56, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SegsIn = uint32(v) }},
	{"data_segs_in", 60, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.DataSegsIn = uint32(v) }},
	{"segs_out", 64, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SegsOut = uint32(v) }},
	{"data_segs_out", 68, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.DataSegsOut = uint32(v) }},
	{"lost_out", 72, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.LostOut = uint32(v) }},
	{"sacked_out", 76, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.SackedOut = uint32(v) }},
	{"bytes_received", 80, ebpf.SizeDW, func(i *ctx.TCPInfo, v uint64) { i.BytesReceived = v }},
	{"bytes_acked", 88, ebpf.SizeDW, func(i *ctx.TCPInfo, v uint64) { i.BytesAcked = v }},
	{"dsack_dups", 96, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.DsackDups = uint32(v) }},
	{"delivered", 100, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.Delivered = uint32(v) }},
	{"delivered_ce", 104, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.DeliveredCE = uint32(v) }},
	{"icsk_retransmits", 108, ebpf.SizeW, func(i *ctx.TCPInfo, v uint64) { i.IcskRetransmits = uint32(v) }},
}

// Slots of the result map, 8 bytes each. The first ones say which helper
// results were not NULL; the fields follow.
const (
	slotLookup   = iota // the lookup found a socket
	slotFull            // bpf_sk_fullsock gave a socket
	slotTCP             // bpf_tcp_sock gave a socket
	slotListener        // bpf_get_listener_sock gave a socket
	slotListenerState
	slotToTCP // bpf_skc_to_tcp_sock gave a pointer
	slotFirstField
)

const (
	curNetNS = ^uint64(0)
)

// sockProgram describes the program of one oracle case.
type sockProgram struct {
	helper int32
	tuple  []byte // at most 48 bytes
	size   int32
	netns  uint64
	flags  int32

	// drop names the fields the program leaves out: the kernel's verifier
	// refuses some on a release whose struct is smaller.
	drop map[string]bool

	// full, tcpSock, listener and toTCP say which follow-up helpers the
	// program calls: the kernel's release decides.
	full, tcpSock, listener, toTCP bool
}

func (p *sockProgram) valueSize() int {
	return 8 * (slotFirstField + len(bpfSockFields) + len(bpfTCPSockFields))
}

func slotsOf(insns []ebpf.Instruction) int {
	n := 0
	for _, i := range insns {
		n++
		if i.Op == ebpf.OpLdImm64 {
			n++
		}
	}
	return n
}

// skip returns the instruction "if r op imm goto over body".
func skipIf(jmp func(ebpf.Register, int32, int16) ebpf.Instruction, r ebpf.Register, imm int32, body []ebpf.Instruction) ebpf.Instruction {
	return jmp(r, imm, int16(slotsOf(body)))
}

func concat(parts ...[]ebpf.Instruction) []ebpf.Instruction {
	var out []ebpf.Instruction
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func one(i ebpf.Instruction) []ebpf.Instruction { return []ebpf.Instruction{i} }

// flag stores 1 in the slot (r9 is the map value).
func flagSlot(slot int) []ebpf.Instruction {
	return one(ebpf.StDW(ebpf.R9, int16(8*slot), 1))
}

// copyFields copies the fields of the struct r (a socket pointer) into the
// slots from first; tmp is a scratch register.
func copyFields(r ebpf.Register, fields []sockField, first int, drop map[string]bool) []ebpf.Instruction {
	var out []ebpf.Instruction
	for i, f := range fields {
		if drop[f.name] {
			continue
		}
		var ld ebpf.Instruction
		switch f.size {
		case ebpf.SizeB:
			ld = ebpf.LdxB(ebpf.R2, r, f.off)
		case ebpf.SizeH:
			ld = ebpf.LdxH(ebpf.R2, r, f.off)
		case ebpf.SizeW:
			ld = ebpf.LdxW(ebpf.R2, r, f.off)
		default:
			ld = ebpf.LdxDW(ebpf.R2, r, f.off)
		}
		out = append(out, ld, ebpf.StxDW(ebpf.R9, ebpf.R2, int16(8*(first+i))))
	}
	return out
}

// build assembles the program: r6 is the context, r7 the lookup result, r8
// the full socket and r9 the result map value.
func (p *sockProgram) build() []ebpf.Instruction {
	var tuple []ebpf.Instruction
	buf := make([]byte, 48)
	copy(buf, p.tuple)
	for i := 0; i < 48; i += 4 {
		tuple = append(tuple, ebpf.StW(ebpf.R10, int16(-48+i), int32(binary.LittleEndian.Uint32(buf[i:]))))
	}
	head := concat(
		one(ebpf.Mov64Reg(ebpf.R6, ebpf.R1)),
		tuple,
		one(ebpf.StW(ebpf.R10, -52, 0)),
		one(ebpf.LdMapFD(ebpf.R1, 0)),
		one(ebpf.Mov64Reg(ebpf.R2, ebpf.R10)),
		one(ebpf.Add64Imm(ebpf.R2, -52)),
		one(ebpf.CallImm(ebpf.HelperMapLookupElem)),
	)
	// A NULL map value ends the program: three more instructions.
	exitOK := concat(one(ebpf.Mov64Imm(ebpf.R0, 0)), one(ebpf.Exit()))
	head = append(head, ebpf.JneImm(ebpf.R0, 0, int16(slotsOf(exitOK))))
	head = append(head, exitOK...)
	head = append(head,
		ebpf.Mov64Reg(ebpf.R9, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -48),
		ebpf.Mov64Imm(ebpf.R3, p.size),
		ebpf.LdImm64(ebpf.R4, p.netns),
		ebpf.Mov64Imm(ebpf.R5, p.flags),
		ebpf.CallImm(p.helper),
		ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
	)

	// The body runs when the lookup found a socket.
	var body []ebpf.Instruction
	body = append(body, flagSlot(slotLookup)...)

	// The full socket, and the fields read through it.
	var viaFull []ebpf.Instruction
	viaFull = append(viaFull, flagSlot(slotFull)...)
	viaFull = append(viaFull, copyFields(ebpf.R8, bpfSockFields, slotFirstField, p.drop)...)
	if p.tcpSock {
		var viaTCP []ebpf.Instruction
		viaTCP = append(viaTCP, flagSlot(slotTCP)...)
		viaTCP = append(viaTCP, copyFields(ebpf.R0, bpfTCPSockFields, slotFirstField+len(bpfSockFields), p.drop)...)
		viaFull = append(viaFull, ebpf.Mov64Reg(ebpf.R1, ebpf.R8), ebpf.CallImm(ebpf.HelperTCPSock))
		viaFull = append(viaFull, skipIf(ebpf.JeqImm, ebpf.R0, 0, viaTCP))
		viaFull = append(viaFull, viaTCP...)
	}
	if p.full {
		body = append(body, ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkFullsock), ebpf.Mov64Reg(ebpf.R8, ebpf.R0))
		body = append(body, skipIf(ebpf.JeqImm, ebpf.R8, 0, viaFull))
		body = append(body, viaFull...)
	} else {
		// Before 5.1 the lookup result is the full socket.
		body = append(body, ebpf.Mov64Reg(ebpf.R8, ebpf.R7))
		body = append(body, viaFull...)
	}
	if p.listener {
		inner := concat(flagSlot(slotListener), one(ebpf.LdxW(ebpf.R2, ebpf.R0, 72)), one(ebpf.StxDW(ebpf.R9, ebpf.R2, 8*slotListenerState)))
		body = append(body, ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperGetListenerSock))
		body = append(body, skipIf(ebpf.JeqImm, ebpf.R0, 0, inner))
		body = append(body, inner...)
	}
	if p.toTCP {
		body = append(body, ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkcToTCPSock))
		body = append(body, skipIf(ebpf.JeqImm, ebpf.R0, 0, flagSlot(slotToTCP)))
		body = append(body, flagSlot(slotToTCP)...)
	}
	body = append(body, ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkRelease))

	out := append(head, skipIf(ebpf.JeqImm, ebpf.R7, 0, body))
	out = append(out, body...)
	return append(out, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// sockLogOffset parses the struct, offset and size of a refused access.
var sockLogOffset = regexp.MustCompile(`invalid (\w+) access off=(\d+) size=(\d+)`)

// loadSockProgram loads p and, when the verifier refuses a field access
// because this kernel's struct is smaller, leaves that field out and tries
// again; the names of the left out fields are in p.drop.
func loadSockProgram(t *testing.T, p *sockProgram) *Program {
	t.Helper()
	for range 64 {
		prg, res, err := LoadProgram(ProgramSpec{
			Type: progs.TypeSchedCLS, Name: "sockoracle", Instructions: p.build(),
			Maps: []MapSpec{{Name: "res", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(p.valueSize()), MaxEntries: 1}},
		})
		if err == nil && prg != nil {
			return prg
		}
		m := sockLogOffset.FindStringSubmatch(res.Log)
		if m == nil {
			t.Fatalf("load: %v\n%s", err, res.Log)
		}
		off, _ := strconv.Atoi(m[2])
		list := bpfSockFields
		if m[1] == "tcp_sock" {
			list = bpfTCPSockFields
		}
		found := false
		for _, f := range list {
			if int(f.off) <= off && off < int(f.off)+f.width() && !p.drop[f.name] {
				p.drop[f.name] = true
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("load refused %s access at %s but no field is there: %v\n%s", m[1], m[2], err, res.Log)
		}
	}
	t.Fatal("too many refused fields")
	return nil
}

// frame is a minimal Ethernet frame for the tc test run.
var sockFrame = func() []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	return b
}()

// kernelSlots runs the program in the kernel and returns its result slots.
func kernelSlots(t *testing.T, p *sockProgram) ([]uint64, error) {
	t.Helper()
	prg := loadSockProgram(t, p)
	defer func() { _ = prg.Close() }()
	// A signal can interrupt the run before the program starts; retry.
	var err error
	for range 5 {
		if _, err = prg.TestRun(sockFrame, 1); !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	km := &kmap{fd: prg.maps[0], keySize: 4, valueSize: uint32(p.valueSize())}
	raw, errno := km.lookup(make([]byte, 4), p.valueSize())
	if errno != 0 {
		t.Fatalf("read result map: %v", errno)
	}
	out := make([]uint64, len(raw)/8)
	for i := range out {
		out[i] = binary.NativeEndian.Uint64(raw[8*i:])
	}
	return out, nil
}

// oursSlots runs the same program in the interpreter against env.
func oursSlots(t *testing.T, p *sockProgram, env *ctx.Env) []uint64 {
	t.Helper()
	m := maps.NewArray(uint32(p.valueSize()), 1)
	vm, err := ebpf.New(p.build(), ebpf.WithMaps(m))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(ctx.NewSKB(progs.TypeSchedCLS, sockFrame), env); err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	raw := m.Lookup(make([]byte, 4))
	out := make([]uint64, len(raw)/8)
	for i := range out {
		out[i] = binary.NativeEndian.Uint64(raw[8*i:])
	}
	return out
}

// newSockProgram returns a program for the kernel's helper set.
func newSockProgram(k bpf.KernelVersion, helper int32, tuple []byte, size int32, netns uint64, flags int32) *sockProgram {
	has := func(id int32) bool {
		since, ok := ebpf.HelperSince(id)
		return ok && k.AtLeast(since)
	}
	return &sockProgram{
		helper: helper, tuple: tuple, size: size, netns: netns, flags: flags,
		drop: map[string]bool{},
		full: has(ebpf.HelperSkFullsock), tcpSock: has(ebpf.HelperTCPSock) && has(ebpf.HelperSkFullsock),
		listener: has(ebpf.HelperGetListenerSock), toTCP: has(ebpf.HelperSkcToTCPSock),
	}
}

func tupleBytes(src netip.AddrPort, dst netip.AddrPort) []byte {
	b := make([]byte, 12)
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(b, s[:])
	copy(b[4:], d[:])
	binary.BigEndian.PutUint16(b[8:], src.Port())
	binary.BigEndian.PutUint16(b[10:], dst.Port())
	return b
}

func ap(a net.Addr) netip.AddrPort {
	var p netip.AddrPort
	switch v := a.(type) {
	case *net.TCPAddr:
		p = v.AddrPort()
	case *net.UDPAddr:
		p = v.AddrPort()
	default:
		panic("address type")
	}
	// IPv4 addresses held in 16 bytes (net.IPv4zero) come back mapped.
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

// realSocket describes a socket of this process as the interpreter's table
// wants it. The counters and the rx queue are filled by calibrate.
func realSocket(local, remote net.Addr, tcp bool, state uint32) *ctx.Socket {
	s := &ctx.Socket{Family: ctx.AFInet, State: state, Addr: 0xffff888000001000}
	l := ap(local)
	s.LocalIP, s.LocalPort = l.Addr(), l.Port()
	if remote != nil {
		r := ap(remote)
		s.RemoteIP, s.RemotePort = r.Addr(), r.Port()
	}
	if tcp {
		s.Type, s.Protocol = ctx.SockStream, ctx.ProtoTCP
	} else {
		s.Type, s.Protocol = ctx.SockDgram, ctx.ProtoUDP
	}
	return s
}

// upLoopback sets IFF_UP and IFF_RUNNING on "lo": the disposable VM does not
// bring the interface up, and without it connect fails with ENETUNREACH.
func upLoopback(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("bringing up lo: socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	req, err := unix.NewIfreq("lo")
	if err != nil {
		t.Fatalf("bringing up lo: %v", err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
		t.Fatalf("bringing up lo: SIOCGIFFLAGS: %v", err)
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req); err != nil {
		t.Fatalf("bringing up lo: SIOCSIFFLAGS (needs CAP_NET_ADMIN): %v", err)
	}
}

// TestOracleSockLookup compares the socket helpers with the kernel's on real
// sockets: a listener, an established connection (both ends), a wildcard
// listener, a time-wait socket and UDP sockets. For each lookup, the
// kernel's program and the interpreter's run the same instructions; every
// slot must agree.
//
// The interpreter cannot know the tcp_sock counters and the receive queue
// of the kernel's sockets. Each socket is looked up once by its own address
// pair first, and what the kernel reports for those fields goes into the
// interpreter's table; the later cases then check where the fields are, and
// that the right socket is chosen.
func TestOracleSockLookup(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	since, ok := ebpf.HelperSince(ebpf.HelperSkLookupTCP)
	if ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no bpf_sk_lookup_tcp", k)
	}

	upLoopback(t)
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer func() { _ = lis.Close() }()
	wild, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer func() { _ = wild.Close() }()
	cli, err := net.Dial("tcp4", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	srv, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	// The side that closes first ends up in TIME_WAIT.
	twCli, err := net.Dial("tcp4", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	twSrv, err := lis.Accept()
	if err != nil {
		t.Fatal(err)
	}
	twLocal, twRemote := twCli.LocalAddr(), twCli.RemoteAddr()
	_ = twCli.Close()
	_ = twSrv.Close()

	udpBound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("udp: %v", err)
	}
	defer func() { _ = udpBound.Close() }()
	udpWild, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Skipf("udp: %v", err)
	}
	defer func() { _ = udpWild.Close() }()
	udpConn, err := net.DialUDP("udp4", nil, udpBound.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("udp: %v", err)
	}
	defer func() { _ = udpConn.Close() }()

	listener := realSocket(lis.Addr(), nil, true, ctx.TCPListen)
	wildL := realSocket(wild.Addr(), nil, true, ctx.TCPListen)
	client := realSocket(cli.LocalAddr(), cli.RemoteAddr(), true, ctx.TCPEstablished)
	server := realSocket(srv.LocalAddr(), srv.RemoteAddr(), true, ctx.TCPEstablished)
	timeWait := realSocket(twLocal, twRemote, true, ctx.TCPTimeWait)
	uBound := realSocket(udpBound.LocalAddr(), nil, false, ctx.TCPClose)
	uWild := realSocket(udpWild.LocalAddr(), nil, false, ctx.TCPClose)
	uConn := realSocket(udpConn.LocalAddr(), udpConn.RemoteAddr(), false, ctx.TCPEstablished)
	table := []*ctx.Socket{listener, wildL, client, server, timeWait, uBound, uWild, uConn}

	// calibrate fills the fields that the interpreter cannot know.
	calibrate := func(name string, s *ctx.Socket, helper int32) {
		t.Helper()
		src := netip.MustParseAddrPort("203.0.113.9:4")
		if s.RemoteIP.IsValid() {
			src = netip.AddrPortFrom(s.RemoteIP, s.RemotePort)
		}
		tuple := tupleBytes(src, netip.AddrPortFrom(s.LocalIP, s.LocalPort))
		kp := newSockProgram(k, helper, tuple, 12, curNetNS, 0)
		slots, err := kernelSlots(t, kp)
		dropped := kp.drop
		if err != nil {
			t.Skipf("BPF_PROG_TEST_RUN of sched_cls: %v", err)
		}
		if slots[slotLookup] == 0 {
			t.Errorf("%s: the kernel does not find the socket by its own tuple", name)
			return
		}
		for i, f := range bpfSockFields {
			if f.name == "rx_queue_mapping" && !dropped[f.name] {
				s.RxQueueMapping = int32(slots[slotFirstField+i])
			}
		}
		if s.Protocol == ctx.ProtoTCP {
			for i, f := range bpfTCPSockFields {
				if !dropped[f.name] {
					f.set(&s.TCP, slots[slotFirstField+len(bpfSockFields)+i])
				}
			}
		}
	}
	calibrate("listener", listener, ebpf.HelperSkLookupTCP)
	calibrate("wildcard listener", wildL, ebpf.HelperSkLookupTCP)
	calibrate("client", client, ebpf.HelperSkLookupTCP)
	calibrate("server", server, ebpf.HelperSkLookupTCP)
	calibrate("udp bound", uBound, ebpf.HelperSkLookupUDP)
	calibrate("udp wildcard", uWild, ebpf.HelperSkLookupUDP)
	calibrate("udp connected", uConn, ebpf.HelperSkLookupUDP)
	// The other socket of a pair may not have been looked up by its own
	// tuple, so the table holds what the calibration saw.
	env := &ctx.Env{Sockets: table}

	pair := func(s *ctx.Socket) []byte { // the tuple a packet for s carries
		return tupleBytes(netip.AddrPortFrom(s.RemoteIP, s.RemotePort), netip.AddrPortFrom(s.LocalIP, s.LocalPort))
	}
	from := func(a string, dst netip.AddrPort) []byte {
		return tupleBytes(netip.MustParseAddrPort(a), dst)
	}
	lAddr := ap(lis.Addr())
	wAddr := ap(wild.Addr())
	uAddr := ap(udpBound.LocalAddr())
	uwAddr := ap(udpWild.LocalAddr())
	good := from("203.0.113.9:4", lAddr)
	ipv6 := make([]byte, 36) // ::ffff:127.0.0.1 and ::1
	ipv6[10], ipv6[11] = 0xff, 0xff
	copy(ipv6[12:], []byte{127, 0, 0, 1})
	ipv6[31] = 1
	binary.BigEndian.PutUint16(ipv6[32:], 4)
	binary.BigEndian.PutUint16(ipv6[34:], lAddr.Port())

	type lookupCase struct {
		name   string
		helper int32
		tuple  []byte
		size   int32
		netns  uint64
		flags  int32
	}
	var cases []lookupCase
	add := func(name string, helper int32, tuple []byte) {
		cases = append(cases, lookupCase{name, helper, tuple, int32(len(tuple)), curNetNS, 0})
	}
	for _, h := range []struct {
		name string
		id   int32
	}{{"sk_lookup_tcp", ebpf.HelperSkLookupTCP}, {"skc_lookup_tcp", ebpf.HelperSkcLookupTCP}} {
		add(h.name+"/established server end", h.id, pair(server))
		add(h.name+"/established client end", h.id, pair(client))
		add(h.name+"/listener, any peer", h.id, good)
		add(h.name+"/listener, peer with the client's address but another port", h.id, from("127.0.0.1:1", lAddr))
		add(h.name+"/wildcard listener on another local address", h.id, from("203.0.113.9:4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), wAddr.Port())))
		add(h.name+"/no listener on the port", h.id, from("203.0.113.9:4", netip.MustParseAddrPort("127.0.0.1:1")))
		add(h.name+"/listener port, other address", h.id, from("203.0.113.9:4", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), lAddr.Port())))
		add(h.name+"/time-wait socket", h.id, pair(timeWait))
		add(h.name+"/ipv6 tuple", h.id, ipv6)
	}
	add("sk_lookup_udp/bound socket", ebpf.HelperSkLookupUDP, from("203.0.113.9:4", uAddr))
	add("sk_lookup_udp/connected socket's peer", ebpf.HelperSkLookupUDP, pair(uConn))
	add("sk_lookup_udp/connected socket, other source", ebpf.HelperSkLookupUDP, from("203.0.113.9:4", uAddr))
	add("sk_lookup_udp/wildcard socket", ebpf.HelperSkLookupUDP, from("203.0.113.9:4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), uwAddr.Port())))
	add("sk_lookup_udp/no socket", ebpf.HelperSkLookupUDP, from("203.0.113.9:4", netip.MustParseAddrPort("127.0.0.1:1")))
	add("sk_lookup_udp/tcp port", ebpf.HelperSkLookupUDP, good)
	add("sk_lookup_tcp/udp port", ebpf.HelperSkLookupTCP, from("203.0.113.9:4", uAddr))
	// Arguments.
	for _, size := range []int32{8, 16, 24, 36, 40} {
		cases = append(cases, lookupCase{fmt.Sprintf("sk_lookup_tcp/tuple size %d", size), ebpf.HelperSkLookupTCP, good, size, curNetNS, 0})
	}
	for _, flags := range []int32{1, 2, -1} {
		cases = append(cases, lookupCase{fmt.Sprintf("sk_lookup_tcp/flags %d", flags), ebpf.HelperSkLookupTCP, good, 12, curNetNS, flags})
	}
	for _, netns := range []uint64{0, 1, 7, 0x7fffffff, 0x80000000, 0x80000001, 1 << 32, 1<<32 | 5, ^uint64(0) - 1} {
		cases = append(cases, lookupCase{fmt.Sprintf("sk_lookup_tcp/netns %#x", netns), ebpf.HelperSkLookupTCP, good, 12, netns, 0})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			since, _ := ebpf.HelperSince(tc.helper)
			if !k.AtLeast(since) {
				t.Skipf("kernel %v has no helper %d (since %v)", k, tc.helper, since)
			}
			if tc.tuple != nil && int(tc.size) > len(tc.tuple) {
				// A larger size reads the zeroed rest of the stack buffer.
				tc.tuple = append(append([]byte(nil), tc.tuple...), make([]byte, int(tc.size)-len(tc.tuple))...)
			}
			kp := newSockProgram(k, tc.helper, tc.tuple, tc.size, tc.netns, tc.flags)
			kslots, err := kernelSlots(t, kp)
			dropped := kp.drop
			if err != nil {
				t.Skipf("BPF_PROG_TEST_RUN of sched_cls: %v", err)
			}
			// The interpreter runs the program with the fields that the
			// kernel's verifier accepted.
			oslots := oursSlots(t, kp, env)
			names := slotNames(kp)
			for i := range kslots {
				name := names[i]
				if i >= slotFirstField && dropped[name] {
					continue
				}
				if i >= slotFirstField && name == "" {
					continue
				}
				kv, ov := kslots[i], oslots[i]
				if name == "bpf_sock.rx_queue_mapping" {
					// The kernel's rewritten load writes a 64-bit -1 for "no
					// queue"; a load from our byte image zero-extends. Only
					// the low 32 bits (the __s32 field) are comparable.
					kv, ov = uint64(uint32(kv)), uint64(uint32(ov))
				}
				if kv != ov {
					t.Errorf("%s: kernel %#x, interpreter %#x", name, kv, ov)
				}
			}
			t.Logf("kernel: found=%d full=%d tcp=%d listener=%d toTCP=%d", kslots[slotLookup], kslots[slotFull], kslots[slotTCP], kslots[slotListener], kslots[slotToTCP])
		})
	}

	// bpf_sk_release always returns 0, and the verifier is what refuses a
	// release of NULL: the interpreter's behaviour for the run is fixed by
	// the helper table of the program above, which calls it on every hit.
}

func slotNames(p *sockProgram) []string {
	names := make([]string, p.valueSize()/8)
	copy(names, []string{"lookup", "fullsock", "tcp_sock", "get_listener_sock", "listener state", "skc_to_tcp_sock"})
	for i, f := range bpfSockFields {
		names[slotFirstField+i] = "bpf_sock." + f.name
	}
	for i, f := range bpfTCPSockFields {
		names[slotFirstField+len(bpfSockFields)+i] = "bpf_tcp_sock." + f.name
	}
	return names
}
