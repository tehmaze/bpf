//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

// The oracle tests of this file run the cgroup_sock_addr and cgroup_sock hooks
// that Cilium's socket load balancer uses on real sockets, which BPF_PROG_TEST_RUN
// cannot do: each program is attached to a cgroup that the test process
// joins, and the test makes the system call that triggers the hook on the
// loopback interface. The program copies the context fields it reads into
// an array map and rewrites the ones it may write. The test compares, for the
// kernel and for the interpreter run on the context that ctx builds from the
// call's arguments: the map, the address after the program, what the system
// call did (where the connection went, which source address the datagram
// had, EPERM for a refusal) and, for cgroup sock, the socket options the
// program changed.

const (
	// bpfCmdProgAttach and bpfCmdProgDetach are BPF_PROG_ATTACH and
	// BPF_PROG_DETACH.
	bpfCmdProgAttach = 8
	bpfCmdProgDetach = 9

	// cgroup2SuperMagic is the file system type of cgroup v2.
	cgroup2SuperMagic = 0x63677270
)

// bpfProgAttachAttr is the BPF_PROG_ATTACH and BPF_PROG_DETACH part of union
// bpf_attr.
type bpfProgAttachAttr struct {
	TargetFD    uint32
	AttachBPFFD uint32
	AttachType  uint32
	AttachFlags uint32
	ReplaceFD   uint32
}

// sockCgroup is a cgroup that the test process has joined.
type sockCgroup struct{ fd int }

// newSockCgroup mounts cgroup2 at a temporary directory unless the guest has
// it already, creates a child cgroup and moves the process into it. The
// process leaves the cgroup again when the test ends. A guest that cannot do
// either skips the test.
func newSockCgroup(t *testing.T) *sockCgroup {
	t.Helper()
	needDisposableMaps(t)
	upLoopback(t)
	root := "/sys/fs/cgroup"
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil || st.Type != cgroup2SuperMagic {
		root = t.TempDir()
		if err := unix.Mount("none", root, "cgroup2", 0, ""); err != nil {
			t.Skipf("cannot mount cgroup2: %v", err)
		}
		t.Cleanup(func() { _ = unix.Unmount(root, 0) })
	}
	dir := filepath.Join(root, "loadcheck-sock-"+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("cannot create a cgroup: %v", err)
	}
	pid := []byte(strconv.Itoa(os.Getpid()))
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), pid, 0o644); err != nil {
		_ = os.Remove(dir)
		t.Skipf("cannot join the cgroup: %v", err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open the cgroup: %v", err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(root, "cgroup.procs"), pid, 0o644)
		_ = unix.Close(fd)
		_ = os.Remove(dir)
	})
	return &sockCgroup{fd: fd}
}

// attach attaches p to the cgroup with the attach type and detaches it when
// the test ends. A kernel that has no such hook skips the test.
func (c *sockCgroup) attach(t *testing.T, p *Program, at progs.AttachType) {
	t.Helper()
	attr := bpfProgAttachAttr{TargetFD: uint32(c.fd), AttachBPFFD: uint32(p.fd), AttachType: uint32(at)} //nolint:gosec // descriptors
	if _, errno := bpfSyscall(bpfCmdProgAttach, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != 0 {
		if errno == syscall.EINVAL || errno == syscall.EOPNOTSUPP {
			t.Skipf("kernel cannot attach a program at %v: %v", at, errno)
		}
		t.Fatalf("BPF_PROG_ATTACH at %v: %v", at, errno)
	}
	t.Cleanup(func() {
		d := bpfProgAttachAttr{TargetFD: attr.TargetFD, AttachType: attr.AttachType}
		_, _ = bpfSyscall(bpfCmdProgDetach, unsafe.Pointer(&d), unsafe.Sizeof(d))
	})
}

// sockOp is one access of a hook program to its context: a load of size bytes
// at off whose result goes to the map, or a store of val.
type sockOp struct {
	off  uint32
	size uint32
	val  uint64
}

var ldxBySize = map[uint32]func(dst, src ebpf.Register, off int16) ebpf.Instruction{
	1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW, 8: ebpf.LdxDW,
}

var stxBySize = map[uint32]func(dst, src ebpf.Register, off int16) ebpf.Instruction{
	1: ebpf.StxB, 2: ebpf.StxH, 4: ebpf.StxW, 8: ebpf.StxDW,
}

// sockHookProgram builds the program of a hook: it loads each of reads from
// the context into the slot i of the value of an array map (8 bytes a slot,
// the load zero-extended), stores each of writes into the context and returns
// ret. The map is map 0.
func sockHookProgram(reads, writes []sockOp, ret int32) []ebpf.Instruction {
	const r6, r7 = ebpf.R6, ebpf.R7
	prologue := []ebpf.Instruction{
		ebpf.Mov64Reg(r6, ebpf.R1),
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
	}
	body := []ebpf.Instruction{ebpf.Mov64Reg(r7, ebpf.R0)}
	for i, op := range reads {
		body = append(body, ldxBySize[op.size](ebpf.R2, r6, int16(op.off)), ebpf.StxDW(r7, ebpf.R2, int16(8*i)))
	}
	for _, op := range writes {
		if op.size == 8 {
			body = append(body, ebpf.LdImm64(ebpf.R2, op.val))
		} else {
			body = append(body, ebpf.Mov64Imm(ebpf.R2, int32(uint32(op.val))))
		}
		body = append(body, stxBySize[op.size](r6, ebpf.R2, int16(op.off)))
	}
	body = append(body, ebpf.Mov64Imm(ebpf.R0, ret), ebpf.Exit())
	slots := 0
	for _, in := range body {
		slots += in.Slots()
	}
	p := append(prologue, ebpf.JeqImm(ebpf.R0, 0, int16(slots)))
	p = append(p, body...)
	return append(p, ebpf.Mov64Imm(ebpf.R0, ret), ebpf.Exit())
}

// sockUsable keeps the accesses that the layout allows at release k, loads
// or stores.
func sockUsable(l *ctx.Layout, k bpf.KernelVersion, ops []sockOp, write bool) []sockOp {
	var out []sockOp
	for _, op := range ops {
		if _, err := l.Access(op.off, op.size, write, k); err == nil {
			out = append(out, op)
		}
	}
	return out
}

// hookRun is the loaded program of a hook and its map.
type hookRun struct {
	p             *Program
	vals          *kmap
	reads, writes []sockOp
	ret           int32
	size          int
	typ           progs.Type
	at            progs.AttachType
	kernelVersion bpf.KernelVersion
	layout        *ctx.Layout
}

// loadHook loads the program of a hook for the kernel. The accesses are
// those the layout allows at the running release. The verifier refusing
// one is a failure, as that is a disagreement about the layout. A kernel
// that does not know the attach type skips the test.
func loadHook(t *testing.T, typ progs.Type, at progs.AttachType, reads, writes []sockOp, ret int32) *hookRun {
	t.Helper()
	k, _ := RunningKernel()
	l, ok := ctx.Lookup(typ, at)
	if !ok {
		t.Fatalf("no layout for %v at %v", typ, at)
	}
	h := &hookRun{
		reads: sockUsable(l, k, reads, false), writes: sockUsable(l, k, writes, true),
		ret: ret, typ: typ, at: at, kernelVersion: k, layout: l,
	}
	h.size = 8 * max(len(h.reads), 1)
	spec := ProgramSpec{
		Type: typ, AttachType: uint32(at),
		Instructions: sockHookProgram(h.reads, h.writes, ret),
		Maps:         []MapSpec{{Name: "vals", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(h.size), MaxEntries: 1}},
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		if res.Errno == syscall.EINVAL || res.Errno == syscall.EOPNOTSUPP {
			t.Skipf("kernel %v cannot load a %v program at %v: %v", k, typ, at, res.Errno)
		}
		t.Fatalf("kernel %v refused the program of %v at %v: %v\n%s", k, typ, at, res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	h.p = p
	h.vals = &kmap{fd: p.maps[0], keySize: 4, valueSize: uint32(h.size)}
	return h
}

// kernelSlotValues reads the slots that the kernel's program wrote.
func (h *hookRun) kernelSlotValues(t *testing.T) []uint64 {
	t.Helper()
	b, errno := h.vals.lookup(make([]byte, 4), h.size)
	if errno != 0 {
		t.Fatalf("reading the map: %v", errno)
	}
	return decodeSlots(b, len(h.reads))
}

func decodeSlots(b []byte, n int) []uint64 {
	out := make([]uint64, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint64(b[8*i:])
	}
	return out
}

// model runs the same program in the interpreter on c and returns the slots
// and the return value.
func (h *hookRun) model(t *testing.T, c ctx.Context) ([]uint64, uint64) {
	t.Helper()
	arr := maps.NewArray(uint32(h.size), 1)
	vm, err := ebpf.New(sockHookProgram(h.reads, h.writes, h.ret), ebpf.WithMaps(arr))
	if err != nil {
		t.Fatal(err)
	}
	ret, err := vm.RunContext(c, &ctx.Env{})
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	return decodeSlots(arr.Lookup(make([]byte, 4)), len(h.reads)), ret
}

// compare checks that the map of the kernel and of the model agree.
func (h *hookRun) compare(t *testing.T, kernel, model []uint64) {
	t.Helper()
	for i, op := range h.reads {
		name := "(no field)"
		if f, ok := h.layout.FieldAt(op.off); ok {
			name = f.Name
		}
		if kernel[i] != model[i] {
			t.Errorf("kernel %v: %d-byte load at offset %d (%s) = %#x in the kernel, %#x in the interpreter",
				h.kernelVersion, op.size, op.off, name, kernel[i], model[i])
		}
	}
}

// htonsValue is a port as the user_port field holds it.
func htonsValue(p uint16) uint64 { return uint64(p>>8 | p<<8) }

// ip4Value is an IPv4 address as a 4-byte load of user_ip4 sees it.
func ip4Value(s string) uint64 {
	b := netip.MustParseAddr(s).As4()
	return uint64(binary.LittleEndian.Uint32(b[:]))
}

// ip6Values are the four words of an IPv6 address as loads of user_ip6 see
// them.
func ip6Values(s string) [4]uint64 {
	b := netip.MustParseAddr(s).As16()
	var w [4]uint64
	for i := range w {
		w[i] = uint64(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return w
}

func udpRecv(t *testing.T, fd int) ([]byte, unix.Sockaddr) {
	t.Helper()
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		t.Fatalf("recvfrom: %v", err)
	}
	return buf[:n], from
}

// TestOracleSockAddrConnect compares the connect4 and connect6 hooks, the
// heart of the socket load balancer: the program reads the address the caller
// passed, replaces it and the port, and the connection must go to the new
// address. A program that returns 0 makes connect fail with EPERM, which
// ctx.CgroupVerdict reports.
func TestOracleSockAddrConnect(t *testing.T) {
	cg := newSockCgroup(t)
	for _, tc := range []struct {
		name   string
		at     progs.AttachType
		listen string
		dial   unix.Sockaddr
		orig   string
		reads  func() []sockOp
		writes func(port uint16) []sockOp
	}{
		{
			"connect4", progs.AttachCgroupInet4Connect, "127.0.0.1:0",
			&unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 2}}, "127.0.0.2:9",
			func() []sockOp {
				return []sockOp{{0, 4, 0}, {4, 4, 0}, {4, 2, 0}, {6, 1, 0}, {24, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0}}
			},
			func(port uint16) []sockOp {
				return []sockOp{{4, 4, ip4Value("127.0.0.1")}, {24, 4, htonsValue(port)}}
			},
		},
		{
			"connect6", progs.AttachCgroupInet6Connect, "[::1]:0",
			&unix.SockaddrInet6{Port: 9, Addr: [16]byte{15: 1}}, "[::1]:9",
			func() []sockOp {
				return []sockOp{{0, 4, 0}, {8, 4, 0}, {12, 4, 0}, {16, 4, 0}, {20, 4, 0}, {8, 8, 0}, {16, 8, 0}, {10, 2, 0},
					{24, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0}}
			},
			func(port uint16) []sockOp {
				w := ip6Values("::1")
				return []sockOp{{8, 4, w[0]}, {12, 4, w[1]}, {16, 4, w[2]}, {20, 4, w[3]}, {24, 4, htonsValue(port)}}
			},
		},
	} {
		for _, deny := range []bool{false, true} {
			name := tc.name + "/rewrite"
			if deny {
				name = tc.name + "/deny"
			}
			t.Run(name, func(t *testing.T) {
				lis, err := net.Listen("tcp", tc.listen)
				if err != nil {
					t.Skipf("cannot listen on %s: %v", tc.listen, err)
				}
				defer func() { _ = lis.Close() }()
				port := uint16(lis.Addr().(*net.TCPAddr).Port)
				ret := int32(1)
				if deny {
					ret = 0
				}
				h := loadHook(t, progs.TypeCgroupSockAddr, tc.at, tc.reads(), tc.writes(port), ret)
				cg.attach(t, h.p, tc.at)

				domain := unix.AF_INET
				if tc.at == progs.AttachCgroupInet6Connect {
					domain = unix.AF_INET6
				}
				fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = unix.Close(fd) }()
				connErr := unix.Connect(fd, tc.dial)

				sk := &ctx.Socket{Family: uint32(domain), Type: ctx.SockStream, Protocol: ctx.ProtoTCP}
				s, err := ctx.NewSockAddr(tc.at, sk, netip.MustParseAddrPort(tc.orig))
				if err != nil {
					t.Fatal(err)
				}
				modelSlots, modelRet := h.model(t, s)
				h.compare(t, h.kernelSlotValues(t), modelSlots)

				errno, _ := ctx.CgroupVerdict(modelRet, 0)
				switch {
				case deny:
					if want := syscall.Errno(-errno); !errors.Is(connErr, want) {
						t.Errorf("connect error = %v, the verdict says %v", connErr, want)
					}
				case connErr != nil:
					t.Fatalf("connect: %v", connErr)
				default:
					_ = lis.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
					c, err := lis.Accept()
					if err != nil {
						t.Fatalf("the connection did not reach the listener: %v", err)
					}
					_ = c.Close()
					peer, err := unix.Getpeername(fd)
					if err != nil {
						t.Fatal(err)
					}
					got := sockaddrPort(peer)
					if want := s.AddrPort(); got != want {
						t.Errorf("connected to %v, the interpreter's address is %v", got, want)
					}
				}
			})
		}
	}
}

// sockaddrPort converts a socket address to an address and port.
func sockaddrPort(sa unix.Sockaddr) netip.AddrPort {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port))
	}
	return netip.AddrPort{}
}

// TestOracleSockAddrSendmsg compares the udp4 and udp6 sendmsg hooks: the
// program rewrites the destination of a datagram and its source address
// (msg_src_ip4 and msg_src_ip6), and the receiver sees the datagram at the
// new place with the new source. The datagram carries no IP_PKTINFO, so the
// program reads 0 from msg_src_ip4.
func TestOracleSockAddrSendmsg(t *testing.T) {
	cg := newSockCgroup(t)
	for _, tc := range []struct {
		name   string
		at     progs.AttachType
		bind   unix.Sockaddr
		domain int
		dest   unix.Sockaddr
		orig   string
		reads  []sockOp
		writes func(port uint16) []sockOp
		src    netip.Addr
	}{
		{
			"sendmsg4", progs.AttachCgroupUDP4Sendmsg, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}, unix.AF_INET,
			&unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 2}}, "127.0.0.2:9",
			[]sockOp{{0, 4, 0}, {4, 4, 0}, {24, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0}, {40, 4, 0}},
			func(port uint16) []sockOp {
				return []sockOp{{4, 4, ip4Value("127.0.0.1")}, {24, 4, htonsValue(port)}, {40, 4, ip4Value("127.0.0.5")}}
			},
			netip.MustParseAddr("127.0.0.5"),
		},
		{
			"sendmsg6", progs.AttachCgroupUDP6Sendmsg, &unix.SockaddrInet6{Addr: [16]byte{15: 1}}, unix.AF_INET6,
			&unix.SockaddrInet6{Port: 9, Addr: [16]byte{15: 1}}, "[::1]:9",
			[]sockOp{{0, 4, 0}, {8, 4, 0}, {12, 4, 0}, {16, 4, 0}, {20, 4, 0}, {24, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0},
				{44, 4, 0}, {48, 4, 0}, {52, 4, 0}, {56, 4, 0}, {48, 8, 0}},
			func(port uint16) []sockOp {
				w := ip6Values("::1")
				return []sockOp{{8, 4, w[0]}, {12, 4, w[1]}, {16, 4, w[2]}, {20, 4, w[3]}, {24, 4, htonsValue(port)},
					{44, 4, w[0]}, {48, 4, w[1]}, {52, 4, w[2]}, {56, 4, w[3]}}
			},
			netip.MustParseAddr("::1"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rx, err := unix.Socket(tc.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(rx) }()
			if err := unix.Bind(rx, tc.bind); err != nil {
				t.Skipf("cannot bind: %v", err)
			}
			local, _ := unix.Getsockname(rx)
			port := sockaddrPort(local).Port()

			h := loadHook(t, progs.TypeCgroupSockAddr, tc.at, tc.reads, tc.writes(port), 1)
			cg.attach(t, h.p, tc.at)

			tx, err := unix.Socket(tc.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(tx) }()
			if err := unix.Sendto(tx, []byte("x"), 0, tc.dest); err != nil {
				t.Fatalf("sendto: %v", err)
			}
			_, from := udpRecv(t, rx)

			sk := &ctx.Socket{Family: uint32(tc.domain), Type: ctx.SockDgram, Protocol: ctx.ProtoUDP}
			s, err := ctx.NewSockAddr(tc.at, sk, netip.MustParseAddrPort(tc.orig))
			if err != nil {
				t.Fatal(err)
			}
			modelSlots, _ := h.model(t, s)
			h.compare(t, h.kernelSlotValues(t), modelSlots)
			if len(h.writes) == len(tc.writes(port)) {
				if got := sockaddrPort(from).Addr(); got != s.MsgSrc() || got != tc.src {
					t.Errorf("the datagram came from %v, the interpreter's msg_src is %v, want %v", got, s.MsgSrc(), tc.src)
				}
			}
		})
	}
}

// TestOracleSockAddrRecvmsg compares the udp4 and udp6 recvmsg hooks: the
// program reads the source address of the datagram that recvfrom returns and
// replaces it, and the caller sees the replacement. The hook runs with the
// return value 1, the only one that the verifier accepts.
func TestOracleSockAddrRecvmsg(t *testing.T) {
	cg := newSockCgroup(t)
	for _, tc := range []struct {
		name   string
		at     progs.AttachType
		domain int
		addr   unix.Sockaddr
		reads  []sockOp
		writes []sockOp
	}{
		{
			"recvmsg4", progs.AttachCgroupUDP4Recvmsg, unix.AF_INET, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}},
			[]sockOp{{0, 4, 0}, {4, 4, 0}, {24, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0}},
			[]sockOp{{4, 4, ip4Value("10.9.9.9")}, {24, 4, htonsValue(1234)}},
		},
		{
			"recvmsg6", progs.AttachCgroupUDP6Recvmsg, unix.AF_INET6, &unix.SockaddrInet6{Addr: [16]byte{15: 1}},
			[]sockOp{{0, 4, 0}, {8, 4, 0}, {12, 4, 0}, {16, 4, 0}, {20, 4, 0}, {24, 4, 0}, {28, 4, 0}},
			[]sockOp{{8, 4, ip6Values("2001:db8::9")[0]}, {12, 4, ip6Values("2001:db8::9")[1]}, {16, 4, ip6Values("2001:db8::9")[2]},
				{20, 4, ip6Values("2001:db8::9")[3]}, {24, 4, htonsValue(1234)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rx, err := unix.Socket(tc.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(rx) }()
			if err := unix.Bind(rx, tc.addr); err != nil {
				t.Skipf("cannot bind: %v", err)
			}
			local, _ := unix.Getsockname(rx)
			tx, err := unix.Socket(tc.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(tx) }()
			if err := unix.Bind(tx, tc.addr); err != nil {
				t.Skipf("cannot bind: %v", err)
			}
			sender, _ := unix.Getsockname(tx)

			h := loadHook(t, progs.TypeCgroupSockAddr, tc.at, tc.reads, tc.writes, 1)
			cg.attach(t, h.p, tc.at)

			if err := unix.Sendto(tx, []byte("x"), 0, local); err != nil {
				t.Fatalf("sendto: %v", err)
			}
			_, from := udpRecv(t, rx)

			sk := &ctx.Socket{Family: uint32(tc.domain), Type: ctx.SockDgram, Protocol: ctx.ProtoUDP}
			s, err := ctx.NewSockAddr(tc.at, sk, sockaddrPort(sender))
			if err != nil {
				t.Fatal(err)
			}
			modelSlots, _ := h.model(t, s)
			h.compare(t, h.kernelSlotValues(t), modelSlots)
			if got, want := sockaddrPort(from), s.AddrPort(); got != want {
				t.Errorf("recvfrom reports %v, the interpreter's address is %v", got, want)
			}
		})
	}
}

// postBindFree returns a TCP port that nothing listens on.
func postBindFree(t *testing.T, network, addr string) uint16 {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	defer func() { _ = l.Close() }()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// TestOracleSockPostBind compares the post_bind4 and post_bind6 hooks:
// the program reads the bound address and port (src_ip4, src_ip6, src_port)
// and the socket's other fields, and returns 1 or 0. A refusal makes bind
// fail with EPERM.
func TestOracleSockPostBind(t *testing.T) {
	cg := newSockCgroup(t)
	for _, tc := range []struct {
		name    string
		at      progs.AttachType
		domain  int
		network string
		host    string
		sa      func(port uint16) unix.Sockaddr
		reads   []sockOp
	}{
		{
			"post_bind4", progs.AttachCgroupInet4PostBind, unix.AF_INET, "tcp4", "127.0.0.1",
			func(p uint16) unix.Sockaddr { return &unix.SockaddrInet4{Port: int(p), Addr: [4]byte{127, 0, 0, 1}} },
			[]sockOp{{4, 4, 0}, {8, 4, 0}, {12, 4, 0}, {24, 4, 0}, {24, 1, 0}, {24, 2, 0}, {44, 4, 0}, {48, 4, 0}, {48, 2, 0},
				{52, 4, 0}, {72, 4, 0}},
		},
		{
			"post_bind6", progs.AttachCgroupInet6PostBind, unix.AF_INET6, "tcp6", "[::1]",
			func(p uint16) unix.Sockaddr { return &unix.SockaddrInet6{Port: int(p), Addr: [16]byte{15: 1}} },
			[]sockOp{{4, 4, 0}, {8, 4, 0}, {12, 4, 0}, {28, 4, 0}, {32, 4, 0}, {36, 4, 0}, {40, 4, 0}, {44, 4, 0},
				{48, 4, 0}, {56, 4, 0}, {60, 4, 0}, {64, 4, 0}, {68, 4, 0}, {72, 4, 0}},
		},
	} {
		for _, deny := range []bool{false, true} {
			name := tc.name + "/allow"
			if deny {
				name = tc.name + "/deny"
			}
			t.Run(name, func(t *testing.T) {
				port := postBindFree(t, tc.network, tc.host+":0")
				ret := int32(1)
				if deny {
					ret = 0
				}
				h := loadHook(t, progs.TypeCgroupSock, tc.at, tc.reads, nil, ret)
				cg.attach(t, h.p, tc.at)

				fd, err := unix.Socket(tc.domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = unix.Close(fd) }()
				bindErr := unix.Bind(fd, tc.sa(port))

				ip := netip.MustParseAddr("127.0.0.1")
				if tc.domain == unix.AF_INET6 {
					ip = netip.MustParseAddr("::1")
				}
				sk := &ctx.Socket{
					Family: uint32(tc.domain), Type: ctx.SockStream, Protocol: ctx.ProtoTCP,
					LocalIP: ip, LocalPort: port, State: ctx.TCPClose, RxQueueMapping: -1,
				}
				c, err := ctx.NewCgroupSock(tc.at, sk)
				if err != nil {
					t.Fatal(err)
				}
				modelSlots, modelRet := h.model(t, c)
				h.compare(t, h.kernelSlotValues(t), modelSlots)
				errno, _ := ctx.CgroupVerdict(modelRet, 0)
				if deny {
					if want := syscall.Errno(-errno); !errors.Is(bindErr, want) {
						t.Errorf("bind error = %v, the verdict says %v", bindErr, want)
					}
				} else if bindErr != nil {
					t.Errorf("bind: %v", bindErr)
				}
			})
		}
	}
}

// TestOracleSockCreateRelease compares the sock_create and sock_release
// hooks. The create program reads the new socket's fields and sets
// bound_dev_if, mark and priority, which the test reads back with
// getsockopt; the release program reads the fields of a socket as it closes.
func TestOracleSockCreateRelease(t *testing.T) {
	cg := newSockCgroup(t)
	reads := []sockOp{{4, 4, 0}, {8, 4, 0}, {12, 4, 0}, {16, 4, 0}, {20, 4, 0}, {72, 4, 0}}
	t.Run("create", func(t *testing.T) {
		writes := []sockOp{{0, 4, 1}, {16, 4, 0x77}, {20, 4, 5}}
		h := loadHook(t, progs.TypeCgroupSock, progs.AttachCgroupInetSockCreate, reads, writes, 1)
		cg.attach(t, h.p, progs.AttachCgroupInetSockCreate)
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(fd) }()
		mark, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK)
		prio, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PRIORITY)
		dev, _ := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)

		sk := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPClose}
		c, err := ctx.NewCgroupSock(progs.AttachCgroupInetSockCreate, sk)
		if err != nil {
			t.Fatal(err)
		}
		modelSlots, _ := h.model(t, c)
		h.compare(t, h.kernelSlotValues(t), modelSlots)
		if len(h.writes) == len(writes) {
			if uint32(mark) != c.Mark() || uint32(prio) != c.Priority() || (dev == "lo") != (c.BoundDev() == 1) {
				t.Errorf("the socket has mark %#x, priority %d, device %q; the interpreter has %#x, %d, bound_dev_if %d",
					mark, prio, dev, c.Mark(), c.Priority(), c.BoundDev())
			}
		}
	})
	t.Run("release", func(t *testing.T) {
		h := loadHook(t, progs.TypeCgroupSock, progs.AttachCgroupInetSockRelease, reads, nil, 1)
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, 0x42); err != nil {
			t.Fatal(err)
		}
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PRIORITY, 3); err != nil {
			t.Fatal(err)
		}
		cg.attach(t, h.p, progs.AttachCgroupInetSockRelease)
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
		sk := &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, Mark: 0x42, Priority: 3, State: ctx.TCPClose}
		c, err := ctx.NewCgroupSock(progs.AttachCgroupInetSockRelease, sk)
		if err != nil {
			t.Fatal(err)
		}
		modelSlots, _ := h.model(t, c)
		kernelSlots := h.kernelSlotValues(t)
		if slices.Equal(kernelSlots, make([]uint64, len(kernelSlots))) {
			t.Fatalf("the release program did not run")
		}
		h.compare(t, kernelSlots, modelSlots)
	})
}
