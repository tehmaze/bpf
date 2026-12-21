//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The oracle programs of this file record what a helper returned (and what it
// wrote through its pointer arguments) in the slots of an array map, 8 bytes
// each, and return the program type's pass verdict. The kernel's test run
// and the interpreter run the same instructions; the slots, and the packet
// that the run hands back, are compared.
const (
	metaSlots = 16

	// metaOutSize is the room for the packet the test run returns: the
	// largest packet bpf_skb_change_head can make is below 16 KiB.
	metaOutSize = 1 << 16
)

// metaFrame is an Ethernet frame of n bytes in total, IPv4 over TCP when
// proto is 6 and over UDP when it is 17, with the given addresses; the
// payload counts up from 1.
func metaFrame(n int, proto byte, src, dst string, sport, dport uint16) []byte {
	b := make([]byte, n)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(n-14))
	ip[8], ip[9] = 64, proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[20:], sport)
	binary.BigEndian.PutUint16(ip[22:], dport)
	if proto == 6 {
		ip[32] = 5 << 4
	}
	for i := 54; i < n; i++ {
		b[i] = byte(i)
	}
	return b
}

// metaFrameV6 is an IPv6 frame over TCP.
func metaFrameV6(n int, src, dst string, sport, dport uint16) []byte {
	b := make([]byte, n)
	binary.BigEndian.PutUint16(b[12:], 0x86dd)
	ip := b[14:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(n-54))
	ip[6], ip[7] = 6, 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	binary.BigEndian.PutUint16(ip[40:], sport)
	binary.BigEndian.PutUint16(ip[42:], dport)
	ip[52] = 5 << 4
	return b
}

var metaTCPFrame = metaFrame(100, 6, "10.0.0.1", "10.0.0.2", 1000, 80)

// metaCase is one comparison of the kernel's answer with the interpreter's.
type metaCase struct {
	name string
	typ  progs.Type

	// helper is the helper the case is about, for the since check.
	helper int32

	frame []byte

	// body runs after the prologue: r6 is the context and r9 the result
	// slots; r7 and r8 are free, and the stack below fp-16 is the program's.
	body []ebpf.Instruction

	// env is the world of the interpreter; tune adjusts it, and the context,
	// to what the kernel's run reported.
	env  *ctx.Env
	tune func(kernel *metaResult, env *ctx.Env, c ctx.Context)

	// compare says which slots must be equal; nil means all.
	compare func(slot int) bool

	// plain says that the packet that comes back is not compared.
	noPacket bool
}

// metaResult is what one run left behind.
type metaResult struct {
	slots  [metaSlots]uint64
	packet []byte
	retval uint32
}

// metaHead is the prologue: r6 is the context, r9 the value of the only
// element of the result map.
func metaHead() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
		ebpf.Mov64Reg(ebpf.R9, ebpf.R0),
	}
}

// metaPass is the verdict that returns the packet unchanged: TC_ACT_OK, and
// XDP_PASS.
func metaPass(typ progs.Type) int32 {
	if typ == progs.TypeXDP {
		return 2
	}
	return 0
}

func metaProgram(c *metaCase) []ebpf.Instruction {
	out := metaHead()
	out = append(out, c.body...)
	return append(out, ebpf.Mov64Imm(ebpf.R0, metaPass(c.typ)), ebpf.Exit())
}

// metaStore stores r into slot.
func metaStore(slot int, r ebpf.Register) ebpf.Instruction {
	return ebpf.StxDW(ebpf.R9, r, int16(8*slot))
}

// metaCall calls helper with r1 the context and the arguments r2 to r5 set by
// args, and stores r0 in slot.
func metaCall(helper int32, slot int, args ...ebpf.Instruction) []ebpf.Instruction {
	out := []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R1, ebpf.R6)}
	out = append(out, args...)
	return append(out, ebpf.CallImm(helper), metaStore(slot, ebpf.R0))
}

// metaImm64 loads a 64-bit argument.
func metaImm64(r ebpf.Register, v uint64) ebpf.Instruction { return ebpf.LdImm64(r, v) }

// metaTestRun runs the kernel's BPF_PROG_TEST_RUN once and returns the
// packet that came back.
func metaTestRun(kp *Program, data []byte) (uint32, []byte, error) {
	out := make([]byte, metaOutSize)
	attr := bpfTestRunAttr{
		ProgFD: uint32(kp.fd), Repeat: 1,
		DataSizeIn: uint32(len(data)), DataIn: ptr(data),
		DataSizeOut: uint32(len(out)), DataOut: ptr(out),
	}
	var errno syscall.Errno
	for range 10 {
		if _, errno = bpfSyscall(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != syscall.EINTR {
			break
		}
	}
	runtime.KeepAlive(data)
	runtime.KeepAlive(out)
	if errno != 0 {
		return 0, nil, fmt.Errorf("BPF_PROG_TEST_RUN: %w", errno)
	}
	return attr.Retval, out[:min(int(attr.DataSizeOut), len(out))], nil
}

// metaKernel loads and runs the case's program in the kernel. A program
// that the verifier refuses is a skip: the refusal is a fact about the
// kernel, and a run the test run refuses as well.
func metaKernel(t *testing.T, c *metaCase) *metaResult {
	t.Helper()
	insns := metaProgram(c)
	kp, res, err := LoadProgram(ProgramSpec{
		Type: c.typ, Name: "metaoracle", Instructions: insns,
		Maps: []MapSpec{{Name: "res", Type: maps.TypeArray, KeySize: 4, ValueSize: 8 * metaSlots, MaxEntries: 1}},
	}, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v\n%s", err, res.Log)
	}
	if kp == nil {
		t.Skipf("VERIFIER: this kernel refuses the program with %v:\n%s", res.Errno, npTail(res.Log, 4))
	}
	defer func() { _ = kp.Close() }()
	retval, packet, err := metaTestRun(kp, c.frame)
	if err != nil {
		t.Skipf("the kernel's test run refuses the frame: %v", err)
	}
	km := &kmap{fd: kp.maps[0], keySize: 4, valueSize: 8 * metaSlots}
	raw, errno := km.lookup(make([]byte, 4), 8*metaSlots)
	if errno != 0 {
		t.Fatalf("read result map: %v", errno)
	}
	r := &metaResult{packet: packet, retval: retval}
	for i := range r.slots {
		r.slots[i] = binary.NativeEndian.Uint64(raw[8*i:])
	}
	return r
}

// metaOurs runs the same program in the interpreter.
func metaOurs(t *testing.T, k bpf.KernelVersion, c *metaCase, kernel *metaResult) *metaResult {
	t.Helper()
	m := maps.NewArray(8*metaSlots, 1)
	vm, err := ebpf.New(metaProgram(c), ebpf.WithMaps(m), ebpf.WithKernel(k), ebpf.WithProgramType(c.typ))
	if err != nil {
		t.Fatalf("the kernel loads the program, the interpreter refuses it: %v", err)
	}
	env := c.env
	if env == nil {
		env = &ctx.Env{}
	}
	var cx ctx.Context
	var packet func() []byte
	if c.typ == progs.TypeXDP {
		x := ctx.NewXDP(c.frame)
		x.Kernel = k
		cx, packet = x, x.Output
	} else {
		s := ctx.NewSKB(c.typ, c.frame)
		s.Kernel = k
		cx, packet = s, s.Data
	}
	if c.tune != nil {
		c.tune(kernel, env, cx)
	}
	ret, err := vm.RunContext(cx, env)
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	r := &metaResult{retval: uint32(ret), packet: bytes.Clone(packet())}
	raw := m.Lookup(make([]byte, 4))
	for i := range r.slots {
		r.slots[i] = binary.NativeEndian.Uint64(raw[8*i:])
	}
	return r
}

// metaRun is one case: the kernel's run, the interpreter's, and the
// comparison. It returns the kernel's result for the checks that look across
// cases, nil when the case was skipped.
func metaRun(t *testing.T, k bpf.KernelVersion, c metaCase) *metaResult {
	t.Helper()
	if since, ok := ebpf.HelperSince(c.helper); ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no helper %d (since %v)", k, c.helper, since)
	}
	kr := metaKernel(t, &c)
	or := metaOurs(t, k, &c, kr)
	if kr.retval != or.retval {
		t.Errorf("verdict: kernel %d, interpreter %d", kr.retval, or.retval)
	}
	for i := range metaSlots {
		if c.compare != nil && !c.compare(i) {
			continue
		}
		if kr.slots[i] != or.slots[i] {
			t.Errorf("slot %d: kernel %#x, interpreter %#x", i, kr.slots[i], or.slots[i])
		}
	}
	if !c.noPacket && !bytes.Equal(kr.packet, or.packet) {
		t.Errorf("packet out: kernel %d bytes, interpreter %d bytes\n  kernel %x\n  ours   %x", len(kr.packet), len(or.packet), npClip(kr.packet), npClip(or.packet))
	}
	t.Logf("kernel slots %#x", kr.slots[:6])
	return kr
}

// TestOracleNetNSCookie compares bpf_get_netns_cookie in the program types
// that may call it, with the context and with NULL. The kernel assigns the
// cookie; its value goes to the interpreter's Env, and the cases must all
// report the same one (every run is in the same namespace).
func TestOracleNetNSCookie(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	var seen []uint64
	for _, tc := range []struct {
		name string
		typ  progs.Type
		null bool
	}{
		{"tc/context", progs.TypeSchedCLS, false},
		{"tc/NULL", progs.TypeSchedCLS, true},
		{"xdp/context", progs.TypeXDP, false},
		{"xdp/NULL", progs.TypeXDP, true},
		{"socket filter/context", progs.TypeSocketFilter, false},
		{"cgroup skb/context", progs.TypeCgroupSKB, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arg := ebpf.Mov64Reg(ebpf.R1, ebpf.R6)
			if tc.null {
				arg = ebpf.Mov64Imm(ebpf.R1, 0)
			}
			body := []ebpf.Instruction{arg, ebpf.CallImm(ebpf.HelperGetNetNSCookie), metaStore(0, ebpf.R0)}
			kr := metaRun(t, k, metaCase{
				name: tc.name, typ: tc.typ, helper: ebpf.HelperGetNetNSCookie, frame: metaTCPFrame, body: body, noPacket: true,
				tune: func(kr *metaResult, env *ctx.Env, _ ctx.Context) { env.NetNSCookie = kr.slots[0] },
			})
			if kr != nil {
				seen = append(seen, kr.slots[0])
			}
		})
	}
	if len(seen) > 1 && len(slices.Compact(slices.Clone(seen))) != 1 {
		t.Errorf("the kernel reports different cookies for one namespace: %#x", seen)
	}
}

// TestOracleSocketCookie compares bpf_get_socket_cookie on the test run's
// packets, whose socket the kernel makes up: the cookie must be nonzero and
// the same on every call of a run. The interpreter's packet names the cookie
// the kernel reported.
func TestOracleSocketCookie(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter, progs.TypeCgroupSKB} {
		t.Run(typ.String(), func(t *testing.T) {
			var body []ebpf.Instruction
			body = append(body, metaCall(ebpf.HelperGetSocketCookie, 0)...)
			body = append(body, metaCall(ebpf.HelperGetSocketCookie, 1)...)
			kr := metaRun(t, k, metaCase{
				typ: typ, helper: ebpf.HelperGetSocketCookie, frame: metaTCPFrame, body: body, noPacket: true,
				tune: func(kr *metaResult, _ *ctx.Env, c ctx.Context) {
					if s, ok := c.(*ctx.SKB); ok && kr.slots[0] != 0 {
						s.Sk = &ctx.Socket{Cookie: kr.slots[0]}
					}
				},
			})
			if kr != nil && kr.slots[0] == 0 && kr.slots[1] == 0 && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 4}) {
				// Observed on 4.19: the test run's packet has no socket and
				// the cookie is 0; the interpreter's packet then has none
				// either.
				t.Logf("kernel %v gives cookie 0 in a test run", k)
			} else if kr != nil && (kr.slots[0] == 0 || kr.slots[0] != kr.slots[1]) {
				t.Errorf("kernel cookies %#x and %#x: want one nonzero value", kr.slots[0], kr.slots[1])
			}
		})
	}
}

// TestOracleHashRecalc checks bpf_get_hash_recalc against the properties of
// the kernel's flow hash. The value itself cannot be reproduced (the kernel
// seeds its jhash with a number chosen at boot), so what is compared is that
// the hash is nonzero, equals skb->hash afterwards and does not change on a
// second call, and, across runs, that the two directions of a flow have one
// hash and that other flows have another. The interpreter must show the same
// properties.
func TestOracleHashRecalc(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	const hashOff = 68
	body := metaCall(ebpf.HelperGetHashRecalc, 0)
	body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R6, hashOff), metaStore(1, ebpf.R2))
	body = append(body, metaCall(ebpf.HelperGetHashRecalc, 2)...)
	frames := []struct {
		name  string
		frame []byte
	}{
		{"tcp", metaFrame(100, 6, "10.0.0.1", "10.0.0.2", 1000, 80)},
		{"tcp reverse", metaFrame(70, 6, "10.0.0.2", "10.0.0.1", 80, 1000)},
		{"tcp other port", metaFrame(100, 6, "10.0.0.1", "10.0.0.2", 1001, 80)},
		{"udp", metaFrame(100, 17, "10.0.0.1", "10.0.0.2", 1000, 80)},
		{"tcp v6", metaFrameV6(100, "fd00::1", "fd00::2", 1000, 80)},
		{"tcp v6 reverse", metaFrameV6(100, "fd00::2", "fd00::1", 80, 1000)},
		{"not IP", func() []byte { b := make([]byte, 60); b[12], b[13] = 0x88, 0xb5; return b }()},
	}
	kernel := map[string]uint64{}
	for _, f := range frames {
		t.Run(f.name, func(t *testing.T) {
			kr := metaRun(t, k, metaCase{
				typ: progs.TypeSchedCLS, helper: ebpf.HelperGetHashRecalc, frame: f.frame, body: body, noPacket: true,
				compare: func(int) bool { return false },
			})
			if kr == nil {
				return
			}
			kernel[f.name] = kr.slots[0]
			// The same properties in the interpreter's run: metaRun compared no
			// slot, so run it again and check them.
			c := metaCase{typ: progs.TypeSchedCLS, frame: f.frame, body: body}
			or := metaOurs(t, k, &c, kr)
			for who, r := range map[string]*metaResult{"kernel": kr, "interpreter": or} {
				if r.slots[0] == 0 || r.slots[0] > 0xffffffff || r.slots[1] != r.slots[0] || r.slots[2] != r.slots[0] {
					t.Errorf("%s: hash %#x, skb->hash %#x, second call %#x", who, r.slots[0], r.slots[1], r.slots[2])
				}
			}
		})
	}
	same := func(a, b string) {
		t.Helper()
		x, y := kernel[a], kernel[b]
		if x != 0 && y != 0 && x != y {
			t.Errorf("kernel: %q hashes to %#x but %q to %#x: the model gives them one hash", a, x, b, y)
		}
	}
	differ := func(a, b string) {
		t.Helper()
		x, y := kernel[a], kernel[b]
		if x != 0 && x == y {
			t.Errorf("kernel: %q and %q have the hash %#x: the model gives them different ones", a, b, x)
		}
	}
	same("tcp", "tcp reverse")
	same("tcp v6", "tcp v6 reverse")
	differ("tcp", "tcp other port")
	differ("tcp", "udp")
}

// TestOracleCsumUpdate compares bpf_csum_update on the test run's packets.
// They have no complete checksum, so the model expects -ENOTSUPP; a kernel
// that returns a sum instead shows up here. The sum itself (CHECKSUM_COMPLETE)
// cannot be reached from a test run and stays unverified.
func TestOracleCsumUpdate(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter, progs.TypeCgroupSKB} {
		t.Run(typ.String(), func(t *testing.T) {
			var body []ebpf.Instruction
			body = append(body, metaCall(ebpf.HelperCsumUpdate, 0, ebpf.Mov64Imm(ebpf.R2, 0x1234))...)
			body = append(body, metaCall(ebpf.HelperCsumUpdate, 1, metaImm64(ebpf.R2, 0xffffffff))...)
			kr := metaRun(t, k, metaCase{typ: typ, helper: ebpf.HelperCsumUpdate, frame: metaTCPFrame, body: body, noPacket: true})
			if kr != nil {
				t.Logf("kernel: %#x %#x", kr.slots[0], kr.slots[1])
			}
		})
	}
}

// TestOracleCheckMTU compares bpf_check_mtu for tc and XDP programs across
// the boundaries of the check: the packet length at the limit and one byte
// over, an explicit layer 3 length in *mtu_len, other devices, and every
// kind of bad flag. The kernel's MTU of the loopback device is read first
// and handed to the interpreter's device table. GSO packets (the
// BPF_MTU_CHK_SEGS result 2) cannot be made by a test run and stay
// unverified.
func TestOracleCheckMTU(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaFrame(100, 6, "10.0.0.1", "10.0.0.2", 1000, 80)
	call := func(typ progs.Type, ifindex int32, mtuIn uint32, diff int32, flags uint64) []ebpf.Instruction {
		body := []ebpf.Instruction{
			ebpf.StW(ebpf.R10, -8, int32(mtuIn)),
			ebpf.StW(ebpf.R10, -12, 0x55555555),
		}
		body = append(body, metaCall(ebpf.HelperCheckMTU, 0,
			ebpf.Mov64Imm(ebpf.R2, ifindex), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -8),
			ebpf.Mov64Imm(ebpf.R4, diff), metaImm64(ebpf.R5, flags))...)
		return append(body, ebpf.LdxW(ebpf.R2, ebpf.R10, -8), metaStore(1, ebpf.R2))
	}
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeXDP} {
		name := "tc"
		if typ == progs.TypeXDP {
			name = "xdp"
		}
		t.Run(name, func(t *testing.T) {
			// What the kernel's loopback device looks like.
			var mtu uint32
			probe := metaRun(t, k, metaCase{typ: typ, helper: ebpf.HelperCheckMTU, frame: frame, body: call(typ, 0, 0, 0, 0),
				env: &ctx.Env{}, noPacket: true, compare: func(int) bool { return false },
				tune: func(kr *metaResult, env *ctx.Env, _ ctx.Context) {
					mtu = uint32(kr.slots[1])
					env.Devices = []ctx.Device{{Ifindex: 1, MTU: mtu, HardHeaderLen: 14}}
				}})
			if probe == nil || mtu == 0 {
				t.Skipf("no loopback mtu: %v", probe)
			}
			t.Logf("kernel loopback mtu %d, ifindex 0 gives %d", mtu, int32(probe.slots[0]))
			devLen := int32(mtu) + 14
			fit := devLen - int32(len(frame))
			dev := func(_ *metaResult, env *ctx.Env, _ ctx.Context) {
				env.Devices = []ctx.Device{{Ifindex: 1, MTU: mtu, HardHeaderLen: 14}}
			}
			for _, tc := range []struct {
				name    string
				ifindex int32
				in      uint32
				diff    int32
				flags   uint64
			}{
				{"default device", 0, 0, 0, 0},
				{"loopback by index", 1, 0, 0, 0},
				{"unknown device", 99999, 0, 0, 0},
				{"device -1", -1, 0, 0, 0},
				{"packet at the limit", 1, 0, fit, 0},
				{"packet one over", 1, 0, fit + 1, 0},
				{"packet one under", 1, 0, fit - 1, 0},
				{"negative diff", 1, 0, -50, 0},
				{"large diff", 1, 0, 1 << 30, 0},
				{"most negative diff", 1, 0, -1 << 31, 0},
				{"layer 3 length at the limit", 1, mtu, 0, 0},
				{"layer 3 length one over", 1, mtu + 1, 0, 0},
				{"layer 3 length one under", 1, mtu - 1, 0, 0},
				{"layer 3 length with diff", 1, mtu, -1, 0},
				{"layer 3 length 1", 1, 1, 0, 0},
				{"segs flag", 1, 0, 0, 1},
				{"segs flag, diff", 1, 0, 1, 1},
				{"segs flag, mtu_len", 1, 100, 0, 1},
				{"segs flag, unknown device", 99999, 0, 0, 1},
				{"flag 2", 1, 0, 0, 2},
				{"flag 3", 1, 0, 0, 3},
				{"high flag", 1, 0, 0, 1 << 32},
				{"flag with unknown device", 99999, 0, 0, 2},
				{"flag and prefilled mtu_len", 1, 77, 0, 2},
				{"unknown device and prefilled mtu_len", 99999, 77, 0, 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if k.Major == 6 && k.Minor == 1 && tc.in != 0 && (tc.flags != 0 || tc.ifindex == 99999) {
						// Observed on 6.1: an error stores 0 in *mtu_len;
						// 5.15 and 6.6 to 7.3 keep the value, as the
						// interpreter does.
						t.Skipf("documented divergence on %v: an error clears *mtu_len", k)
					}
					metaRun(t, k, metaCase{typ: typ, helper: ebpf.HelperCheckMTU, frame: frame, body: call(typ, tc.ifindex, tc.in, tc.diff, tc.flags),
						tune: dev, noPacket: true})
				})
			}
		})
	}
}

// TestOracleSkbPullData compares bpf_skb_pull_data for lengths around the
// packet's.
func TestOracleSkbPullData(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	lens := []int32{0, 1, 14, 34, 54, int32(len(frame)) - 1, int32(len(frame)), int32(len(frame)) + 1, 4096, 1 << 20, 0x7fffffff, -2147483648, -1}
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter, progs.TypeCgroupSKB} {
		t.Run(typ.String(), func(t *testing.T) {
			var body []ebpf.Instruction
			for i, n := range lens {
				body = append(body, metaCall(ebpf.HelperSkbPullData, i, ebpf.Mov64Imm(ebpf.R2, n))...)
			}
			metaRun(t, k, metaCase{typ: typ, helper: ebpf.HelperSkbPullData, frame: frame, body: body})
		})
	}
}

// TestOracleSkbChangeHead compares bpf_skb_change_head: result and the
// packet that comes back, for room around the length limit, and the flags.
func TestOracleSkbChangeHead(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	const limit = 4*4096 - 320 // BPF_SKB_MAX_LEN on 4 KiB pages
	for _, tc := range []struct {
		name  string
		room  uint32
		flags uint64
	}{
		{"zero", 0, 0},
		{"one byte", 1, 0},
		{"eight bytes", 8, 0},
		{"an Ethernet header", 14, 0},
		{"a page", 4096, 0},
		{"flags 1", 8, 1},
		{"flags 2", 8, 2},
		{"high flag", 8, 1 << 32},
		{"to the limit", limit - uint32(len(frame)), 0},
		{"past the limit", limit - uint32(len(frame)) + 1, 0},
		{"32 KiB", 1 << 15, 0},
		{"wrapping length", 0xffffffff, 0},
		{"wrapping length by one", 0xffffffff - uint32(len(frame)) + 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The result, and the first bytes of the new data to show where they are.
			body := metaCall(ebpf.HelperSkbChangeHead, 0, metaImm64(ebpf.R2, uint64(tc.room)), metaImm64(ebpf.R3, tc.flags))
			metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbChangeHead, frame: frame, body: body})
		})
	}
}

// TestOracleSkbLoadBytesRelative compares bpf_skb_load_bytes_relative for
// both start headers, the offsets around the 0xffff limit (with a frame that
// is longer than that when the kernel's test run takes it) and the bad
// start headers.
func TestOracleSkbLoadBytesRelative(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	big := metaFrame(70000, 6, "10.0.0.1", "10.0.0.2", 1000, 80)
	for _, tc := range []struct {
		name  string
		frame []byte
		off   uint32
		n     int32
		start int32
	}{
		{"mac, the header", frame, 0, 14, 0},
		{"mac, ethertype", frame, 12, 2, 0},
		{"net, the header", frame, 0, 16, 1},
		{"net, protocol", frame, 9, 1, 1},
		{"net, one byte", frame, 0, 1, 1},
		{"net, to the end", frame, uint32(len(frame)) - 14 - 16, 16, 1},
		{"net, one past the end", frame, uint32(len(frame)) - 14 - 15, 16, 1},
		{"mac, to the end", frame, uint32(len(frame)) - 16, 16, 0},
		{"mac, one past the end", frame, uint32(len(frame)) - 15, 16, 0},
		{"mac, past the end", frame, 200, 4, 0},
		{"net, offset 0x7fffffff", frame, 0x7fffffff, 4, 1},
		{"net, offset 0x80000000", frame, 0x80000000, 4, 1},
		{"net, offset 0xffffffff", frame, 0xffffffff, 4, 1},
		{"start header 2", frame, 0, 4, 2},
		{"start header 3", frame, 0, 4, 3},
		{"start header -1", frame, 0, 4, -1},
		{"big, mac at 0xfff0", big, 0xfff0, 16, 0},
		{"big, mac at 0xffff", big, 0xffff, 1, 0},
		{"big, mac at 0x10000", big, 0x10000, 1, 0},
		{"big, net at 0xffff", big, 0xffff, 1, 1},
		{"big, net at 0x10000", big, 0x10000, 1, 1},
		{"big, net at 0x10001", big, 0x10001, 4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, -1), ebpf.StDW(ebpf.R10, -8, -1)}
			body = append(body, metaCall(ebpf.HelperSkbLoadBytesRelative, 0,
				metaImm64(ebpf.R2, uint64(tc.off)), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16),
				ebpf.Mov64Imm(ebpf.R4, tc.n), ebpf.Mov64Imm(ebpf.R5, tc.start))...)
			body = append(body, ebpf.LdxDW(ebpf.R2, ebpf.R10, -16), metaStore(1, ebpf.R2),
				ebpf.LdxDW(ebpf.R2, ebpf.R10, -8), metaStore(2, ebpf.R2))
			metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbLoadBytesRelative, frame: tc.frame, body: body, noPacket: true})
		})
	}
}

// TestOracleXDPStoreBytes compares bpf_xdp_store_bytes: the result and the
// packet the test run returns, for stores at the start, the middle and the
// end of the packet and for ranges past it.
func TestOracleXDPStoreBytes(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	n := uint32(len(frame))
	for _, tc := range []struct {
		name string
		off  uint32
		n    int32
	}{
		{"start", 0, 4},
		{"middle", 20, 16},
		{"one byte", 50, 1},
		{"to the end", n - 8, 8},
		{"one past the end", n - 7, 8},
		{"after the end", n, 1},
		{"far after the end", 4000, 4},
		{"offset 0xffff", 0xffff, 1},
		{"offset 0x10000", 0x10000, 1},
		{"offset 0x7fffffff", 0x7fffffff, 4},
		{"offset 0x80000000", 0x80000000, 4},
		{"offset 0xffffffff", 0xffffffff, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0x11223344), ebpf.StDW(ebpf.R10, -8, 0x55667788)}
			body = append(body, metaCall(ebpf.HelperXDPStoreBytes, 0,
				metaImm64(ebpf.R2, uint64(tc.off)), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16), ebpf.Mov64Imm(ebpf.R4, tc.n))...)
			metaRun(t, k, metaCase{typ: progs.TypeXDP, helper: ebpf.HelperXDPStoreBytes, frame: frame, body: body})
		})
	}
}

// TestOracleSkcToTCPRequestSock compares bpf_skc_to_tcp_request_sock on the
// sockets of this process: a request socket (a connection whose handshake
// the listener does not finish: TCP_DEFER_ACCEPT holds the last ACK back), a
// listener, an established connection and a time-wait socket. The helper has
// to give a pointer for the first only.
func TestOracleSkcToTCPRequestSock(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, id := range []int32{ebpf.HelperSkcLookupTCP, ebpf.HelperSkcToTCPRequestSock} {
		if since, ok := ebpf.HelperSince(id); ok && !k.AtLeast(since) {
			t.Skipf("kernel %v lacks helper %d (since %v)", k, id, since)
		}
	}
	upLoopback(t)

	deferred := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, 30)
		}); err != nil {
			return err
		}
		return serr
	}}
	lisDefer, err := deferred.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer func() { _ = lisDefer.Close() }()
	cliReq, err := net.Dial("tcp4", lisDefer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliReq.Close() }()

	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer func() { _ = lis.Close() }()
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

	const kernelAddr = 0xffff888000004000
	mk := func(local, remote net.Addr, state uint32) *ctx.Socket {
		s := realSocket(local, remote, true, state)
		s.Addr = kernelAddr
		return s
	}
	table := []*ctx.Socket{
		mk(lisDefer.Addr(), nil, ctx.TCPListen),
		mk(lisDefer.Addr(), cliReq.LocalAddr(), ctx.TCPNewSynRecv),
		mk(lis.Addr(), nil, ctx.TCPListen),
		mk(srv.LocalAddr(), srv.RemoteAddr(), ctx.TCPEstablished),
		mk(twLocal, twRemote, ctx.TCPTimeWait),
	}
	pair := func(local, remote net.Addr) []byte { // the tuple of a packet that the local end receives
		return tupleBytes(ap(remote), ap(local))
	}
	for _, tc := range []struct {
		name  string
		tuple []byte
	}{
		{"request socket", pair(lisDefer.Addr(), cliReq.LocalAddr())},
		{"listener of the request socket", tupleBytes(netip.MustParseAddrPort("203.0.113.9:4"), ap(lisDefer.Addr()))},
		{"listener", tupleBytes(netip.MustParseAddrPort("203.0.113.9:4"), ap(lis.Addr()))},
		{"established", pair(srv.LocalAddr(), srv.RemoteAddr())},
		{"time wait", pair(twLocal, twRemote)},
		{"nothing", tupleBytes(netip.MustParseAddrPort("203.0.113.9:4"), netip.MustParseAddrPort("127.0.0.1:1"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, 48)
			copy(buf, tc.tuple)
			var body []ebpf.Instruction
			for i := 0; i < 48; i += 4 {
				body = append(body, ebpf.StW(ebpf.R10, int16(-64+i), int32(binary.LittleEndian.Uint32(buf[i:]))))
			}
			body = append(body,
				ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
				ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -64),
				ebpf.Mov64Imm(ebpf.R3, 12), metaImm64(ebpf.R4, ^uint64(0)), ebpf.Mov64Imm(ebpf.R5, 0),
				ebpf.CallImm(ebpf.HelperSkcLookupTCP),
				ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
			)
			found := []ebpf.Instruction{
				ebpf.Mov64Imm(ebpf.R2, 1), metaStore(0, ebpf.R2),
				ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkcToTCPRequestSock),
				ebpf.Mov64Imm(ebpf.R2, 0),
				ebpf.JeqImm(ebpf.R0, 0, 1),
				ebpf.Mov64Imm(ebpf.R2, 1),
				metaStore(1, ebpf.R2),
				ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkcToTCPSock),
				ebpf.Mov64Imm(ebpf.R2, 0),
				ebpf.JeqImm(ebpf.R0, 0, 1),
				ebpf.Mov64Imm(ebpf.R2, 1),
				metaStore(2, ebpf.R2),
				ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.CallImm(ebpf.HelperSkRelease),
			}
			body = append(body, ebpf.JeqImm(ebpf.R7, 0, int16(slotsOf(found))))
			body = append(body, found...)
			kr := metaRun(t, k, metaCase{
				typ: progs.TypeSchedCLS, helper: ebpf.HelperSkcToTCPRequestSock, frame: sockFrame, body: body, noPacket: true,
				env: &ctx.Env{Sockets: table},
				tune: func(kr *metaResult, env *ctx.Env, _ ctx.Context) {
					if kr.slots[0] != 1 || kr.slots[1] != 0 || kr.slots[2] != 0 {
						return
					}
					// Observed on 6.1 to 7.3: the socket the lookup finds
					// for a connection that TCP_DEFER_ACCEPT holds back is
					// neither a request socket nor a TCP socket (on 5.15 it
					// is the request socket). Model it as such.
					for _, s := range env.Sockets {
						if s.State == ctx.TCPNewSynRecv {
							t.Logf("kernel %v: the deferred connection is not a request socket here", k)
							s.State = ctx.TCPTimeWait
						}
					}
				},
			})
			if kr != nil {
				t.Logf("kernel: found %d, request sock %d, tcp sock %d", kr.slots[0], kr.slots[1], kr.slots[2])
			}
		})
	}
}
