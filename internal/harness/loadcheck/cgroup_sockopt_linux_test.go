//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
)

// The sockopt oracle runs cgroup getsockopt and setsockopt programs on real
// TCP and UDP sockets. A recorder program (cgSockopt) copies the context, the
// socket, how far the value reaches and the first sixteen bytes of it, acts,
// and copies the fields again. Each scenario is compared twice:
//
//   - "record": the kernel's record against the interpreter's run on the
//     context that the call implies, and the verdict of the program against
//     the interpreter's return value. These are facts about the model.
//   - "effect": what the call did against what the host side of the model
//     says it should do with the fields the program left. The rules are the
//     ones the kernel documents for the hooks (a program that returns 0 fails
//     the call with EPERM; optlen -1 at setsockopt skips the kernel's
//     handler; optlen 0 keeps the caller's value; an optlen beyond the buffer
//     fails with EFAULT, except that a caller's value beyond one page makes
//     the kernel ignore the program's buffer; getsockopt returns the program's
//     retval and copies optlen bytes) and are not part of package ctx. A
//     difference here is the answer to the question the rules ask, not
//     necessarily a bug: the log of every scenario states what the kernel did.

// rawSetsockopt is setsockopt with the length of val as optlen, whatever it is.
func rawSetsockopt(fd, level, opt int, val []byte) error {
	var p unsafe.Pointer
	if len(val) > 0 {
		p = unsafe.Pointer(&val[0])
	}
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt), uintptr(p), uintptr(len(val)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// rawGetsockopt is getsockopt with len(buf) as the caller's optlen. It returns
// the optlen the call left.
func rawGetsockopt(fd, level, opt int, buf []byte) (int, error) {
	n := uint32(len(buf))
	var p unsafe.Pointer
	if len(buf) > 0 {
		p = unsafe.Pointer(&buf[0])
	}
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt), uintptr(p), uintptr(unsafe.Pointer(&n)), 0)
	if e != 0 {
		return int(n), e
	}
	return int(n), nil
}

func soLE32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// Option numbers of the scenarios.
const (
	soLevelSocket = 1
	soLevelIP     = 0
	soLevelTCP    = 6
	soMark        = 36
	ipTOS         = 1
	ipTTL         = 2
	tcpCong       = 13
	soBogus       = 9999
	enoprotoopt   = 92
)

// soState is what the options of a socket hold, observed through getsockopt.
type soState struct {
	mark, tos, ttl uint32
}

func soObserve(t *testing.T, fd int) soState {
	t.Helper()
	var s soState
	for _, o := range []struct {
		level, opt int
		dst        *uint32
	}{{soLevelSocket, soMark, &s.mark}, {soLevelIP, ipTOS, &s.tos}, {soLevelIP, ipTTL, &s.ttl}} {
		b := make([]byte, 4)
		if _, err := rawGetsockopt(fd, o.level, o.opt, b); err != nil {
			t.Fatalf("reading option %d/%d: %v", o.level, o.opt, err)
		}
		*o.dst = binary.LittleEndian.Uint32(b)
	}
	return s
}

// soApply is what the kernel's handlers do with a value for the options of
// the scenarios, on top of state s: the new state and the errno.
func soApply(s soState, level, opt int32, val []byte) (soState, syscall.Errno) {
	word := func() (uint32, bool) {
		switch {
		case len(val) >= 4:
			return binary.LittleEndian.Uint32(val), true
		case len(val) > 0 && level == soLevelIP:
			return uint32(val[0]), true
		}
		return 0, false
	}
	switch {
	case level == soLevelSocket && opt == soMark:
		if len(val) < 4 {
			return s, syscall.EINVAL
		}
		s.mark = binary.LittleEndian.Uint32(val)
	case level == soLevelIP && opt == ipTOS:
		v, ok := word()
		if !ok {
			return s, syscall.EINVAL
		}
		s.tos = v & 0xff
	case level == soLevelIP && opt == ipTTL:
		v, ok := word()
		if !ok {
			return s, syscall.EINVAL
		}
		s.ttl = v
	case level == soLevelTCP && opt == tcpCong:
	default:
		return s, syscall.ENOPROTOOPT
	}
	return s, 0
}

// soCase is one scenario.
type soCase struct {
	name           string
	get            bool
	udp            bool
	level, optname int32

	// For setsockopt val is the value the caller passes. For getsockopt it
	// is the value the kernel produces (nil when the kernel's call fails with
	// kretval), and bufLen is the size of the caller's buffer.
	val     []byte
	bufLen  int
	kretval int32

	// pre prepares the socket before the hook is attached.
	pre func(t *testing.T, fd int)

	act sockoptAct

	// needRetvalHelpers limits the scenario to kernels with bpf_get_retval,
	// from which a program that returns 0 can leave an error of its own.
	needRetvalHelpers bool
}

func soCases() []soCase {
	markFirst := func(t *testing.T, fd int) {
		if err := rawSetsockopt(fd, soLevelSocket, soMark, soLE32(0x1234)); err != nil {
			t.Fatal(err)
		}
	}
	tosFirst := func(t *testing.T, fd int) {
		if err := rawSetsockopt(fd, soLevelIP, ipTOS, soLE32(0x20)); err != nil {
			t.Fatal(err)
		}
	}
	big := bytes.Repeat([]byte{0xab}, 5000)
	copy(big, soLE32(0x1234))
	set := func(name string, val []byte, act sockoptAct) soCase {
		act.name = name
		return soCase{name: "set/" + name, level: soLevelSocket, optname: soMark, val: val, act: act}
	}
	get := func(name string, act sockoptAct) soCase {
		act.name = name
		return soCase{name: "get/" + name, get: true, level: soLevelSocket, optname: soMark, val: soLE32(0x1234), bufLen: 4, pre: markFirst, act: act}
	}
	cases := []soCase{
		set("record", soLE32(0x1234), sockoptAct{ret: 1}),
		set("rewrite", soLE32(0x1234), sockoptAct{rewrite: cgPtr(uint32(0x5678)), ret: 1}),
		set("deny", soLE32(0x1234), sockoptAct{ret: 0}),
		set("optlen 0", soLE32(0x1234), sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(0)), ret: 1}),
		set("optlen -1", soLE32(0x1234), sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(-1)), ret: 1}),
		set("optlen grows past the value", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(8)), ret: 1}),
		set("optlen grows to 16", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(16)), ret: 1}),
		set("optlen grows to 17", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(17)), ret: 1}),
		set("optlen grows to 32", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(32)), ret: 1}),
		set("optlen grows to 33", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(33)), ret: 1}),
		set("optlen grows to 40", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(40)), ret: 1}),
		set("optlen below -1", soLE32(0x1234), sockoptAct{optlen: cgPtr(int32(-5)), ret: 1}),
		set("optlen shrinks to 2", soLE32(0x1234), sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(2)), ret: 1}),
		set("5000 bytes", big, sockoptAct{ret: 1}),
		set("5000 bytes rewrite", big, sockoptAct{rewrite: cgPtr(uint32(0x5678)), ret: 1}),
		set("5000 bytes shrink to 4", big, sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(4)), ret: 1}),
		set("5000 bytes optlen 4096", big, sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(4096)), ret: 1}),
		set("5000 bytes optlen 4097", big, sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(4097)), ret: 1}),
		set("5000 bytes optlen 6000", big, sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(6000)), ret: 1}),
		set("5000 bytes optlen -1", big, sockoptAct{optlen: cgPtr(int32(-1)), ret: 1}),
		set("5000 bytes deny", big, sockoptAct{ret: 0}),
		{name: "set/retarget to IP_TOS", level: soLevelSocket, optname: soMark, val: soLE32(0x10),
			act: sockoptAct{name: "retarget", level: cgPtr(int32(soLevelIP)), optname: cgPtr(int32(ipTOS)), ret: 1}},
		{name: "set/retarget with a new value", level: soLevelSocket, optname: soMark, val: soLE32(0x1234),
			act: sockoptAct{name: "retarget", level: cgPtr(int32(soLevelIP)), optname: cgPtr(int32(ipTOS)), rewrite: cgPtr(uint32(0x10)), ret: 1}},
		{name: "set/udp IP_TTL", udp: true, level: soLevelIP, optname: ipTTL, val: soLE32(17),
			act: sockoptAct{name: "ttl", rewrite: cgPtr(uint32(99)), ret: 1}},
		{name: "set/tcp TCP_CONGESTION", level: soLevelTCP, optname: tcpCong, val: []byte("reno\x00"),
			act: sockoptAct{name: "cong", ret: 1}},
		{name: "set/unknown option is seen", level: soLevelSocket, optname: soBogus, val: big,
			act: sockoptAct{name: "bogus", ret: 1}},

		get("record", sockoptAct{ret: 1}),
		get("rewrite", sockoptAct{rewrite: cgPtr(uint32(0x5678)), ret: 1}),
		get("deny", sockoptAct{ret: 0}),
		get("optlen shrinks to 2", sockoptAct{rewrite: cgPtr(uint32(0x5678)), optlen: cgPtr(int32(2)), ret: 1}),
		get("optlen grows past the buffer", sockoptAct{optlen: cgPtr(int32(64)), ret: 1}),
		get("optlen -1", sockoptAct{optlen: cgPtr(int32(-1)), ret: 1}),
		get("retval set", sockoptAct{retval: cgPtr(int32(-int32(syscall.EPERM))), ret: 1}),
		{name: "get/5000-byte buffer", get: true, level: soLevelSocket, optname: soMark, val: soLE32(0x1234), bufLen: 5000, pre: markFirst,
			act: sockoptAct{name: "big", ret: 1}},
		{name: "get/5000-byte buffer optlen 4097", get: true, level: soLevelSocket, optname: soMark, val: soLE32(0x1234), bufLen: 5000, pre: markFirst,
			act: sockoptAct{name: "big", optlen: cgPtr(int32(4097)), ret: 1}},
		{name: "get/udp IP_TOS rewrite", get: true, udp: true, level: soLevelIP, optname: ipTOS, val: soLE32(0x20), bufLen: 4, pre: tosFirst,
			act: sockoptAct{name: "tos", rewrite: cgPtr(uint32(0x28)), ret: 1}},
		{name: "get/failing call, program keeps the error", get: true, level: soLevelSocket, optname: soBogus, bufLen: 4, kretval: -enoprotoopt,
			act: sockoptAct{name: "fail", ret: 1}},
		{name: "get/failing call, program resets retval", get: true, level: soLevelSocket, optname: soBogus, bufLen: 4, kretval: -enoprotoopt,
			act: sockoptAct{name: "reset", retval: cgPtr(int32(0)), optlen: cgPtr(int32(4)), rewrite: cgPtr(uint32(0x66)), ret: 1}},
		{name: "get/failing call, helper resets retval", get: true, level: soLevelSocket, optname: soBogus, bufLen: 4, kretval: -enoprotoopt,
			act: sockoptAct{name: "helper", helperRetval: cgPtr(int32(0)), optlen: cgPtr(int32(4)), rewrite: cgPtr(uint32(0x66)), ret: 1}, needRetvalHelpers: true},
		{name: "get/failing call, program returns 0 with a retval", get: true, level: soLevelSocket, optname: soBogus, bufLen: 4, kretval: -enoprotoopt,
			act: sockoptAct{name: "zero", retval: cgPtr(int32(-int32(syscall.EACCES))), ret: 0}, needRetvalHelpers: true},
	}
	return cases
}

// soHostRule is what the kernel documents for what the call does with the
// fields a program left: the errno, and for setsockopt the state of the
// options, for getsockopt the optlen and bytes that the caller gets.
type soHostRule struct {
	errno syscall.Errno
	state soState
	n     int
	val   []byte
}

// soPredictSet applies the documented rules for a setsockopt hook to the
// context after the run.
func soPredictSet(k bpf.KernelVersion, c *ctx.Sockopt, orig []byte, ret uint64, before soState) soHostRule {
	if verdict, _ := ctx.CgroupVerdict(ret, 0); verdict != 0 {
		return soHostRule{errno: syscall.Errno(-verdict), state: before}
	}
	apply := func(level, opt int32, val []byte) soHostRule {
		s, errno := soApply(before, level, opt, val)
		return soHostRule{errno: errno, state: s}
	}
	visible := len(c.Optval())
	switch {
	case c.Optlen == -1:
		return soHostRule{state: before}
	case c.Optlen < -1 || int(c.Optlen) > visible:
		// From Linux 5.15 (5.10 still fails) a caller's value beyond one page
		// makes the kernel ignore the program's buffer instead.
		if len(orig) > 4096 && c.Optlen >= 0 && k.AtLeast(soIgnoresBigBuffer) {
			return apply(c.Level, c.Optname, orig)
		}
		return soHostRule{errno: syscall.EFAULT, state: before}
	case c.Optlen == 0:
		return apply(c.Level, c.Optname, orig)
	}
	return apply(c.Level, c.Optname, c.Optval()[:c.Optlen])
}

// soPredictGet applies the rules for a getsockopt hook. The program's buffer
// is capped at one page, so an optlen above 4096 fails whatever the caller's
// buffer. Before Linux 5.18 a program that returns 0 always fails with
// EPERM, and a retval that it changed to another error than the kernel's
// fails with EFAULT (observed on 5.4, 5.10 and 5.15).
func soPredictGet(k bpf.KernelVersion, c *ctx.Sockopt, ret uint64, bufLen int, kretval int32) soHostRule {
	if k.Compare(soRetvalHelpers) < 0 {
		switch {
		case ret&1 == 0:
			return soHostRule{errno: syscall.EPERM}
		case c.Retval != 0 && c.Retval != kretval:
			return soHostRule{errno: syscall.EFAULT}
		}
	}
	if verdict, _ := ctx.CgroupVerdict(ret, c.Retval); verdict != 0 {
		return soHostRule{errno: syscall.Errno(-verdict)}
	}
	if c.Optlen < 0 || int(c.Optlen) > min(bufLen, 4096) {
		return soHostRule{errno: syscall.EFAULT}
	}
	return soHostRule{n: int(c.Optlen), val: bytes.Clone(c.Optval()[:min(int(c.Optlen), len(c.Optval()))])}
}

// Releases where the rules of the sockopt hooks change.
var (
	soIgnoresBigBuffer = bpf.KernelVersion{Major: 5, Minor: 15}
	soRetvalHelpers    = bpf.KernelVersion{Major: 5, Minor: 18}
)

// TestOracleSockopt runs the scenarios of soCases, see the comment at the top
// of the file for the two comparisons it makes.
func TestOracleSockopt(t *testing.T) {
	k := needCgroupHook(t, "cgroup_sockopt")
	cg := newSockCgroup(t)
	for _, tc := range soCases() {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needRetvalHelpers {
				if e, ok := since.Helper(helperGetRetval); ok && !k.AtLeast(e.Since) {
					t.Skipf("bpf_get_retval is in Linux %v, this is %v", e.Since, k)
				}
			}
			at := progs.AttachCgroupSetsockopt
			if tc.get {
				at = progs.AttachCgroupGetsockopt
			}
			ld := loadCgroupProg(t, cgSockopt(tc.get, tc.act), "sockopt", progs.TypeCgroupSockopt, at)

			typ, proto := unix.SOCK_STREAM, ctx.ProtoTCP
			skType := ctx.SockStream
			if tc.udp {
				typ, proto, skType = unix.SOCK_DGRAM, ctx.ProtoUDP, ctx.SockDgram
			}
			fd, err := unix.Socket(unix.AF_INET, typ|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(fd) }()
			if tc.pre != nil {
				tc.pre(t, fd)
			}
			before := soObserve(t, fd)

			ld.clear(t)
			cg.attachNow(t, ld.prog, at)
			var callErr error
			var gotN int
			var gotBuf []byte
			if tc.get {
				gotBuf = make([]byte, tc.bufLen)
				gotN, callErr = rawGetsockopt(fd, int(tc.level), int(tc.optname), gotBuf)
			} else {
				callErr = rawSetsockopt(fd, int(tc.level), int(tc.optname), tc.val)
			}
			cg.detachNow(t, at)
			rec := ld.value(t)

			// The interpreter on the context that the call implies.
			sk := &ctx.Socket{Family: ctx.AFInet, Type: skType, Protocol: proto}
			var c *ctx.Sockopt
			if tc.get {
				buf := make([]byte, tc.bufLen)
				copy(buf, tc.val)
				c, err = ctx.NewSockopt(at, sk, tc.level, tc.optname, buf)
				c.Optlen, c.Retval = int32(len(tc.val)), tc.kretval
				if tc.val == nil {
					c.Optlen = int32(tc.bufLen)
				}
			} else {
				c, err = ctx.NewSockopt(at, sk, tc.level, tc.optname, tc.val)
			}
			if err != nil {
				t.Fatal(err)
			}
			orig := tc.val
			env := &ctx.Env{}
			model, ret, merr := ld.model(c, env)
			if merr != nil {
				t.Fatalf("interpreter: %v", merr)
			}
			if v, _ := ld.slotValue(rec, "sk family"); v == 0 {
				t.Fatalf("the program did not run (the call: %s)", describe(callErr))
			}
			ld.compare(t, "record", rec, model)

			// The effect of the call.
			if !tc.get {
				after := soObserve(t, fd)
				want := soPredictSet(k, c, orig, ret, before)
				t.Logf("kernel %v: %s: call %s, mark %#x tos %#x ttl %d; the host rule says %s, mark %#x tos %#x ttl %d",
					k, tc.name, describe(callErr), after.mark, after.tos, after.ttl, describe(orNil(want.errno)),
					want.state.mark, want.state.tos, want.state.ttl)
				if !soSameErrno(callErr, want.errno) {
					t.Errorf("effect: the call returned %s, the host rule says %s", describe(callErr), describe(orNil(want.errno)))
				}
				if (callErr == nil) == (want.errno == 0) && after != want.state {
					t.Errorf("effect: the options hold mark %#x tos %#x ttl %d, the host rule says mark %#x tos %#x ttl %d",
						after.mark, after.tos, after.ttl, want.state.mark, want.state.tos, want.state.ttl)
				}
			} else {
				want := soPredictGet(k, c, ret, tc.bufLen, tc.kretval)
				t.Logf("kernel %v: %s: call %s, optlen %d, value % x; the host rule says %s, optlen %d, value % x",
					k, tc.name, describe(callErr), gotN, gotBuf[:min(len(gotBuf), 8)], describe(orNil(want.errno)), want.n, want.val[:min(len(want.val), 8)])
				if !soSameErrno(callErr, want.errno) {
					t.Errorf("effect: the call returned %s, the host rule says %s", describe(callErr), describe(orNil(want.errno)))
				}
				if callErr == nil && want.errno == 0 {
					if gotN != want.n || !bytes.Equal(gotBuf[:min(gotN, len(gotBuf))], want.val[:min(want.n, len(want.val))]) {
						t.Errorf("effect: the caller got optlen %d value % x, the host rule says optlen %d value % x",
							gotN, gotBuf[:min(gotN, len(gotBuf))], want.n, want.val[:min(want.n, len(want.val))])
					}
				}
			}
		})
	}
}

// orNil converts an errno to an error, nil for zero.
func orNil(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

// soSameErrno reports whether a call's error is the errno, nil for zero.
func soSameErrno(err error, e syscall.Errno) bool {
	if e == 0 {
		return err == nil
	}
	return errors.Is(err, e)
}
