//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	stdmaps "maps"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// The tests of this file compare the verifier with the kernel on calls of
// the helpers that Cilium's programs use: bpf_fib_lookup,
// bpf_xdp_get_buff_len, bpf_xdp_load_bytes, bpf_xdp_store_bytes,
// bpf_redirect_neigh, bpf_redirect_peer, bpf_skb_set_tunnel_opt,
// bpf_skb_get_tunnel_opt and bpf_sk_assign. Each case is one program that only loads: the verdict is
// the fact. The cases call a helper correctly in every program type that is
// worth a try, and in the types that may call it, change one argument at a
// time, or what the program does around the call (a held socket reference,
// a packet pointer used afterwards, an output buffer read back).
//
// A disagreement fails the test, and a program the verifier does not judge
// is logged. Every line starts with CILH and the helper, so that the matrix
// logs can be counted.

const (
	cR0  = ebpf.R0
	cR1  = ebpf.R1
	cR2  = ebpf.R2
	cR3  = ebpf.R3
	cR4  = ebpf.R4
	cR5  = ebpf.R5
	cR6  = ebpf.R6
	cR7  = ebpf.R7
	cR8  = ebpf.R8
	cR9  = ebpf.R9
	cR10 = ebpf.R10
)

// cilEnv is a program type with what the cases need to know about it.
type cilEnv struct {
	name   string
	typ    progs.Type
	attach progs.AttachType

	// data and end are the offsets of the packet pointers in the context;
	// end is zero when the type has none.
	data, end int16

	// major and minor are the first kernel that has the program type, zero
	// for none.
	major, minor uint16

	// sockLookup is set when the type has the helpers that look a socket up
	// in the network namespace.
	sockLookup bool
}

func (e *cilEnv) pkt() bool { return e.end != 0 }

var cilEnvs = []*cilEnv{
	{name: "socket_filter", typ: progs.TypeSocketFilter, sockLookup: true},
	{name: "sched_cls", typ: progs.TypeSchedCLS, data: 76, end: 80, sockLookup: true},
	{name: "sched_act", typ: progs.TypeSchedACT, data: 76, end: 80, sockLookup: true},
	{name: "cgroup_skb", typ: progs.TypeCgroupSKB, data: 76, end: 80, sockLookup: true},
	{name: "lwt_in", typ: progs.TypeLWTIn, data: 76, end: 80},
	{name: "lwt_out", typ: progs.TypeLWTOut, data: 76, end: 80},
	{name: "lwt_xmit", typ: progs.TypeLWTXmit, data: 76, end: 80},
	{name: "lwt_seg6local", typ: progs.TypeLWTSeg6Local, data: 76, end: 80},
	{name: "xdp", typ: progs.TypeXDP, data: 0, end: 4, sockLookup: true},
	{name: "kprobe", typ: progs.TypeKprobe},
	{name: "tracepoint", typ: progs.TypeTracepoint},
	{name: "raw_tracepoint", typ: progs.TypeRawTracepoint},
	{name: "perf_event", typ: progs.TypePerfEvent},
	{name: "sock_ops", typ: progs.TypeSockOps, sockLookup: true},
	{name: "sk_skb", typ: progs.TypeSKSKB, data: 76, end: 80, sockLookup: true},
	{name: "sk_msg", typ: progs.TypeSKMsg, data: 0, end: 8},
	{name: "cgroup_sock", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate},
	{name: "cgroup_sock_addr", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Connect, sockLookup: true},
	{name: "cgroup_sockopt", typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupGetsockopt, major: 5, minor: 3},
	{name: "cgroup_sysctl", typ: progs.TypeCgroupSysctl, attach: progs.AttachCgroupSysctl, major: 5, minor: 2},
	{name: "cgroup_device", typ: progs.TypeCgroupDevice},
	{name: "sk_lookup", typ: progs.TypeSKLookup, attach: progs.AttachSKLookup, major: 5, minor: 9},
	{name: "sk_reuseport", typ: progs.TypeSKReuseport},
	{name: "flow_dissector", typ: progs.TypeFlowDissector, data: 76, end: 80},
}

func cilEnvNamed(name string) *cilEnv {
	for _, e := range cilEnvs {
		if e.name == name {
			return e
		}
	}
	panic("unknown environment " + name)
}

// cilCase is one program.
type cilCase struct {
	helper  string
	name    string
	env     *cilEnv
	license string
	maps    []MapSpec
	insns   []ebpf.Instruction

	// stricter allows the verifier to refuse the program where the kernel
	// takes it.
	stricter bool
}

// cilB builds a program: the context is in R6, and the jumps to "exit" end
// the program.
type cilB struct {
	a   ebpf.Assembler
	env *cilEnv
}

func (b *cilB) emit(in ...ebpf.Instruction) { b.a.Emit(in...) }

func (b *cilB) exitIf(in ebpf.Instruction) { b.a.Jump(in, "exit") }

func (b *cilB) build() ([]ebpf.Instruction, error) {
	b.a.Label("exit")
	b.a.Emit(ebpf.Mov64Imm(cR0, 1), ebpf.Exit())
	return b.a.Assemble()
}

// cilArg sets up one argument register of a call.
type cilArg struct {
	name string

	// pre runs before any argument is set, and may use R7 to R9 and the
	// stack; set puts the argument into its register. A nil set leaves the
	// register as the previous call left it, not initialised.
	pre func(b *cilB)
	set func(b *cilB, dst ebpf.Register)
}

func cilImm(name string, v int64) *cilArg {
	return &cilArg{name: name, set: func(b *cilB, dst ebpf.Register) {
		if v >= -1<<31 && v < 1<<31 {
			b.emit(ebpf.Mov64Imm(dst, int32(v)))
		} else {
			b.emit(ebpf.LdImm64(dst, uint64(v)))
		}
	}}
}

func cilCtx() *cilArg {
	return &cilArg{name: "ctx", set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR6)) }}
}

func cilCtxPlus(n int32) *cilArg {
	return &cilArg{name: fmt.Sprintf("ctx+%d", n), set: func(b *cilB, dst ebpf.Register) {
		b.emit(ebpf.Mov64Reg(dst, cR6), ebpf.Add64Imm(dst, n))
	}}
}

// cilInitStack writes zeros over [off, off+n) of the stack.
func cilInitStack(off, n int) func(b *cilB) {
	return func(b *cilB) {
		for o := off; o < off+n; o += 8 {
			b.emit(ebpf.StDW(cR10, int16(o), 0))
		}
	}
}

// cilStack points to the stack at off, after pre.
func cilStack(name string, off int32, pre func(b *cilB)) *cilArg {
	return &cilArg{name: name, pre: pre, set: func(b *cilB, dst ebpf.Register) {
		b.emit(ebpf.Mov64Reg(dst, cR10), ebpf.Add64Imm(dst, off))
	}}
}

// cilReg passes a register that pre filled.
func cilReg(name string, src ebpf.Register, pre func(b *cilB)) *cilArg {
	return &cilArg{name: name, pre: pre, set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, src)) }}
}

// cilRandom fills R7 with a number the kernel makes up, then shapes it: a
// mask when mask is not zero, and an addend.
func cilRandom(mask, add int32) func(b *cilB) {
	return func(b *cilB) {
		b.emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR7, cR0))
		if mask != 0 {
			b.emit(ebpf.And64Imm(cR7, mask))
		}
		if add != 0 {
			b.emit(ebpf.Add64Imm(cR7, add))
		}
	}
}

// cilMapValue looks up key 0 of the array map 0 (4 bytes of key, 64 of
// value), with a check for NULL unless unchecked, and leaves the result in R7.
func cilMapValue(unchecked bool) func(b *cilB) {
	return func(b *cilB) {
		b.emit(ebpf.StW(cR10, -200, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -200),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR7, cR0))
		if !unchecked {
			b.exitIf(ebpf.JeqImm(cR7, 0, 0))
		}
	}
}

// cilPacketPtr checks n bytes of the packet against its end and leaves the
// start in R7 and the end in R8. The packet pointers of the contexts are
// 4 bytes wide, those of an sk_msg and an
// sk_reuseport program 8.
func cilPacketPtr(n int32) func(b *cilB) {
	return func(b *cilB) {
		ld := ebpf.LdxW
		if b.env.typ == progs.TypeSKMsg || b.env.typ == progs.TypeSKReuseport {
			ld = ebpf.LdxDW
		}
		b.emit(ld(cR7, cR6, b.env.data), ld(cR8, cR6, b.env.end), ebpf.Mov64Reg(cR5, cR7), ebpf.Add64Imm(cR5, n))
		b.exitIf(ebpf.JgtReg(cR5, cR8, 0))
	}
}

// cilUnset leaves a register as no program has set it: a call scratches it.
func cilUnset() *cilArg {
	return &cilArg{name: "unset", pre: func(b *cilB) { b.emit(ebpf.CallImm(ebpf.HelperGetPrandomU32)) }}
}

// cilSockLookup takes a reference to a UDP socket into R9, and the post
// step that releases it.
func cilSockLookup(b *cilB) {
	b.emit(ebpf.StW(cR10, -96, 0), ebpf.StW(cR10, -92, 0), ebpf.StW(cR10, -88, 0),
		ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -96), ebpf.Mov64Imm(cR3, 12),
		ebpf.Mov64Imm(cR4, -1), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(ebpf.HelperSkLookupUDP))
	b.exitIf(ebpf.JeqImm(cR0, 0, 0))
	b.emit(ebpf.Mov64Reg(cR9, cR0))
}

func cilSockRelease(b *cilB) { b.emit(ebpf.Mov64Reg(cR1, cR9), ebpf.CallImm(ebpf.HelperSkRelease)) }

// cilCall is a helper call with its surroundings.
type cilCall struct {
	helper int32

	// args holds the arguments of R1 to R5, a nil one is left unset.
	args [5]*cilArg

	// pre and post run around the call.
	pre, post func(b *cilB)
}

func (c *cilCall) emit(b *cilB) {
	if c.pre != nil {
		c.pre(b)
	}
	for _, a := range c.args {
		if a != nil && a.pre != nil {
			a.pre(b)
		}
	}
	for i, a := range c.args {
		if a != nil && a.set != nil {
			a.set(b, ebpf.Register(i+1))
		}
	}
	b.emit(ebpf.CallImm(c.helper))
	if c.post != nil {
		c.post(b)
	}
}

// cilSpec describes one helper for the generator.
type cilSpec struct {
	name   string
	id     int32
	ctx    bool   // the first argument is the context
	main   string // the program type that gets the argument variants
	others []string

	// ptr and size are the registers (1 to 5) of the memory argument and
	// its size, with the size n of a correct call; uninit says that the
	// helper fills the memory.
	ptr, size, n int
	uninit       bool

	// nullable says that the memory argument may be NULL. From Linux 5.15
	// such a helper also takes the result of a lookup without a check, with
	// any size. The verifier does not: the interpreter has no memory to
	// read when the result is NULL.
	nullable bool

	// scalars are the other arguments, by register, with the correct value.
	scalars map[int]int64
}

// cilStd returns the correct arguments of the call for env.
func (s *cilSpec) std() [5]*cilArg {
	var a [5]*cilArg
	if s.ctx {
		a[0] = cilCtx()
	}
	for r, v := range s.scalars {
		a[r-1] = cilImm(fmt.Sprint(v), v)
	}
	if s.ptr != 0 {
		var pre func(b *cilB)
		if !s.uninit {
			pre = cilInitStack(-s.n, s.n)
		}
		a[s.ptr-1] = cilStack(fmt.Sprintf("fp-%d", s.n), int32(-s.n), pre)
		a[s.size-1] = cilImm(fmt.Sprint(s.n), int64(s.n))
	}
	return a
}

type cilPair struct {
	name      string
	ptr, size *cilArg
}

// memPairs are the variants of the pointer and size of a memory argument.
func (s *cilSpec) memPairs(e *cilEnv) []cilPair {
	n := s.n
	init := cilInitStack(-n, n)
	std := cilStack(fmt.Sprintf("fp-%d", n), int32(-n), init)
	sz := func(v int64) *cilArg { return cilImm(fmt.Sprint(v), v) }
	var out []cilPair
	add := func(name string, p, z *cilArg) { out = append(out, cilPair{name, p, z}) }

	for _, v := range []int64{0, 1, int64(n) - 1, int64(n) + 1, int64(2 * n), 512, 4096, -1, -int64(n), 0xffffffff, 1 << 32, 1<<32 + int64(n)} {
		add(fmt.Sprintf("size %d", v), std, sz(v))
	}
	add("size variable 1..n", &cilArg{name: "std", pre: func(b *cilB) { init(b); cilRandom(int32(n-1), 1)(b) }, set: std.set}, cilReg("r7", cR7, nil))
	add("size variable 0..n-1", &cilArg{name: "std", pre: func(b *cilB) { init(b); cilRandom(int32(n-1), 0)(b) }, set: std.set}, cilReg("r7", cR7, nil))
	add("size variable 1..2n", &cilArg{name: "std", pre: func(b *cilB) { init(b); cilRandom(int32(2*n-1), 1)(b) }, set: std.set}, cilReg("r7", cR7, nil))
	add("size unbounded", &cilArg{name: "std", pre: func(b *cilB) { init(b); cilRandom(0, 0)(b) }, set: std.set}, cilReg("r7", cR7, nil))
	add("size may be negative", &cilArg{name: "std", pre: func(b *cilB) { init(b); cilRandom(0, -1)(b) }, set: std.set}, cilReg("r7", cR7, nil))
	add("size unset", std, cilUnset())

	add("NULL", cilImm("0", 0), sz(int64(n)))
	add("NULL, size 0", cilImm("0", 0), sz(0))
	add("scalar 8", cilImm("8", 8), sz(int64(n)))
	add("pointer unset", &cilArg{name: "unset", pre: func(b *cilB) { init(b); cilUnset().pre(b) }}, sz(int64(n)))
	add("ctx", cilCtx(), sz(int64(n)))
	add("fp", cilStack("fp", 0, init), sz(int64(n)))
	add("fp+8", cilStack("fp+8", 8, init), sz(int64(n)))
	add("fp-n+1", cilStack("fp-n+1", int32(-n+1), init), sz(int64(n)))
	add("fp-n+1, size n-1", cilStack("fp-n+1", int32(-n+1), init), sz(int64(n)-1))
	add("fp-n+4, size n-4", cilStack("fp-n+4", int32(-n+4), init), sz(int64(n)-4))
	add("fp-n-4", cilStack("fp-n-4", int32(-n-4), init), sz(int64(n)))
	add("fp-n-8", cilStack("fp-n-8", int32(-n-8), init), sz(int64(n)))
	add("fp-512", cilStack("fp-512", -512, nil), sz(int64(n)))
	add("fp-512, size 8", cilStack("fp-512", -512, nil), sz(8))
	add("fp-513", cilStack("fp-513", -513, nil), sz(8))
	add("fp-520", cilStack("fp-520", -520, init), sz(8))
	add("uninitialised", cilStack("fp-n", int32(-n), nil), sz(int64(n)))
	add("half initialised", cilStack("fp-n", int32(-n), cilInitStack(-n, n/2)), sz(int64(n)))
	add("second half initialised", cilStack("fp-n", int32(-n), cilInitStack(-n/2, n/2)), sz(int64(n)))
	add("one byte not initialised", cilStack("fp-n", int32(-n), func(b *cilB) {
		b.emit(ebpf.StH(cR10, int16(-n), 0), ebpf.StB(cR10, int16(-n+2), 0), ebpf.StW(cR10, int16(-n+4), 0))
		for o := -n + 8; o < 0; o += 8 {
			b.emit(ebpf.StDW(cR10, int16(o), 0))
		}
	}), sz(int64(n)))
	add("last byte not initialised", cilStack("fp-n", int32(-n), func(b *cilB) {
		for o := -n; o < -8; o += 8 {
			b.emit(ebpf.StDW(cR10, int16(o), 0))
		}
		b.emit(ebpf.StW(cR10, -8, 0), ebpf.StH(cR10, -4, 0), ebpf.StB(cR10, -2, 0))
	}), sz(int64(n)))
	add("spilled context", cilStack("fp-n", int32(-n), func(b *cilB) {
		init(b)
		b.emit(ebpf.StxDW(cR10, cR6, int16(-n)))
	}), sz(int64(n)))
	add("spilled context, written over", cilStack("fp-n", int32(-n), func(b *cilB) {
		b.emit(ebpf.StxDW(cR10, cR6, int16(-n)))
		init2 := cilInitStack(-n+8, n-8)
		init2(b)
	}), sz(int64(n)))

	// Map values.
	mv := func(name string, off int32, unchecked bool) *cilArg {
		return &cilArg{name: name, pre: cilMapValue(unchecked), set: func(b *cilB, dst ebpf.Register) {
			b.emit(ebpf.Mov64Reg(dst, cR7))
			if off != 0 {
				b.emit(ebpf.Add64Imm(dst, off))
			}
		}}
	}
	add("map value", mv("mv", 0, false), sz(int64(n)))
	add("map value, size 64", mv("mv", 0, false), sz(64))
	add("map value, size 65", mv("mv", 0, false), sz(65))
	add("map value+8", mv("mv+8", 8, false), sz(int64(n)))
	add("map value+8, size 56", mv("mv+8", 8, false), sz(56))
	add("map value+8, size 57", mv("mv+8", 8, false), sz(57))
	add("map value-1", mv("mv-1", -1, false), sz(8))
	add("map value, unchecked", mv("mv?", 0, true), sz(int64(n)))
	add("map value, size 0", mv("mv", 0, false), sz(0))

	// Packet memory.
	if e.pkt() {
		pk := func(name string, check int32, off int32) *cilArg {
			return &cilArg{name: name, pre: cilPacketPtr(check), set: func(b *cilB, dst ebpf.Register) {
				b.emit(ebpf.Mov64Reg(dst, cR7))
				if off != 0 {
					b.emit(ebpf.Add64Imm(dst, off))
				}
			}}
		}
		add("packet", pk("pkt", int32(n), 0), sz(int64(n)))
		add("packet, one byte short", pk("pkt", int32(n)-1, 0), sz(int64(n)))
		add("packet, size 1", pk("pkt", 1, 0), sz(1))
		add("packet, size 0", pk("pkt", 1, 0), sz(0))
		add("packet+4", pk("pkt+4", int32(n)+4, 4), sz(int64(n)))
		add("packet+4, short", pk("pkt+4", int32(n), 4), sz(int64(n)))
	}
	return out
}

// cilScalarVariants are the values that a scalar argument gets.
func cilScalarVariants(e *cilEnv) []*cilArg {
	out := []*cilArg{
		cilImm("0", 0), cilImm("1", 1), cilImm("2", 2), cilImm("4", 4), cilImm("0x80", 0x80), cilImm("0x7fffffff", 0x7fffffff),
		cilImm("0xffffffff", 0xffffffff), cilImm("1<<32", 1<<32), cilImm("-1", -1),
		cilUnset(),
		cilReg("unbounded", cR7, cilRandom(0, 0)),
		cilReg("bounded", cR7, cilRandom(0xff, 0)),
		cilCtx(),
		cilStack("fp", 0, nil),
		cilStack("fp-8", -8, cilInitStack(-8, 8)),
		{name: "map value", pre: cilMapValue(false), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }},
		{name: "map value or null", pre: cilMapValue(true), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }},
	}
	if e.pkt() {
		out = append(out, &cilArg{name: "packet", pre: cilPacketPtr(1), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }})
	}
	return out
}

// cilCtxVariants are the values of the context argument.
func cilCtxVariants(e *cilEnv) []*cilArg {
	out := []*cilArg{
		cilImm("NULL", 0), cilImm("1", 1), cilStack("fp", 0, nil), cilStack("fp-8", -8, cilInitStack(-8, 8)),
		cilCtxPlus(4), cilCtxPlus(8), cilCtxPlus(-4), cilUnset(),
		{name: "map value", pre: cilMapValue(false), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }},
		{name: "map value or null", pre: cilMapValue(true), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }},
	}
	if e.pkt() {
		out = append(out, &cilArg{name: "packet", pre: cilPacketPtr(1), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }})
	}
	return out
}

// cilArrayMap is the map that the cases look values up in.
var cilArrayMap = MapSpec{Name: "arr", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}

// cilProgram builds the program of a call in env, with the stack buffers of
// the call set up by the call itself.
func cilProgram(env *cilEnv, c *cilCall) ([]ebpf.Instruction, error) {
	b := &cilB{env: env}
	b.emit(ebpf.Mov64Reg(cR6, cR1))
	c.emit(b)
	return b.build()
}

// generate returns the cases of a helper.
func (s *cilSpec) generate(t *testing.T) []cilCase {
	var out []cilCase
	add := func(env *cilEnv, name, license string, c *cilCall, extra ...MapSpec) {
		insns, err := cilProgram(env, c)
		if err != nil {
			t.Fatalf("%s %s: %v", s.name, name, err)
		}
		out = append(out, cilCase{helper: s.name, name: name, env: env, license: license, maps: append([]MapSpec{cilArrayMap}, extra...), insns: insns})
	}
	call := func(args [5]*cilArg) *cilCall { return &cilCall{helper: s.id, args: args} }

	// The correct call in every program type.
	for _, e := range cilEnvs {
		add(e, "correct call in "+e.name, "GPL", call(s.std()))
	}

	for _, name := range append([]string{s.main}, s.others...) {
		e := cilEnvNamed(name)
		add(e, "not GPL in "+name, "Proprietary", call(s.std()))
	}
	// The argument variants, in the main program type.
	for _, name := range append([]string{s.main}, s.others...) {
		e := cilEnvNamed(name)
		if s.ctx {
			for _, v := range cilCtxVariants(e) {
				a := s.std()
				a[0] = v
				add(e, "context "+v.name+" in "+name, "GPL", call(a))
			}
		}
		for _, r := range slices.Sorted(stdmaps.Keys(s.scalars)) {
			std := s.scalars[r]
			for _, v := range cilScalarVariants(e) {
				a := s.std()
				a[r-1] = v
				add(e, fmt.Sprintf("r%d (%d) %s in %s", r, std, v.name, name), "GPL", call(a))
			}
		}
		if s.ptr != 0 {
			for _, p := range s.memPairs(e) {
				a := s.std()
				a[s.ptr-1], a[s.size-1] = p.ptr, p.size
				add(e, p.name+" in "+name, "GPL", call(a))
			}
		}
	}

	// What the program does around the call.
	for _, name := range append([]string{s.main}, s.others...) {
		e := cilEnvNamed(name)
		if e.pkt() {
			c := call(s.std())
			c.pre = cilPacketPtr(1)
			c.post = func(b *cilB) { b.emit(ebpf.LdxB(cR0, cR7, 0)) }
			add(e, "packet pointer used after the call in "+name, "GPL", c)
		}
		if e.sockLookup {
			c := call(s.std())
			c.pre = cilSockLookup
			c.post = cilSockRelease
			add(e, "socket reference held over the call in "+name, "GPL", c)
			c = call(s.std())
			c.pre = cilSockLookup
			add(e, "socket reference leaked over the call in "+name, "GPL", c)
		}
		if s.ptr != 0 && s.uninit {
			n := s.n
			readAt := func(off int) func(b *cilB) {
				return func(b *cilB) { b.emit(ebpf.LdxB(cR0, cR10, int16(off))) }
			}
			for _, off := range []int{-n, -1, -n - 1} {
				c := call(s.std())
				c.post = readAt(off)
				add(e, fmt.Sprintf("initialised buffer, read at fp%d in %s", off, name), "GPL", c)
			}
			// Without the buffer set up, the call is what initialises it.
			for _, size := range []int{n, n / 2, 1} {
				for _, off := range []int{-n, -n + size - 1, -n + size, -1} {
					a := s.std()
					a[s.ptr-1] = cilStack("fp-n", int32(-n), nil)
					a[s.size-1] = cilImm(fmt.Sprint(size), int64(size))
					c := call(a)
					c.post = readAt(off)
					add(e, fmt.Sprintf("uninitialised buffer of %d, read at fp%d after in %s", size, off, name), "GPL", c)
				}
			}
			// The same through a pointer into the middle of the stack.
			a := s.std()
			a[s.ptr-1] = cilStack("fp-n", int32(-n), nil)
			c := call(a)
			c.post = func(b *cilB) { b.emit(ebpf.LdxDW(cR0, cR10, int16(-n))) }
			add(e, "uninitialised buffer, read a word after in "+name, "GPL", c)
		}
		if s.ptr != 0 && !s.uninit {
			// A read-only buffer the helper leaves as it was.
			c := call(s.std())
			c.post = func(b *cilB) { b.emit(ebpf.LdxB(cR0, cR10, int16(-s.n))) }
			add(e, "buffer read after the call in "+name, "GPL", c)
		}
		// The result: used as is, and bounded.
		c := call(s.std())
		c.post = func(b *cilB) {
			b.emit(ebpf.Mov64Reg(cR7, cR0), ebpf.StW(cR10, -200, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -200),
				ebpf.CallImm(ebpf.HelperMapLookupElem))
			b.exitIf(ebpf.JeqImm(cR0, 0, 0))
			b.emit(ebpf.Add64Reg(cR0, cR7), ebpf.LdxB(cR0, cR0, 0))
		}
		add(e, "result as an offset in a map value in "+name, "GPL", c)
		c = call(s.std())
		c.post = func(b *cilB) {
			b.emit(ebpf.Mov64Reg(cR7, cR0), ebpf.And64Imm(cR7, 7), ebpf.StW(cR10, -200, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10),
				ebpf.Add64Imm(cR2, -200), ebpf.CallImm(ebpf.HelperMapLookupElem))
			b.exitIf(ebpf.JeqImm(cR0, 0, 0))
			b.emit(ebpf.Add64Reg(cR0, cR7), ebpf.LdxB(cR0, cR0, 0))
		}
		add(e, "result masked as an offset in a map value in "+name, "GPL", c)
	}
	return out
}

// cilCheck loads a case in the kernel and judges it with the verifier.
func cilCheck(t *testing.T, k bpf.KernelVersion, rel string, c cilCase) {
	t.Helper()
	if c.env.major != 0 && !k.AtLeast(bpf.KernelVersion{Major: c.env.major, Minor: c.env.minor}) {
		t.Skipf("Linux %s has no %s programs", rel, c.env.name)
	}
	for _, m := range c.maps {
		// The types that some of the kernels do not have.
		since := map[maps.Type]bpf.KernelVersion{maps.TypeQueue: {Major: 4, Minor: 20}, maps.TypeStack: {Major: 4, Minor: 20}, maps.TypeRingBuf: {Major: 5, Minor: 8}}
		if v, ok := since[m.Type]; ok && !k.AtLeast(v) {
			t.Skipf("Linux %s has no %v maps", rel, m.Type)
		}
	}
	spec := ProgramSpec{Type: c.env.typ, AttachType: uint32(c.env.attach), License: c.license, Instructions: c.insns, Maps: c.maps}
	vp := &verifier.Program{Instructions: c.insns, Type: c.env.typ, AttachType: c.env.attach, GPL: c.license == "GPL"}
	for _, m := range c.maps {
		vm := verifier.MapSpec{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags}
		if in := m.Inner; in != nil {
			vm.Inner = &verifier.MapSpec{Type: in.Type, KeySize: in.KeySize, ValueSize: in.ValueSize, MaxEntries: in.MaxEntries, Flags: in.Flags}
		}
		vp.Maps = append(vp.Maps, vm)
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = tailLog(res.Log, 2)
		if res.Log == "" {
			t.Skipf("Linux %s refuses the load without a verifier log (%v)", rel, res.Errno)
		}
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k))
	var ve *verifier.Error
	uninit := errors.As(err, &ve) && ve.Kind == verifier.KindUninit
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		t.Logf("CILH %s %s [%s] accepts=%v, not judged: %v; %s", c.helper, rel, c.name, accepts, err, why)
	case accepts && err != nil && uninit && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}):
		// The stable series of Linux 5.10 and 5.15 took over a part of what
		// 6.1 allows with stack bytes that were never written. Their first
		// releases refuse it, and so does the verifier.
		t.Logf("CILH %s %s [%s] accepts=%v, stricter: %v; %s", c.helper, rel, c.name, accepts, err, why)
	case accepts && err != nil && c.stricter:
		t.Logf("CILH %s %s [%s] accepts=%v, stricter: %v; %s", c.helper, rel, c.name, accepts, err, why)
	case (err == nil) != accepts:
		t.Errorf("CILH %s %s [%s] accepts=%v, DISAGREE the verifier says %v; %s", c.helper, rel, c.name, accepts, errOrOK(err), why)
	default:
		t.Logf("CILH %s %s [%s] accepts=%v, agreed: %v; %s", c.helper, rel, c.name, accepts, errOrOK(err), why)
	}
}

func cilRun(t *testing.T, sp cilSpec) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, c := range sp.generate(t) {
		c.stricter = sp.nullable && strings.HasPrefix(c.name, "map value, unchecked")
		t.Run(c.name, func(t *testing.T) { cilCheck(t, k, rel, c) })
	}
}

// TestOracleCilFibLookup compares bpf_fib_lookup: its 64-byte parameter
// structure, the flags, and what a program does around the call.
func TestOracleCilFibLookup(t *testing.T) {
	cilRun(t, cilSpec{name: "fib_lookup", id: ebpf.HelperFibLookup, ctx: true, main: "sched_cls", others: []string{"xdp", "sched_act"},
		ptr: 2, size: 3, n: 64, scalars: map[int]int64{4: 0}})
}

// TestOracleCilXDPGetBuffLen compares bpf_xdp_get_buff_len.
func TestOracleCilXDPGetBuffLen(t *testing.T) {
	cilRun(t, cilSpec{name: "xdp_get_buff_len", id: ebpf.HelperXDPGetBuffLen, ctx: true, main: "xdp"})
}

// TestOracleCilXDPLoadBytes compares bpf_xdp_load_bytes.
func TestOracleCilXDPLoadBytes(t *testing.T) {
	cilRun(t, cilSpec{name: "xdp_load_bytes", id: ebpf.HelperXDPLoadBytes, ctx: true, main: "xdp", others: []string{"sched_cls"},
		ptr: 3, size: 4, n: 16, uninit: true, scalars: map[int]int64{2: 4}})
}

// TestOracleCilXDPStoreBytes compares bpf_xdp_store_bytes.
func TestOracleCilXDPStoreBytes(t *testing.T) {
	cilRun(t, cilSpec{name: "xdp_store_bytes", id: ebpf.HelperXDPStoreBytes, ctx: true, main: "xdp", others: []string{"sched_cls"},
		ptr: 3, size: 4, n: 16, scalars: map[int]int64{2: 4}})
}

// TestOracleCilRedirectNeigh compares bpf_redirect_neigh: the ifindex, the
// optional next hop with its size, and the flags.
func TestOracleCilRedirectNeigh(t *testing.T) {
	cilRun(t, cilSpec{name: "redirect_neigh", id: ebpf.HelperRedirectNeigh, main: "sched_cls", others: []string{"sched_act", "xdp"},
		ptr: 2, size: 3, n: 24, nullable: true, scalars: map[int]int64{1: 1, 4: 0}})
}

// TestOracleCilRedirectPeer compares bpf_redirect_peer.
func TestOracleCilRedirectPeer(t *testing.T) {
	cilRun(t, cilSpec{name: "redirect_peer", id: ebpf.HelperRedirectPeer, main: "sched_cls", others: []string{"sched_act", "xdp"},
		scalars: map[int]int64{1: 1, 2: 0}})
}

// TestOracleCilSkbSetTunnelOpt compares bpf_skb_set_tunnel_opt.
func TestOracleCilSkbSetTunnelOpt(t *testing.T) {
	cilRun(t, cilSpec{name: "skb_set_tunnel_opt", id: ebpf.HelperSkbSetTunnelOpt, ctx: true, main: "sched_cls", others: []string{"lwt_xmit"},
		ptr: 2, size: 3, n: 16})
}

// TestOracleCilSkbGetTunnelOpt compares bpf_skb_get_tunnel_opt.
func TestOracleCilSkbGetTunnelOpt(t *testing.T) {
	cilRun(t, cilSpec{name: "skb_get_tunnel_opt", id: ebpf.HelperSkbGetTunnelOpt, ctx: true, main: "sched_cls", others: []string{"lwt_xmit"},
		ptr: 2, size: 3, n: 16, uninit: true})
}

// skAssignCases are the programs that call bpf_sk_assign. A tc program gets
// the socket from a lookup, which gives a reference that the program has to
// release; an sk_lookup program gets it from a socket map, and the helper
// takes NULL there. Both have the context first, a different one.
func skAssignCases(t *testing.T) []cilCase {
	var out []cilCase
	add := func(env *cilEnv, name, license string, c *cilCall, extra ...MapSpec) {
		insns, err := cilProgram(env, c)
		if err != nil {
			t.Fatalf("sk_assign %s: %v", name, err)
		}
		out = append(out, cilCase{helper: "sk_assign", name: name, env: env, license: license,
			maps: append([]MapSpec{cilArrayMap}, extra...), insns: insns})
	}
	sockMap := MapSpec{Name: "socks", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	release := func(b *cilB) { b.emit(ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(ebpf.HelperSkRelease)) }
	nothing := func(b *cilB) {}
	sock := cilReg("sock", cR7, nil)

	// lookup leaves the result of a socket lookup in R7, checked for NULL
	// unless unchecked.
	lookup := func(helper int32, unchecked bool) func(b *cilB) {
		return func(b *cilB) {
			b.emit(ebpf.StW(cR10, -96, 0), ebpf.StW(cR10, -92, 0), ebpf.StW(cR10, -88, 0),
				ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -96), ebpf.Mov64Imm(cR3, 12),
				ebpf.Mov64Imm(cR4, -1), ebpf.Mov64Imm(cR5, 0), ebpf.CallImm(helper), ebpf.Mov64Reg(cR7, cR0))
			if !unchecked {
				b.exitIf(ebpf.JeqImm(cR7, 0, 0))
			}
		}
	}
	// mapSock leaves the result of a lookup in a socket map in R7.
	mapSock := func(unchecked bool) func(b *cilB) {
		return func(b *cilB) {
			b.emit(ebpf.StW(cR10, -200, 0), ebpf.LdMapFD(cR1, 1), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -200),
				ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.Mov64Reg(cR7, cR0))
			if !unchecked {
				b.exitIf(ebpf.JeqImm(cR7, 0, 0))
			}
		}
	}
	assign := func(pre, post func(b *cilB), s *cilArg, flags *cilArg) *cilCall {
		c := &cilCall{helper: ebpf.HelperSkAssign, pre: pre, post: post}
		c.args[0], c.args[1], c.args[2] = cilCtx(), s, flags
		return c
	}
	zero := cilImm("0", 0)

	// Every program type, with the socket of a lookup where the type has
	// one.
	for _, e := range cilEnvs {
		switch {
		case e.name == "sk_lookup":
			add(e, "correct call in sk_lookup", "GPL", assign(mapSock(false), release, sock, zero), sockMapSpec(sockMap)...)
		case e.sockLookup:
			add(e, "correct call in "+e.name, "GPL", assign(lookup(ebpf.HelperSkLookupUDP, false), release, sock, zero))
		default:
			add(e, "correct call in "+e.name, "GPL", assign(nil, nil, cilImm("0", 0), zero))
		}
	}

	for _, name := range []string{"sched_cls", "sched_act"} {
		e := cilEnvNamed(name)
		in := " in " + name
		udp, tcp, skc := lookup(ebpf.HelperSkLookupUDP, false), lookup(ebpf.HelperSkLookupTCP, false), lookup(ebpf.HelperSkcLookupTCP, false)
		add(e, "udp socket"+in, "GPL", assign(udp, release, sock, zero))
		add(e, "tcp socket"+in, "GPL", assign(tcp, release, sock, zero))
		add(e, "common socket"+in, "GPL", assign(skc, release, sock, zero))
		add(e, "not GPL"+in, "Proprietary", assign(udp, release, sock, zero))
		for _, f := range cilScalarVariants(e) {
			add(e, "flags "+f.name+in, "GPL", assign(udp, release, sock, f))
		}
		for _, f := range []int64{3, 4, 8, 0x100, 1 << 31, 1 << 40} {
			add(e, fmt.Sprintf("flags %#x%s", f, in), "GPL", assign(udp, release, sock, cilImm("f", f)))
		}
		add(e, "socket not released"+in, "GPL", assign(udp, nothing, sock, zero))
		add(e, "socket released twice"+in, "GPL", assign(udp, func(b *cilB) { release(b); release(b) }, sock, zero))
		add(e, "socket released before"+in, "GPL", assign(func(b *cilB) { udp(b); release(b) }, nothing, sock, zero))
		add(e, "socket not checked"+in, "GPL", assign(lookup(ebpf.HelperSkLookupUDP, true), nothing, sock, zero))
		add(e, "socket not checked, released"+in, "GPL", assign(lookup(ebpf.HelperSkLookupUDP, true), release, sock, zero))
		add(e, "assigned twice"+in, "GPL", &cilCall{helper: ebpf.HelperSkAssign, pre: udp, post: func(b *cilB) {
			b.emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperSkAssign))
			release(b)
		}, args: [5]*cilArg{cilCtx(), sock, zero}})
		add(e, "assigned after the lookup of another"+in, "GPL", &cilCall{helper: ebpf.HelperSkAssign, pre: func(b *cilB) {
			udp(b)
			b.emit(ebpf.Mov64Reg(cR8, cR7))
			tcp(b)
		}, post: func(b *cilB) {
			release(b)
			b.emit(ebpf.Mov64Reg(cR7, cR8))
			release(b)
		}, args: [5]*cilArg{cilCtx(), sock, zero}})
		// Sockets from other sources.
		add(e, "NULL"+in, "GPL", assign(nil, nil, cilImm("0", 0), zero))
		add(e, "scalar"+in, "GPL", assign(nil, nil, cilImm("1", 1), zero))
		add(e, "stack"+in, "GPL", assign(nil, nil, cilStack("fp-8", -8, cilInitStack(-8, 8)), zero))
		add(e, "context"+in, "GPL", assign(nil, nil, cilCtx(), zero))
		add(e, "unset"+in, "GPL", assign(nil, nil, cilUnset(), zero))
		add(e, "map value"+in, "GPL", assign(nil, nil, &cilArg{name: "mv", pre: cilMapValue(false), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }}, zero))
		add(e, "packet"+in, "GPL", assign(nil, nil, &cilArg{name: "pkt", pre: cilPacketPtr(8), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }}, zero))
		add(e, "socket+4"+in, "GPL", assign(udp, release, &cilArg{name: "sk+4", set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7), ebpf.Add64Imm(dst, 4)) }}, zero))
		add(e, "socket+0 by a copy"+in, "GPL", assign(func(b *cilB) { udp(b); b.emit(ebpf.Mov64Reg(cR8, cR7)) }, release,
			cilReg("sk", cR8, nil), zero))
		add(e, "full socket"+in, "GPL", assign(func(b *cilB) {
			udp(b)
			b.emit(ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(ebpf.HelperSkFullsock), ebpf.Mov64Reg(cR8, cR0))
			b.a.Jump(ebpf.JneImm(cR8, 0, 0), "have")
			release(b)
			b.exitIf(ebpf.JA(0))
			b.a.Label("have")
		}, release, cilReg("sk", cR8, nil), zero))
		add(e, "full socket, unchecked"+in, "GPL", assign(func(b *cilB) {
			udp(b)
			b.emit(ebpf.Mov64Reg(cR1, cR7), ebpf.CallImm(ebpf.HelperSkFullsock), ebpf.Mov64Reg(cR8, cR0))
		}, release, cilReg("sk", cR8, nil), zero))
		add(e, "skb->sk"+in, "GPL", assign(func(b *cilB) {
			b.emit(ebpf.LdxDW(cR7, cR6, 168))
			b.exitIf(ebpf.JeqImm(cR7, 0, 0))
		}, nothing, sock, zero))
		add(e, "skb->sk unchecked"+in, "GPL", assign(func(b *cilB) { b.emit(ebpf.LdxDW(cR7, cR6, 168)) }, nothing, sock, zero))
		// The context.
		for _, v := range cilCtxVariants(e) {
			c := assign(udp, release, sock, zero)
			c.args[0] = v
			add(e, "context "+v.name+in, "GPL", c)
		}
	}
	// Packet pointers after the call: the socket stays in R9 and the packet
	// in R7 and R8.
	for _, name := range []string{"sched_cls", "sched_act"} {
		e := cilEnvNamed(name)
		c := &cilCall{helper: ebpf.HelperSkAssign, args: [5]*cilArg{cilCtx(), cilReg("sock", cR9, nil), zero}}
		c.pre = func(b *cilB) { cilSockLookup(b); cilPacketPtr(1)(b) }
		c.post = func(b *cilB) { cilSockRelease(b); b.emit(ebpf.LdxB(cR0, cR7, 0)) }
		add(e, "packet pointer used after the call in "+name, "GPL", c)
	}

	// An sk_lookup program.
	e := cilEnvNamed("sk_lookup")
	in := " in sk_lookup"
	ms := sockMapSpec(sockMap)
	lk, lku := mapSock(false), mapSock(true)
	add(e, "socket from a map"+in, "GPL", assign(lk, release, sock, zero), ms...)
	add(e, "not GPL"+in, "Proprietary", assign(lk, release, sock, zero), ms...)
	for _, f := range []int64{1, 2, 3, 4, 0x100, 0xffffffff, 1 << 32, -1} {
		add(e, fmt.Sprintf("flags %#x%s", f, in), "GPL", assign(lk, release, sock, cilImm("f", f)), ms...)
	}
	add(e, "flags unset"+in, "GPL", assign(lk, release, sock, cilUnset()), ms...)
	add(e, "flags unbounded"+in, "GPL", assign(lk, release, sock, cilReg("rnd", cR8, func(b *cilB) { b.emit(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR8, cR0)) })), ms...)
	add(e, "socket not released"+in, "GPL", assign(lk, nothing, sock, zero), ms...)
	add(e, "socket released twice"+in, "GPL", assign(lk, func(b *cilB) { release(b); release(b) }, sock, zero), ms...)
	add(e, "socket released before"+in, "GPL", assign(func(b *cilB) { lk(b); release(b) }, nothing, sock, zero), ms...)
	add(e, "socket not checked"+in, "GPL", assign(lku, nothing, sock, zero), ms...)
	add(e, "socket not checked, released after a check"+in, "GPL", assign(lku, func(b *cilB) {
		b.exitIf(ebpf.JeqImm(cR7, 0, 0))
		release(b)
	}, sock, zero), ms...)
	add(e, "socket not checked, released"+in, "GPL", assign(lku, release, sock, zero), ms...)
	add(e, "NULL"+in, "GPL", assign(nil, nil, cilImm("0", 0), zero), ms...)
	add(e, "NULL, flags 1"+in, "GPL", assign(nil, nil, cilImm("0", 0), cilImm("1", 1)), ms...)
	add(e, "scalar"+in, "GPL", assign(nil, nil, cilImm("1", 1), zero), ms...)
	add(e, "stack"+in, "GPL", assign(nil, nil, cilStack("fp-8", -8, cilInitStack(-8, 8)), zero), ms...)
	add(e, "context"+in, "GPL", assign(nil, nil, cilCtx(), zero), ms...)
	add(e, "unset"+in, "GPL", assign(nil, nil, cilUnset(), zero), ms...)
	add(e, "map value"+in, "GPL", assign(nil, nil, &cilArg{name: "mv", pre: cilMapValue(false), set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7)) }}, zero), ms...)
	add(e, "socket+4"+in, "GPL", assign(lk, release, &cilArg{name: "sk+4", set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.Mov64Reg(dst, cR7), ebpf.Add64Imm(dst, 4)) }}, zero), ms...)
	add(e, "ctx->sk"+in, "GPL", assign(func(b *cilB) {
		b.emit(ebpf.LdxDW(cR7, cR6, 0))
		b.exitIf(ebpf.JeqImm(cR7, 0, 0))
	}, nothing, sock, zero), ms...)
	add(e, "ctx->sk unchecked"+in, "GPL", assign(func(b *cilB) { b.emit(ebpf.LdxDW(cR7, cR6, 0)) }, nothing, sock, zero), ms...)
	for _, v := range cilCtxVariants(e) {
		c := assign(lk, release, sock, zero)
		c.args[0] = v
		add(e, "context "+v.name+in, "GPL", c, ms...)
	}
	// The socket kept over other calls.
	add(e, "assigned twice"+in, "GPL", &cilCall{helper: ebpf.HelperSkAssign, pre: lk, post: func(b *cilB) {
		b.emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR7), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperSkAssign))
		release(b)
	}, args: [5]*cilArg{cilCtx(), sock, zero}}, ms...)
	add(e, "result used"+in, "GPL", assign(lk, func(b *cilB) {
		b.emit(ebpf.Mov64Reg(cR8, cR0))
		release(b)
		b.emit(ebpf.Mov64Reg(cR0, cR8))
	}, sock, zero), ms...)
	return out
}

// sockMapSpec is the extra map that an sk_lookup program uses.
func sockMapSpec(m MapSpec) []MapSpec { return []MapSpec{m} }

// TestOracleCilSkAssign compares bpf_sk_assign in a tc program, which takes
// a socket it found with a lookup or in skb->sk, and in an sk_lookup
// program, whose helper takes a socket from a socket map or NULL.
func TestOracleCilSkAssign(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, c := range skAssignCases(t) {
		t.Run(c.name, func(t *testing.T) { cilCheck(t, k, rel, c) })
	}
}
