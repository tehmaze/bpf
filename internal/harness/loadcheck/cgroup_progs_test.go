package loadcheck

import (
	"bytes"
	"fmt"
	"strconv"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The programs of the cgroup device, sysctl and sockopt oracle tests. Each
// is a recorder: it copies what it sees (context fields, helper results and
// the buffers the helpers fill) into 8-byte slots and regions of the value of
// map 0, then acts and returns a constant. The kernel runs the program at the
// hook; the interpreter runs the very same instructions on the context that
// the call implies, and the two values of the map must agree byte for byte.
// The file has no build tag, so that the builders also run on the developer's
// machine (cgroup_progs_offline_test.go).

// cgSrcSize is the size of the value of the second map of a program that asks
// for one: a zeroed source buffer for bpf_sysctl_set_new_value.
const cgSrcSize = 4096

// cgRegion is a named part of the recording value.
type cgRegion struct {
	name   string
	off, n int

	// num says that the part is one number, not a buffer.
	num bool
}

// cgProg builds a recorder. r6 holds the context, r7 the value of map 0 and,
// with a source map, r8 the value of map 1.
type cgProg struct {
	a      ebpf.Assembler
	size   int
	parts  []cgRegion
	useSrc bool
	labels int

	// kernel is the release the interpreter models, zero for the newest;
	// loadCgroupProg sets it to the running kernel.
	kernel bpf.KernelVersion
}

// newCgProg starts a recorder. A lookup that fails (it cannot) returns the
// value given to finish.
func newCgProg(useSrc bool) *cgProg {
	p := &cgProg{useSrc: useSrc}
	p.a.Emit(
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
	)
	p.a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	p.a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R0))
	if useSrc {
		p.a.Emit(
			ebpf.LdMapFD(ebpf.R1, 1),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem),
		)
		p.a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
		p.a.Emit(ebpf.Mov64Reg(ebpf.R8, ebpf.R0))
	}
	return p
}

// label returns a label name that no other call returned.
func (p *cgProg) label() string {
	p.labels++
	return "L" + strconv.Itoa(p.labels)
}

// slot reserves an 8-byte slot of the value and returns its offset.
func (p *cgProg) slot(name string) int16 {
	off := p.size
	p.parts = append(p.parts, cgRegion{name, off, 8, true})
	p.size += 8
	return int16(off)
}

// region reserves n bytes of the value, rounded up to 8.
func (p *cgProg) region(name string, n int) int {
	off := p.size
	p.parts = append(p.parts, cgRegion{name: name, off: off, n: n})
	p.size += (n + 7) &^ 7
	return off
}

func cgLdx(size uint32, dst, src ebpf.Register, off int16) ebpf.Instruction {
	switch size {
	case 1:
		return ebpf.LdxB(dst, src, off)
	case 2:
		return ebpf.LdxH(dst, src, off)
	case 4:
		return ebpf.LdxW(dst, src, off)
	}
	return ebpf.LdxDW(dst, src, off)
}

// loadCtx records a load of size bytes at off of the context.
func (p *cgProg) loadCtx(name string, off int16, size uint32) {
	s := p.slot(name)
	p.a.Emit(cgLdx(size, ebpf.R2, ebpf.R6, off), ebpf.StxDW(ebpf.R7, ebpf.R2, s))
}

// storeCtx stores the 4-byte value v at off of the context.
func (p *cgProg) storeCtx(off int16, v int32) {
	p.a.Emit(ebpf.Mov64Imm(ebpf.R2, v), ebpf.StxW(ebpf.R6, ebpf.R2, off))
}

// record stores r0 in a slot.
func (p *cgProg) record(name string) {
	p.a.Emit(ebpf.StxDW(ebpf.R7, ebpf.R0, p.slot(name)))
}

// call calls a helper whose arguments are set up and records r0.
func (p *cgProg) call(name string, id int32) {
	p.a.Emit(ebpf.CallImm(id))
	p.record(name)
}

// valuePtr sets reg to the value plus off.
func (p *cgProg) valuePtr(reg ebpf.Register, off int) {
	p.a.Emit(ebpf.Mov64Reg(reg, ebpf.R7), ebpf.Add64Imm(reg, int32(off)))
}

// stackBytes stores b at fp-off, one byte at a time, so that the kernel sees
// every byte initialised.
func (p *cgProg) stackBytes(off int16, b []byte) {
	for i, c := range b {
		p.a.Emit(ebpf.StB(ebpf.R10, off+int16(i), int32(c)))
	}
}

// finish ends the program: it returns ret, also when the lookup failed.
func (p *cgProg) finish(ret int32) {
	p.a.Emit(ebpf.Mov64Imm(ebpf.R0, ret), ebpf.Exit())
	p.a.Label("null")
	p.a.Emit(ebpf.Mov64Imm(ebpf.R0, ret), ebpf.Exit())
}

// insns assembles the program.
func (p *cgProg) insns() []ebpf.Instruction {
	insns, err := p.a.Assemble()
	if err != nil {
		panic(fmt.Sprintf("cgroup oracle program: %v", err))
	}
	return insns
}

// mapSpecs returns the specs of the maps of the program.
func (p *cgProg) mapSpecs() []MapSpec {
	ms := []MapSpec{{Name: "vals", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(max(p.size, 8)), MaxEntries: 1}}
	if p.useSrc {
		ms = append(ms, MapSpec{Name: "src", Type: maps.TypeArray, KeySize: 4, ValueSize: cgSrcSize, MaxEntries: 1})
	}
	return ms
}

// spec returns the load spec of the program.
func (p *cgProg) spec(name string, typ progs.Type, at progs.AttachType) ProgramSpec {
	return ProgramSpec{Type: typ, AttachType: uint32(at), Name: name, Instructions: p.insns(), Maps: p.mapSpecs()}
}

// model runs the program in the interpreter on c and returns the value of the
// map and the return value.
func (p *cgProg) model(c ctx.Context, env *ctx.Env) (value []byte, ret uint64, err error) {
	vals := maps.NewArray(uint32(max(p.size, 8)), 1)
	ms := []maps.Map{vals}
	if p.useSrc {
		ms = append(ms, maps.NewArray(cgSrcSize, 1))
	}
	opts := []ebpf.Option{ebpf.WithMaps(ms...)}
	if !p.kernel.IsZero() {
		// The helpers that changed between releases follow the kernel the
		// recorder ran on.
		opts = append(opts, ebpf.WithKernel(p.kernel))
	}
	vm, err := ebpf.New(p.insns(), opts...)
	if err != nil {
		return nil, 0, err
	}
	ret, err = vm.RunContext(c, env)
	return bytes.Clone(vals.Get(0)), ret, err
}

// diff describes where two values of the map differ, by recorded name.
func (p *cgProg) diff(kernel, model []byte) []string {
	var out []string
	for _, r := range p.differing(kernel, model) {
		k, m := kernel[r.off:r.off+r.n], model[r.off:r.off+r.n]
		out = append(out, fmt.Sprintf("%s: kernel %s, interpreter %s", r.name, cgShow(k, r.num), cgShow(m, r.num)))
	}
	return out
}

// differing returns the recorded parts that differ.
func (p *cgProg) differing(kernel, model []byte) []cgRegion {
	var out []cgRegion
	for _, r := range p.parts {
		if !bytes.Equal(kernel[r.off:r.off+r.n], model[r.off:r.off+r.n]) {
			out = append(out, r)
		}
	}
	return out
}

// cgShow prints a recorded part: a slot as a number, a buffer as a string.
func cgShow(b []byte, num bool) string {
	if num {
		v := int64(leU64(b))
		return fmt.Sprintf("%d (%#x)", v, uint64(v))
	}
	return strconv.Quote(string(b))
}

func leU64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

// slotValue returns the number recorded in the slot called name.
func (p *cgProg) slotValue(value []byte, name string) (int64, bool) {
	for _, r := range p.parts {
		if r.name == name && r.n == 8 {
			return int64(leU64(value[r.off:])), true
		}
	}
	return 0, false
}

// ---- device ----

// The access and device type bits of access_type (BPF_DEVCG_*).
const (
	devAccMknod uint32 = 1 << 0
	devAccRead  uint32 = 1 << 1
	devAccWrite uint32 = 1 << 2
	devBlock    uint32 = 1 << 0
	devChar     uint32 = 1 << 1
)

// cgOp is a load of size bytes at off of a context.
type cgOp struct{ off, size uint32 }

// devReads are the loads of the device program: the whole word, its halves
// and bytes, major and minor.
var devReads = []cgOp{{0, 4}, {0, 2}, {2, 2}, {0, 1}, {1, 1}, {2, 1}, {3, 1}, {4, 4}, {8, 4}}

// cgDeviceProgram records the loads that layout allows and allows every
// access but the one to the device denyMajor:denyMinor, which it denies.
func cgDeviceProgram(l *ctx.Layout, k bpf.KernelVersion, denyMajor, denyMinor int32) *cgProg {
	p := newCgProg(false)
	for _, op := range devReads {
		if _, err := l.Access(op.off, op.size, false, k); err != nil {
			continue
		}
		p.loadCtx("load"+strconv.Itoa(int(op.size))+"@"+strconv.Itoa(int(op.off)), int16(op.off), op.size)
	}
	p.a.Emit(ebpf.LdxW(ebpf.R2, ebpf.R6, 4), ebpf.LdxW(ebpf.R3, ebpf.R6, 8))
	p.a.Jump(ebpf.JneImm(ebpf.R2, denyMajor, 0), "allow")
	p.a.Jump(ebpf.JneImm(ebpf.R3, denyMinor, 0), "allow")
	p.a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	p.a.Label("allow")
	p.finish(1)
	return p
}

// ---- sysctl ----

// sysctlStep is one helper call of the sysctl helper program.
type sysctlStep struct {
	name  string
	id    int32
	n     int32  // buffer size; the string length for set
	flags int32  // flags of get_name
	data  string // the value that set_new_value stores
}

const (
	helperSysctlGetName         = 101
	helperSysctlGetCurrentValue = 102
	helperSysctlGetNewValue     = 103
	helperSysctlSetNewValue     = 104
	helperStrtol                = 105
	helperStrtoul               = 106
)

// sysctlSteps are the helper calls of the sysctl helper program, in order:
// every size of buffer at the edge, the base name flag, an unknown flag, and
// the new value before and after a replacement.
var sysctlSteps = []sysctlStep{
	{name: "name full", id: helperSysctlGetName, n: 64},
	{name: "name base", id: helperSysctlGetName, n: 64, flags: 1},
	{name: "name full n=8", id: helperSysctlGetName, n: 8},
	{name: "name base n=4", id: helperSysctlGetName, n: 4, flags: 1},
	{name: "name full n=1", id: helperSysctlGetName, n: 1},
	{name: "name flags=2", id: helperSysctlGetName, n: 16, flags: 2},
	{name: "name flags=3", id: helperSysctlGetName, n: 16, flags: 3},
	{name: "current n=64", id: helperSysctlGetCurrentValue, n: 64},
	{name: "current n=1", id: helperSysctlGetCurrentValue, n: 1},
	{name: "current n=4", id: helperSysctlGetCurrentValue, n: 4},
	{name: "new n=64", id: helperSysctlGetNewValue, n: 64},
	{name: "new n=1", id: helperSysctlGetNewValue, n: 1},
	{name: "new n=3", id: helperSysctlGetNewValue, n: 3},
	{name: "set ab", id: helperSysctlSetNewValue, data: "ab\n"},
	{name: "new after set n=64", id: helperSysctlGetNewValue, n: 64},
	{name: "new after set n=3", id: helperSysctlGetNewValue, n: 3},
	{name: "current after set n=64", id: helperSysctlGetCurrentValue, n: 64},
}

// emitSysctlStep emits the call of a step and records its result and, for a
// helper that fills a buffer, the buffer.
func (p *cgProg) emitSysctlStep(s sysctlStep) {
	if s.id == helperSysctlSetNewValue {
		p.stackBytes(-64, []byte(s.data))
		p.a.Emit(
			ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -64),
			ebpf.Mov64Imm(ebpf.R3, int32(len(s.data))),
		)
		p.call(s.name, s.id)
		return
	}
	buf := p.region(s.name+" buffer", int(s.n))
	p.a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
	p.valuePtr(ebpf.R2, buf)
	p.a.Emit(ebpf.Mov64Imm(ebpf.R3, s.n))
	if s.id == helperSysctlGetName {
		p.a.Emit(ebpf.Mov64Imm(ebpf.R4, s.flags))
	}
	p.call(s.name, s.id)
}

// recordSysctlCtx records the loads of the sysctl context.
func (p *cgProg) recordSysctlCtx() {
	for _, op := range []cgOp{{0, 4}, {4, 4}, {0, 1}, {0, 2}, {4, 2}, {6, 2}, {5, 1}, {7, 1}} {
		p.loadCtx("load"+strconv.Itoa(int(op.size))+"@"+strconv.Itoa(int(op.off)), int16(op.off), op.size)
	}
}

// cgSysctlHelpers is the program that calls every sysctl helper at its edges
// and returns 1.
func cgSysctlHelpers() *cgProg {
	p := newCgProg(false)
	p.recordSysctlCtx()
	for _, s := range sysctlSteps {
		p.emitSysctlStep(s)
	}
	p.loadCtx("file_pos after", 4, 4)
	p.finish(1)
	return p
}

// cgSysctlOverride replaces the new value with data, moves the write to the
// start of the file and records the new value it sees afterwards.
func cgSysctlOverride(data string, pos int32) *cgProg {
	p := newCgProg(false)
	p.recordSysctlCtx()
	p.emitSysctlStep(sysctlStep{name: "set", id: helperSysctlSetNewValue, data: data})
	p.storeCtx(4, pos)
	p.loadCtx("file_pos after", 4, 4)
	p.emitSysctlStep(sysctlStep{name: "new after set", id: helperSysctlGetNewValue, n: 32})
	p.finish(1)
	return p
}

// cgSysctlDeny records the context and refuses the access.
func cgSysctlDeny() *cgProg {
	p := newCgProg(false)
	p.recordSysctlCtx()
	p.emitSysctlStep(sysctlStep{name: "name full", id: helperSysctlGetName, n: 64})
	p.finish(0)
	return p
}

// cgSysctlBigSet replaces the new value with n bytes of the zeroed source
// buffer, for the largest sizes that bpf_sysctl_set_new_value takes.
func cgSysctlBigSet(sizes ...int32) *cgProg {
	p := newCgProg(true)
	p.recordSysctlCtx()
	for _, n := range sizes {
		p.a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Mov64Reg(ebpf.R2, ebpf.R8), ebpf.Mov64Imm(ebpf.R3, n))
		p.call("set "+strconv.Itoa(int(n)), helperSysctlSetNewValue)
	}
	p.finish(1)
	return p
}

// strtoxCase is one input of bpf_strtol and bpf_strtoul.
type strtoxCase struct {
	s     string
	flags int32
}

// strtoxCases are the inputs of the strtol program, each run through both
// helpers: the bases 0, 8, 10 and 16, prefixes, signs, white space, limits,
// stops at the first non-digit and the inputs that fail.
var strtoxCases = []strtoxCase{
	{"123", 10}, {"  -42xyz", 10}, {"+5", 10}, {"0x1F", 16}, {"1F", 16}, {"0x1F", 0}, {"010", 0}, {"010", 8},
	{"0x", 16}, {"0x", 0}, {"0xg", 0}, {"09", 0}, {"09", 8}, {"-5", 10}, {"-0", 10}, {"abc", 10}, {"12", 9},
	{"12", 10 | 0x20}, {"  ", 10}, {"1 2", 10}, {"12\n", 10}, {"\t\n 7", 10}, {"- 7", 10}, {"--7", 10},
	{"18446744073709551615", 10}, {"18446744073709551616", 10}, {"9223372036854775807", 10},
	{"9223372036854775808", 10}, {"-9223372036854775808", 10}, {"-9223372036854775809", 10},
	{"0xffffffffffffffff", 16}, {"0x10000000000000000", 16}, {"7fffffffffffffff", 16}, {"777", 8}, {"12", 2},
	{"12", 36}, {"12", 1},
}

// cgStrtox is the program that parses every input with bpf_strtol and
// bpf_strtoul, recording each result and the number the helper stored. The
// stored number starts as a marker so that a helper that leaves it alone
// shows.
func cgStrtox() *cgProg {
	p := newCgProg(false)
	for i, c := range strtoxCases {
		for _, h := range []struct {
			name string
			id   int32
		}{{"strtol", helperStrtol}, {"strtoul", helperStrtoul}} {
			name := fmt.Sprintf("%s %d %q base %d", h.name, i, c.s, c.flags)
			p.stackBytes(-48, []byte(c.s))
			p.a.Emit(
				ebpf.StDW(ebpf.R10, -8, 0x5a5a5a5a),
				ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -48),
				ebpf.Mov64Imm(ebpf.R2, int32(len(c.s))),
				ebpf.Mov64Imm(ebpf.R3, c.flags),
				ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -8),
			)
			p.call(name, h.id)
			p.a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R10, -8), ebpf.StxDW(ebpf.R7, ebpf.R2, p.slot(name+" result")))
		}
	}
	p.finish(1)
	return p
}

// cgStrtoxProbe calls bpf_strtol once and returns 1, which every cgroup
// program type accepts as a return value: it only asks whether the type may
// call the helper.
func cgStrtoxProbe() *cgProg {
	p := newCgProg(false)
	p.stackBytes(-48, []byte("12"))
	p.a.Emit(
		ebpf.StDW(ebpf.R10, -8, 0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -48),
		ebpf.Mov64Imm(ebpf.R2, 2),
		ebpf.Mov64Imm(ebpf.R3, 10),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -8),
	)
	p.call("strtol", helperStrtol)
	p.finish(1)
	return p
}

// ---- sockopt ----

// sockoptAct is what a sockopt program does after it recorded the context.
type sockoptAct struct {
	name string

	// rewrite is stored in the first four bytes of the value when the
	// program can see that many.
	rewrite *uint32

	// optlen, level, optname and retval are stored in the context fields.
	optlen, level, optname, retval *int32

	// helperRetval is a value for bpf_set_retval, called after
	// bpf_get_retval, whose result is recorded.
	helperRetval *int32

	// ret is the return value.
	ret int32
}

func cgPtr[T any](v T) *T { return &v }

// sockoptLadder are the sizes at which the program tests whether the value
// is that long.
var sockoptLadder = []int32{1, 2, 4, 8, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 64, 128, 256, 512, 1024, 2048, 4095, 4096, 4097}

// cgSockopt records the context, the socket, the reach of the value and its
// first bytes, acts, and records the fields again.
func cgSockopt(get bool, act sockoptAct) *cgProg {
	p := newCgProg(false)
	record := func(prefix string) {
		p.loadCtx(prefix+"level", 24, 4)
		p.loadCtx(prefix+"optname", 28, 4)
		p.loadCtx(prefix+"optlen", 32, 4)
		if get {
			p.loadCtx(prefix+"retval", 36, 4)
		}
	}
	record("")
	// The socket: family, type and protocol of struct bpf_sock.
	p.a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R6, 0))
	for _, f := range []struct {
		name string
		off  int16
	}{{"sk family", 4}, {"sk type", 8}, {"sk protocol", 12}} {
		p.a.Emit(ebpf.LdxW(ebpf.R3, ebpf.R2, f.off), ebpf.StxDW(ebpf.R7, ebpf.R3, p.slot(f.name)))
	}
	// How far optval reaches.
	for _, n := range sockoptLadder {
		s := p.slot("value reaches " + strconv.Itoa(int(n)))
		p.a.Emit(
			ebpf.LdxDW(ebpf.R4, ebpf.R6, 8), ebpf.Add64Imm(ebpf.R4, n), ebpf.LdxDW(ebpf.R5, ebpf.R6, 16),
			ebpf.Mov64Imm(ebpf.R2, 1), ebpf.JleReg(ebpf.R4, ebpf.R5, 1), ebpf.Mov64Imm(ebpf.R2, 0),
			ebpf.StxDW(ebpf.R7, ebpf.R2, s),
		)
	}
	// The first sixteen bytes of the value as words, where they exist.
	valueAt := func(name string, off int16) {
		s := p.slot(name)
		skip := p.label()
		p.a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R6, 8), ebpf.LdxDW(ebpf.R3, ebpf.R6, 16), ebpf.Mov64Reg(ebpf.R4, ebpf.R2), ebpf.Add64Imm(ebpf.R4, int32(off)+4))
		p.a.Jump(ebpf.JgtReg(ebpf.R4, ebpf.R3, 0), skip)
		p.a.Emit(ebpf.LdxW(ebpf.R5, ebpf.R2, off), ebpf.StxDW(ebpf.R7, ebpf.R5, s))
		p.a.Label(skip)
	}
	for off := int16(0); off < 16; off += 4 {
		valueAt("value["+strconv.Itoa(int(off))+":"+strconv.Itoa(int(off)+4)+"]", off)
	}

	if act.helperRetval != nil {
		p.a.Emit(ebpf.CallImm(helperGetRetval))
		p.record("bpf_get_retval")
		p.a.Emit(ebpf.Mov64Imm(ebpf.R1, *act.helperRetval))
		p.call("bpf_set_retval", helperSetRetval)
	}
	if act.rewrite != nil {
		skip := p.label()
		p.a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R6, 8), ebpf.LdxDW(ebpf.R3, ebpf.R6, 16), ebpf.Mov64Reg(ebpf.R4, ebpf.R2), ebpf.Add64Imm(ebpf.R4, 4))
		p.a.Jump(ebpf.JgtReg(ebpf.R4, ebpf.R3, 0), skip)
		p.a.Emit(ebpf.Mov64Imm(ebpf.R5, int32(*act.rewrite)), ebpf.StxW(ebpf.R2, ebpf.R5, 0))
		p.a.Label(skip)
	}
	if act.level != nil {
		p.storeCtx(24, *act.level)
	}
	if act.optname != nil {
		p.storeCtx(28, *act.optname)
	}
	if act.optlen != nil {
		p.storeCtx(32, *act.optlen)
	}
	if act.retval != nil {
		p.storeCtx(36, *act.retval)
	}
	record("after ")
	valueAt("value[0:4] after", 0)
	p.finish(act.ret)
	return p
}

// helper IDs of bpf_get_retval and bpf_set_retval.
const (
	helperGetRetval = 186
	helperSetRetval = 187
)
