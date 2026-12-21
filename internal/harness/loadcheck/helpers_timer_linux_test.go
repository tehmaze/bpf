//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// The timer oracle runs small sched_cls programs through BPF_PROG_TEST_RUN
// on the kernel, and the same instructions on the interpreter, and compares
// what the timer helpers return, what the callbacks leave in the maps and
// what the syscalls see.
//
// Map 0 holds the values (32 bytes: a counter at 0, the struct bpf_timer at
// 8, a word at 24). Map 1 is an array of 16 u64: slot i holds the result of
// step i of the program, and slot tmFired counts the callbacks that ran.

const (
	tmValueSize = 32
	tmTimerOff  = 8
	tmFired     = 15
	tmOutSlots  = 16

	// tmFarNS is a deadline that no test waits for: the timers it arms are
	// cancelled when the map is closed.
	tmFarNS = 30 * 1000 * 1000 * 1000

	// tmShortNS is the deadline of the timers that fire, and tmWait how
	// long the kernel is given to run them.
	tmShortNS = 1_000_000
	tmWait    = 60 * time.Millisecond
)

// tmStep is one timer helper call of a program.
type tmStep struct {
	op    string // init, cb, start, startAbs, cancel
	a     uint64 // init: clock id; start: nanoseconds
	flags int32  // start: flags
}

func tmNeedKernel(t *testing.T) bpf.KernelVersion {
	t.Helper()
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) {
		t.Skipf("bpf_timer is in Linux 5.15, this is %v", kv)
	}
	return kv
}

// tmValueBTF returns the BTF of a map value of size bytes with a struct
// bpf_timer at timerOff: u8 members around it.
func tmValueBTF(size, timerOff uint32) (b *btfBlob, keyID, valID uint32) {
	b = newBTFBlob()
	u8 := b.add("unsigned char", kernel.BTFInt, false, 0, 1, 8)
	u32 := b.add("unsigned int", kernel.BTFInt, false, 0, 4, 32)
	u64 := b.add("long long unsigned int", kernel.BTFInt, false, 0, 8, 64)
	timer := b.add("bpf_timer", kernel.BTFStruct, false, 2, 16,
		b.name("a"), u64, 0, b.name("b"), u64, 64)
	var members []uint32
	n := uint32(0)
	for i := uint32(0); i < timerOff; i++ {
		members = append(members, b.name(fmt.Sprintf("p%d", i)), u8, i*8)
		n++
	}
	members = append(members, b.name("timer"), timer, timerOff*8)
	n++
	for i := timerOff + 16; i < size; i++ {
		members = append(members, b.name(fmt.Sprintf("t%d", i)), u8, i*8)
		n++
	}
	valID = b.add("tmval", kernel.BTFStruct, false, n, size, members...)
	return b, u32, valID
}

// tmProgBTF returns the BTF of a program with a main function and one
// callback, and their type ids.
func tmProgBTF() (b *btfBlob, mainID, cbID uint32) {
	b = newBTFBlob()
	i32 := b.add("int", kernel.BTFInt, false, 0, 4, 1<<24|32)
	skb := b.add("__sk_buff", kernel.BTFStruct, false, 1, 4, b.name("len"), i32, 0)
	pSkb := b.add("", kernel.BTFPtr, false, 0, skb)
	pVoid := b.add("", kernel.BTFPtr, false, 0, 0)
	pInt := b.add("", kernel.BTFPtr, false, 0, i32)
	mainProto := b.add("", kernel.BTFFuncProto, false, 1, i32, b.name("ctx"), pSkb)
	mainID = b.add("tm_main", kernel.BTFFunc, false, 1, mainProto)
	cbProto := b.add("", kernel.BTFFuncProto, false, 3, i32,
		b.name("map"), pVoid, b.name("key"), pInt, b.name("value"), pVoid)
	cbID = b.add("tm_cb", kernel.BTFFunc, false, 0, cbProto)
	return b, mainID, cbID
}

// tmProg builds the program of steps on element key of map 0. Step i stores
// its helper's result in slot i of map 1. The callback, if the steps set one,
// adds 1 to the first word of the value and to slot tmFired. It returns the
// instructions and the instruction slot where the callback starts, or -1.
func tmProg(key int32, steps []tmStep) (insns []ebpf.Instruction, cbSlot int) {
	var a ebpf.Assembler
	a.Emit(
		ebpf.StW(ebpf.R10, -4, key),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
	)
	hasCB := false
	for i, s := range steps {
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, tmTimerOff))
		switch s.op {
		case "init":
			a.Emit(ebpf.LdMapFD(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R3, int32(s.a)), ebpf.CallImm(ebpf.HelperTimerInit))
		case "cb":
			hasCB = true
			a.LdFunc(ebpf.R2, "cb")
			a.Emit(ebpf.CallImm(ebpf.HelperTimerSetCallback))
		case "start":
			a.Emit(ebpf.LdImm64(ebpf.R2, s.a), ebpf.Mov64Imm(ebpf.R3, s.flags), ebpf.CallImm(ebpf.HelperTimerStart))
		case "startAbs":
			// The deadline is bpf_ktime_get_ns() + a, as an absolute time.
			a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R1), ebpf.CallImm(ebpf.HelperKtimeGetNS),
				ebpf.LdImm64(ebpf.R2, s.a), ebpf.Add64Reg(ebpf.R2, ebpf.R0),
				ebpf.Mov64Reg(ebpf.R1, ebpf.R7), ebpf.Mov64Imm(ebpf.R3, s.flags), ebpf.CallImm(ebpf.HelperTimerStart))
		case "cancel":
			a.Emit(ebpf.CallImm(ebpf.HelperTimerCancel))
		default:
			panic("tmProg: " + s.op)
		}
		a.Emit(
			ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
			ebpf.StW(ebpf.R10, -4, int32(i)),
			ebpf.LdMapFD(ebpf.R1, 1),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem),
			ebpf.JeqImm(ebpf.R0, 0, 1),
			ebpf.StxDW(ebpf.R0, ebpf.R7, 0),
		)
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit())
	mainLen := a.Len()
	if hasCB {
		a.Label("cb")
		a.Emit(
			ebpf.Mov64Reg(ebpf.R6, ebpf.R3),
			ebpf.LdxDW(ebpf.R4, ebpf.R6, 0),
			ebpf.Add64Imm(ebpf.R4, 1),
			ebpf.StxDW(ebpf.R6, ebpf.R4, 0),
			ebpf.StW(ebpf.R10, -4, tmFired),
			ebpf.LdMapFD(ebpf.R1, 1),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem),
			ebpf.JeqImm(ebpf.R0, 0, 3),
			ebpf.LdxDW(ebpf.R4, ebpf.R0, 0),
			ebpf.Add64Imm(ebpf.R4, 1),
			ebpf.StxDW(ebpf.R0, ebpf.R4, 0),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		)
	}
	insns, err := a.Assemble()
	if err != nil {
		panic(err)
	}
	if !hasCB {
		return insns, -1
	}
	for _, in := range insns[:mainLen] {
		cbSlot += in.Slots()
	}
	return insns, cbSlot
}

// tmLoad loads a program with its BTF and func_info. A failure is fatal: the
// kernel is new enough for timers, so the program is expected to load.
func tmLoad(t *testing.T, insns []ebpf.Instruction, cbSlot int, fds ...int) *Program {
	t.Helper()
	patched := make([]ebpf.Instruction, len(insns))
	copy(patched, insns)
	for i, in := range patched {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoMapFD {
			fd := fds[in.Imm]
			in.Imm = int32(fd)
			in.Imm64 = in.Imm64&^0xffffffff | uint64(uint32(fd))
			patched[i] = in
		}
	}
	code, err := ebpf.Encode(patched, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	lic := append([]byte("GPL"), 0)
	attr := bpfProgLoadAttr{
		ProgType: uint32(ProgSchedCLS), InsnCnt: uint32(len(code) / ebpf.SlotSize),
		Insns: uint64(uintptr(unsafe.Pointer(&code[0]))), License: uint64(uintptr(unsafe.Pointer(&lic[0]))),
	}
	b, mainID, cbID := tmProgBTF()
	btfFD, errno, log := loadBTF(b.bytes())
	if errno != 0 {
		t.Fatalf("the kernel refuses the program BTF: %v\n%s", errno, log)
	}
	t.Cleanup(func() { _ = unix.Close(btfFD) })
	info := []uint32{0, mainID}
	if cbSlot >= 0 {
		info = append(info, uint32(cbSlot), cbID)
	}
	var infoBytes []byte
	for _, w := range info {
		infoBytes = binary.NativeEndian.AppendUint32(infoBytes, w)
	}
	attr.ProgBTFFD, attr.FuncInfoRecSize, attr.FuncInfoCnt = uint32(btfFD), 8, uint32(len(info)/2)
	attr.FuncInfo = uint64(uintptr(unsafe.Pointer(&infoBytes[0])))
	pl := progLoader{cfg: newConfig(nil), attr: &attr, keep: [][]byte{code, lic, infoBytes}}
	fd, errno, log := pl.load()
	if errno != 0 {
		t.Fatalf("the kernel does not load the program: %v\n%s", errno, log)
	}
	p := &Program{fd: fd}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// tmPair is the kernel's map of timer values and result slots, and ours.
type tmPair struct {
	t      *testing.T
	kv     bpf.KernelVersion
	typ    maps.Type
	kVals  *kmap
	kOut   *kmap
	oVals  maps.Map
	oOut   *maps.Array
	timers *ebpf.Timers
	clock  uint64
}

// tmNewPair creates the kernel map and ours. entries is the capacity.
func tmNewPair(t *testing.T, typ maps.Type, entries uint32) *tmPair {
	t.Helper()
	kv := tmNeedKernel(t)
	b, keyID, valID := tmValueBTF(tmValueSize, tmTimerOff)
	km, errno := lsCreateMap(t, lsMapSpec{typ: typ, key: 4, value: tmValueSize, entries: entries, btf: b, keyID: keyID, valID: valID})
	if errno != 0 {
		t.Skipf("the kernel refuses a %v with a timer: %v", typ, errno)
	}
	kOut, errno := lsCreateMap(t, lsMapSpec{typ: maps.TypeArray, key: 4, value: 8, entries: tmOutSlots})
	if errno != 0 {
		t.Fatal(errno)
	}
	ours, err := maps.New(maps.Spec{Type: typ, KeySize: 4, ValueSize: tmValueSize, MaxEntries: entries, HasTimer: true, TimerOff: tmTimerOff, CPUs: 1})
	if err != nil {
		t.Fatal(err)
	}
	return &tmPair{t: t, kv: kv, typ: typ, kVals: km, kOut: kOut, oVals: ours, oOut: maps.NewArray(8, tmOutSlots), timers: ebpf.NewTimers(), clock: 1 << 20}
}

func tmKey(i uint32) []byte { return binary.LittleEndian.AppendUint32(nil, i) }

// seed stores the zero value under key in both maps (the hash types start
// empty; an array already has it).
func (p *tmPair) seed(key uint32) {
	p.t.Helper()
	z := make([]byte, tmValueSize)
	if e := p.kVals.update(tmKey(key), z, maps.UpdateAny); e != 0 {
		p.t.Fatalf("kernel update: %v", e)
	}
	if err := p.oVals.Update(tmKey(key), z, maps.UpdateAny); err != nil {
		p.t.Fatalf("our update: %v", err)
	}
}

// run test-runs the steps on element key of both and returns the results of
// the kernel and ours, by step.
func (p *tmPair) run(key int32, steps ...tmStep) (kernelRes, ourRes []uint64) {
	p.t.Helper()
	insns, cbSlot := tmProg(key, steps)
	prog := tmLoad(p.t, insns, cbSlot, p.kVals.fd, p.kOut.fd)
	for i := range tmFired {
		_ = p.kOut.update(tmKey(uint32(i)), make([]byte, 8), maps.UpdateAny)
		_ = p.oOut.Set(uint32(i), make([]byte, 8))
	}
	ret, err := prog.TestRunWith(TestRunOptions{Data: lsFrame(), DataOutSize: 128, Repeat: 1})
	if err != nil {
		p.t.Fatalf("test run: %v", err)
	}
	if ret != 1 {
		p.t.Fatalf("the program returned %d, want 1 (is the element there?)", ret)
	}
	for i := range steps {
		v, errno := p.kOut.lookup(tmKey(uint32(i)), 8)
		if errno != 0 {
			p.t.Fatalf("reading the result: %v", errno)
		}
		kernelRes = append(kernelRes, binary.NativeEndian.Uint64(v))
	}
	clock := p.clock
	set := ebpf.DefaultHelpers(ebpf.WithClock(func() uint64 { return clock }))
	vm, err := ebpf.New(insns, ebpf.WithMaps(p.oVals, p.oOut), ebpf.WithHelpers(set), ebpf.WithTimers(p.timers))
	if err != nil {
		p.t.Fatalf("our New: %v", err)
	}
	if r, err := vm.Run(nil); err != nil || r != 1 {
		p.t.Fatalf("our run = %d, %v, want 1", r, err)
	}
	for i := range steps {
		ourRes = append(ourRes, binary.LittleEndian.Uint64(p.oOut.Get(uint32(i))))
	}
	return kernelRes, ourRes
}

// compare runs steps and reports a difference in the results. It returns the
// kernel's results.
func (p *tmPair) compare(name string, key int32, steps ...tmStep) []uint64 {
	p.t.Helper()
	k, o := p.run(key, steps...)
	for i := range steps {
		if k[i] != o[i] {
			p.t.Errorf("%s: step %d (%s): kernel %#x (%v), ours %#x (%v)", name, i, steps[i].op, k[i], tmErr(k[i]), o[i], tmErr(o[i]))
		}
	}
	return k
}

func tmErr(v uint64) string {
	if n := int64(v); n < 0 && n > -4096 {
		return syscall.Errno(-n).Error()
	}
	return "value"
}

// fired returns how many callbacks the kernel and ours have run so far, and
// the first word of the value under key on each side.
func (p *tmPair) fired() (kernelN, ourN uint64) {
	p.t.Helper()
	v, errno := p.kOut.lookup(tmKey(tmFired), 8)
	if errno != 0 {
		p.t.Fatalf("reading the callback count: %v", errno)
	}
	return binary.NativeEndian.Uint64(v), binary.LittleEndian.Uint64(p.oOut.Get(tmFired))
}

// advance waits for the kernel's timers and moves ours forward to match.
func (p *tmPair) advance(ns uint64) {
	p.t.Helper()
	time.Sleep(tmWait)
	if _, err := p.timers.Advance(p.clock+ns, nil); err != nil {
		p.t.Fatalf("Advance: %v", err)
	}
}

func (p *tmPair) expectFired(name string, want uint64) {
	p.t.Helper()
	k, o := p.fired()
	if k != want || o != want {
		p.t.Errorf("%s: callbacks run: kernel %d, ours %d, want %d", name, k, o, want)
	}
}

var (
	tmInit   = func(clock uint64) tmStep { return tmStep{op: "init", a: clock} }
	tmSetCB  = tmStep{op: "cb"}
	tmCancel = tmStep{op: "cancel"}
	tmStart  = func(ns uint64, flags int32) tmStep { return tmStep{op: "start", a: ns, flags: flags} }
)

const (
	tmMonotonic = 1
	tmRealtime  = 0
	tmBoottime  = 7
)

// TestOracleTimerHelperErrnos compares what the four helpers return in each
// state of a timer. Every case runs on a fresh element, and the timers it
// arms are far away and cancelled when the maps close.
//
// The flags of bpf_timer_start are 0 before Linux 6.7, which added
// BPF_F_TIMER_ABS; BPF_F_TIMER_CPU_PIN came later. Where an older kernel
// answers -EINVAL to a flag that the newest accepts, the difference is logged
// as a documented divergence.
func TestOracleTimerHelperErrnos(t *testing.T) {
	cases := []struct {
		name  string
		steps []tmStep
		flags bool // the last step's flags may be unknown to an older kernel
	}{
		{"init monotonic", []tmStep{tmInit(tmMonotonic)}, false},
		{"init realtime", []tmStep{tmInit(tmRealtime)}, false},
		{"init boottime", []tmStep{tmInit(tmBoottime)}, false},
		{"init clock 2", []tmStep{tmInit(2)}, false},
		{"init clock 3", []tmStep{tmInit(3)}, false},
		{"init clock 11", []tmStep{tmInit(11)}, false},
		{"init clock 16", []tmStep{tmInit(16)}, false},
		{"init clock huge", []tmStep{tmInit(1 << 31)}, false},
		{"init twice", []tmStep{tmInit(tmMonotonic), tmInit(tmMonotonic)}, false},
		{"init twice, bad clock the second time", []tmStep{tmInit(tmMonotonic), tmInit(2)}, false},
		{"set callback before init", []tmStep{tmSetCB}, false},
		{"set callback", []tmStep{tmInit(tmMonotonic), tmSetCB}, false},
		{"set callback twice", []tmStep{tmInit(tmMonotonic), tmSetCB, tmSetCB}, false},
		{"start before init", []tmStep{tmStart(tmFarNS, 0)}, false},
		{"start before callback", []tmStep{tmInit(tmMonotonic), tmStart(tmFarNS, 0)}, false},
		{"start", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0)}, false},
		{"start twice", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0), tmStart(2*tmFarNS, 0)}, false},
		{"start flag 1", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 1)}, true},
		{"start flag 2", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 2)}, true},
		{"start flags 1|2", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 3)}, true},
		{"start flag 4", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 4)}, false},
		{"start flag 8", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 8)}, false},
		{"start flag 4 before init", []tmStep{tmStart(tmFarNS, 4)}, false},
		{"start flag 4 before callback", []tmStep{tmInit(tmMonotonic), tmStart(tmFarNS, 4)}, false},
		{"cancel before init", []tmStep{tmCancel}, false},
		{"cancel without callback", []tmStep{tmInit(tmMonotonic), tmCancel}, false},
		{"cancel inactive", []tmStep{tmInit(tmMonotonic), tmSetCB, tmCancel}, false},
		{"cancel armed", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0), tmCancel}, false},
		{"cancel twice", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0), tmCancel, tmCancel}, false},
		{"start after cancel", []tmStep{tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0), tmCancel, tmStart(tmFarNS, 0)}, false},
	}
	p := tmNewPair(t, maps.TypeArray, uint32(len(cases)))
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p.t = t
			k, o := p.run(int32(i), c.steps...)
			last := len(c.steps) - 1
			for j := range c.steps {
				if k[j] == o[j] {
					continue
				}
				if c.flags && j == last && k[j] == negE(int(unix.EINVAL)) && o[j] == 0 && !p.kv.AtLeast(bpf.KernelVersion{Major: 6, Minor: 7}) {
					t.Logf("documented divergence on %v: bpf_timer_start refuses flags %d with -EINVAL", p.kv, c.steps[j].flags)
					continue
				}
				t.Errorf("step %d (%s): kernel %#x (%v), ours %#x (%v)", j, c.steps[j].op, k[j], tmErr(k[j]), o[j], tmErr(o[j]))
			}
		})
	}
}

func negE(e int) uint64 { return uint64(-int64(e)) }

// TestOracleTimerFires arms a 1 ms timer whose callback counts into the map
// value and compares, after the kernel has had time to run it, the value
// that the syscall reads and the callbacks that ran, for each map type that
// takes a timer and each clock.
func TestOracleTimerFires(t *testing.T) {
	types := []struct {
		name    string
		typ     maps.Type
		entries uint32
	}{
		{"array", maps.TypeArray, 2},
		{"hash", maps.TypeHash, 2},
		{"LRU hash", maps.TypeLRUHash, 4},
	}
	for _, ty := range types {
		for _, clock := range []uint64{tmMonotonic, tmBoottime, tmRealtime} {
			t.Run(fmt.Sprintf("%s clock %d", ty.name, clock), func(t *testing.T) {
				p := tmNewPair(t, ty.typ, ty.entries)
				if ty.typ != maps.TypeArray {
					p.seed(1)
				}
				p.compare("arm", 1, tmInit(clock), tmSetCB, tmStart(tmShortNS, 0))
				p.advance(tmShortNS)
				p.expectFired("after the deadline", 1)
				kv, errno := p.kVals.lookup(tmKey(1), tmValueSize)
				if errno != 0 {
					t.Fatal(errno)
				}
				ov, err := maps.LookupElem(p.oVals, tmKey(1), 0)
				if err != nil || !bytes.Equal(kv, ov) || binary.NativeEndian.Uint64(kv) != 1 {
					t.Errorf("value after the callback: kernel %v, ours %v, %v", kv, ov, err)
				}
				// A timer fires once.
				p.advance(10 * tmShortNS)
				p.expectFired("a second wait", 1)
				// It can be armed again; the callback is kept.
				p.compare("re-arm", 1, tmStart(tmShortNS, 0))
				p.advance(tmShortNS)
				p.expectFired("after re-arming", 2)
			})
		}
	}
}

// TestOracleTimerAbsolute arms a timer with BPF_F_TIMER_ABS (Linux 6.7).
func TestOracleTimerAbsolute(t *testing.T) {
	p := tmNewPair(t, maps.TypeArray, 1)
	k, _ := p.run(0, tmInit(tmMonotonic), tmSetCB, tmStep{op: "startAbs", a: tmShortNS, flags: 1})
	if k[2] == negE(int(unix.EINVAL)) {
		t.Skipf("Linux %v has no BPF_F_TIMER_ABS (6.7)", p.kv)
	}
	if k[2] != 0 {
		t.Fatalf("start = %#x", k[2])
	}
	// The interpreter's twin run above armed its own timer at clock+1ms
	// (absolute, with the clock frozen).
	p.advance(tmShortNS)
	p.expectFired("absolute deadline", 1)
}

// TestOracleTimerCancel arms a timer with a deadline in the future, cancels
// it, and checks it does not fire; the cancel before the deadline returns 1.
func TestOracleTimerCancel(t *testing.T) {
	p := tmNewPair(t, maps.TypeArray, 2)
	const near = 20 * tmShortNS
	p.compare("arm and cancel", 0, tmInit(tmMonotonic), tmSetCB, tmStart(near, 0), tmCancel)
	p.advance(near)
	p.expectFired("cancelled", 0)
	// start moves the deadline of an armed timer.
	p.compare("arm, start again", 1, tmInit(tmMonotonic), tmSetCB, tmStart(tmFarNS, 0), tmStart(tmShortNS, 0))
	p.advance(tmShortNS)
	p.expectFired("deadline moved", 1)
}

// tmSyscallValue is the value that user space reads on both sides.
func tmSyscallValue(t *testing.T, p *tmPair, key uint32) (kernelV, ourV []byte) {
	t.Helper()
	kv, errno := p.kVals.lookup(tmKey(key), tmValueSize)
	if errno != 0 {
		t.Fatalf("kernel lookup: %v", errno)
	}
	ov, err := maps.LookupElem(p.oVals, tmKey(key), 0)
	if err != nil {
		t.Fatalf("our lookup: %v", err)
	}
	return kv, ov
}

// TestOracleTimerUserSpace compares the user-space view of a value that
// holds a timer: an update does not copy the timer bytes, a lookup returns
// them zeroed, and the update does or does not cancel an armed timer by map
// type (the interpreter models: array keeps it, hash and LRU hash cancel it).
func TestOracleTimerUserSpace(t *testing.T) {
	types := []struct {
		name    string
		typ     maps.Type
		entries uint32
	}{
		{"array", maps.TypeArray, 2},
		{"hash", maps.TypeHash, 2},
		{"LRU hash", maps.TypeLRUHash, 4},
	}
	for _, ty := range types {
		t.Run(ty.name, func(t *testing.T) {
			p := tmNewPair(t, ty.typ, ty.entries)
			if ty.typ != maps.TypeArray {
				p.seed(1)
			}
			const near = 20 * tmShortNS
			p.compare("arm", 1, tmInit(tmMonotonic), tmSetCB, tmStart(near, 0))
			v := bytes.Repeat([]byte{0xee}, tmValueSize)
			if e := p.kVals.update(tmKey(1), v, maps.UpdateAny); e != 0 {
				t.Fatalf("kernel update: %v", e)
			}
			if err := p.oVals.Update(tmKey(1), v, maps.UpdateAny); err != nil {
				t.Fatalf("our update: %v", err)
			}
			kv, ov := tmSyscallValue(t, p, 1)
			if !bytes.Equal(kv, ov) {
				t.Errorf("lookup after the update: kernel %v, ours %v", kv, ov)
			}
			t.Logf("kernel value after the update: %v", kv)
			p.advance(near)
			k, o := p.fired()
			if k != o {
				t.Errorf("an update of an armed timer: kernel ran %d callbacks, ours %d", k, o)
			}
			t.Logf("callbacks after an update: %d", k)
		})
	}
}

// TestOracleTimerElementDelete deletes an element with an armed timer from
// user space and checks that the timer does not fire, then does the same from
// a second program for the hash types.
func TestOracleTimerElementDelete(t *testing.T) {
	for _, ty := range []struct {
		name string
		typ  maps.Type
	}{{"hash", maps.TypeHash}, {"LRU hash", maps.TypeLRUHash}} {
		t.Run(ty.name, func(t *testing.T) {
			p := tmNewPair(t, ty.typ, 4)
			p.seed(1)
			const near = 20 * tmShortNS
			p.compare("arm", 1, tmInit(tmMonotonic), tmSetCB, tmStart(near, 0))
			if e := p.kVals.delete(tmKey(1)); e != 0 {
				t.Fatalf("kernel delete: %v", e)
			}
			if err := p.oVals.Delete(tmKey(1)); err != nil {
				t.Fatalf("our delete: %v", err)
			}
			p.advance(near)
			p.expectFired("after the delete", 0)
			// The element is back with a fresh timer.
			p.seed(1)
			p.compare("fresh element", 1, tmStart(tmFarNS, 0), tmCancel, tmInit(tmMonotonic))
		})
	}
}

// TestOracleTimerMapCreate compares which maps the kernel accepts with a
// struct bpf_timer in the value. The kernel follows the newest rule: array,
// hash and LRU hash; per-CPU maps and the others answer EOPNOTSUPP (older
// kernels ENOTSUPP, 524, or EINVAL), logged as documented divergences.
func TestOracleTimerMapCreate(t *testing.T) {
	kv := tmNeedKernel(t)
	cases := []struct {
		name           string
		typ            maps.Type
		key            uint32
		entries, flags uint32
		timerOff       uint32
	}{
		{"array", maps.TypeArray, 4, 1, 0, 8},
		{"array, timer at 0", maps.TypeArray, 4, 1, 0, 0},
		{"array, timer at 16", maps.TypeArray, 4, 1, 0, 16},
		{"hash", maps.TypeHash, 4, 1, 0, 8},
		{"hash, no prealloc", maps.TypeHash, 4, 1, 1, 8},
		{"LRU hash", maps.TypeLRUHash, 4, 4, 0, 8},
		{"per-CPU array", maps.TypePerCPUArray, 4, 1, 0, 8},
		{"per-CPU hash", maps.TypePerCPUHash, 4, 1, 0, 8},
		{"LRU per-CPU hash", maps.TypeLRUPerCPUHash, 4, 4, 0, 8},
		{"array with an unaligned timer", maps.TypeArray, 4, 1, 0, 4},
		{"hash with an unaligned timer", maps.TypeHash, 4, 1, 0, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, keyID, valID := tmValueBTF(tmValueSize, c.timerOff)
			_, errno := lsCreateMap(t, lsMapSpec{typ: c.typ, key: c.key, value: tmValueSize, entries: c.entries, flags: c.flags, btf: b, keyID: keyID, valID: valID})
			_, err := maps.New(maps.Spec{Type: c.typ, KeySize: c.key, ValueSize: tmValueSize, MaxEntries: c.entries, Flags: c.flags, HasTimer: true, TimerOff: c.timerOff, CPUs: 1})
			t.Logf("kernel errno %d (%v), ours %v", int(errno), errno, err)
			switch {
			case c.timerOff%8 != 0 && errno == 0 && err != nil:
				t.Logf("documented divergence on %v: the kernel accepts an unaligned timer", kv)
			case (errno == 0) != (err == nil):
				t.Errorf("kernel refuses: %v (errno %d), ours refuses: %v", errno != 0, int(errno), err != nil)
			case errno == 524 && maps.Errno(err) == int(unix.EOPNOTSUPP):
				t.Logf("documented divergence on %v: the kernel answers ENOTSUPP", kv)
			case errno != 0 && int(errno) != maps.Errno(err):
				t.Errorf("kernel errno %d, ours %d (%v)", int(errno), maps.Errno(err), err)
			}
		})
	}
}
