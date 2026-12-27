package ebpf

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/since"
)

// Memory regions. A pointer is uint64(regionID)<<32 | offset.
const (
	// Region 0 is reserved and never mapped, so pointer value 0 faults.
	_ = 0

	// regionCtx is the read-write context (or Run memory).
	regionCtx = 1

	// regionPacket is the read-only packet.
	regionPacket = 2

	// regionMap is the handle space of maps: a map handle is
	// regionMap<<32 | index into the VM's map list. The region has no
	// memory, so dereferencing a handle faults.
	regionMap = 3

	// innerHandle marks the index of a map handle that names an inner map
	// of a map of maps, found by a lookup in this run, instead of a map of
	// the VM's list: the index is innerHandle | position in machine.inner.
	innerHandle = 1 << 31

	// maxInnerMaps bounds the number of distinct inner maps that one run
	// can look up.
	maxInnerMaps = 4096

	// regionStack0 is the region of the stack of frame 0; frame i uses
	// regionStack0+i.
	regionStack0 = 4

	// regionInsn is the handle space of instructions: the value of a jump
	// table entry, which gotox takes, is regionInsn<<32 | slot. The region
	// has no memory.
	regionInsn = 12

	// regionFunc is the handle space of functions: LD_IMM64 with source
	// PseudoFunc loads regionFunc<<32 | slot of the function's first
	// instruction, which a helper gives back to [Call.Callback]. The region
	// has no memory.
	regionFunc = 13

	// regionKey and regionValue hold the key and the value of the element
	// that bpf_for_each_map_elem is calling its callback with.
	regionKey   = 14
	regionValue = 15

	// regionDynamic is the first region ID available for regions created at
	// run time (map values). IDs below it are static.
	regionDynamic = 16

	// maxDynamicRegions bounds the number of distinct map value regions
	// that one run can create.
	maxDynamicRegions = 256
)

// ErrInnerMapLimit reports that a run looked up more distinct inner maps of
// maps of maps than the interpreter can name at once (4096 per run). It wraps
// [bpf.ErrOutOfBounds].
var ErrInnerMapLimit = fmt.Errorf("%w: too many inner maps in one run", bpf.ErrOutOfBounds)

// ErrRegionLimit reports that a run looked up more distinct map values than
// the interpreter can map at once (256 per run). Repeated lookups of the same
// value share one region and do not count again. It wraps [bpf.ErrOutOfBounds].
var ErrRegionLimit = fmt.Errorf("%w: too many map value regions in one run", bpf.ErrOutOfBounds)

// atomicMu serialises the atomic instructions on shared (map value) memory,
// which several concurrent runs can reach.
var atomicMu sync.Mutex

const (
	// stackSize is the stack of one call frame that every program has
	// mapped from the start. Linux 7.4 lets some programs use more, up to
	// maxStack, which is mapped when a frame first reaches for it.
	stackSize = 512

	// maxStack is the size of the storage of a frame's stack, and the offset
	// of the frame pointer in its region.
	maxStack = since.MaxStack

	// maxFrames is the maximum call depth, including the outermost frame.
	maxFrames = 8
)

// region is one mapped memory area.
type region struct {
	buf      []byte
	writable bool

	// shared marks memory that other runs can reach (map values).
	shared bool

	// unreadable marks the values of a map with maps.FlagWronlyProg.
	unreadable bool

	// base is the region offset of buf[0]. It is 0 but for a stack that
	// does not have its whole storage mapped.
	base uint32
}

// frame is a saved caller context of a bpf-to-bpf call.
type frame struct {
	ret   int
	saved [4]uint64 // r6-r9
	fp    uint64    // r10
}

// machine is the per-run state, recycled through a pool.
type machine struct {
	regs    [16]uint64
	regions []region
	frames  [maxFrames]frame
	stacks  [maxFrames][maxStack]byte

	// vm is the program being executed; it changes on a tail call.
	vm        *VM
	tailCalls int
	call      Call

	// inner are the inner maps that lookups in maps of maps returned in
	// this run; a handle with innerHandle set indexes it. It lives as long
	// as the run, across tail calls.
	inner []maps.Map

	// budget is the number of instructions left to run. The interpreter
	// loop keeps it in a local variable and stores it here around helper
	// calls, so that a callback run by a helper spends from the same
	// budget.
	budget uint64

	// frame is the frame of the instruction that called the helper now
	// running; a callback runs in the next one.
	frame int

	// halted is set when a helper ended the program (Call.Exit) from within
	// a callback; the value is haltVal.
	halted  bool
	haltVal uint64

	// loops are the may_goto counters, one per frame.
	loops [maxFrames]uint32

	// held counts the references to tasks that the program owns: the
	// address of the task and how many. See settleRefs.
	held map[uint64]int

	// masks are the cpumasks that the run created, see kfunc_cpumask.go.
	masks []cpumask

	// env and ctx are those of a run started by VM.RunContext; env is never
	// nil during a run (the zero Env when the caller gave none), ctx is nil
	// for VM.Run and VM.RunRaw.
	env *ctx.Env
	ctx ctx.Context

	// layout is the layout of ctx, and hdrs its header offsets for the
	// legacy packet loads when it has them; both are nil outside
	// VM.RunContext.
	layout *ctx.Layout
	hdrs   ctx.Headers
}

// zeroEnv is the Env of a run that was given none.
var zeroEnv ctx.Env

// maxMayGoto is the number of times a frame can pass a may_goto before it
// jumps (BPF_MAX_LOOPS in the kernel).
const maxMayGoto = 8 << 20

func newMachine() *machine {
	m := &machine{regions: make([]region, regionDynamic, regionDynamic+maxDynamicRegions)}
	m.call.m = m
	m.env = &zeroEnv
	return m
}

// valueRegion is the region of a value of mp: writable and readable unless the
// flags of the map say that programs may not.
func valueRegion(mp maps.Map, buf []byte) region {
	f := progFlags(mp)
	return region{buf: buf, writable: f&maps.FlagRdonlyProg == 0, unreadable: f&maps.FlagWronlyProg != 0, shared: true}
}

// progFlags returns the flags of mp that limit what a program may do.
func progFlags(mp maps.Map) uint32 {
	if f, ok := mp.(interface{ Flags() uint32 }); ok {
		return f.Flags() & (maps.FlagRdonlyProg | maps.FlagWronlyProg)
	}
	return 0
}

// mapRegion maps buf as a region of its own. A read-only region is
// not shared: it never changes, so atomics need no lock (and are refused).
func (m *machine) mapRegion(buf []byte, writable bool) (uint64, error) {
	return m.addRegion(region{buf: buf, writable: writable, shared: writable})
}

// addRegion maps r into the machine and returns a pointer to its first byte.
// Mapping the same storage with the same access again returns the same region.
func (m *machine) addRegion(r region) (uint64, error) {
	if len(r.buf) == 0 {
		return 0, nil
	}
	dyn := m.regions[regionDynamic:]
	for i := range dyn {
		if len(dyn[i].buf) == len(r.buf) && &dyn[i].buf[0] == &r.buf[0] && dyn[i].writable == r.writable && dyn[i].unreadable == r.unreadable {
			return uint64(regionDynamic+i) << 32, nil
		}
	}
	if len(dyn) >= maxDynamicRegions {
		return 0, ErrRegionLimit
	}
	m.regions = append(m.regions, r)
	return uint64(len(m.regions)-1) << 32, nil
}

// innerMap returns the handle of an inner map of a map of maps, the same one
// for the same map during a run.
func (m *machine) innerMap(mp maps.Map) (uint64, error) {
	i := slices.Index(m.inner, mp)
	if i < 0 {
		if len(m.inner) >= maxInnerMaps {
			return 0, ErrInnerMapLimit
		}
		m.inner = append(m.inner, mp)
		i = len(m.inner) - 1
	}
	return uint64(regionMap)<<32 | innerHandle | uint64(i), nil
}

// release drops all references to caller memory.
func (m *machine) release() {
	clear(m.inner)
	m.inner = m.inner[:0]
	clear(m.regions)
	m.regions = m.regions[:regionDynamic]
	clear(m.held)
	clear(m.masks)
	m.masks = m.masks[:0]
	m.vm = nil
	m.halted, m.haltVal = false, 0
	m.env, m.ctx, m.layout, m.hdrs = &zeroEnv, nil, nil, nil
	m.call.reset()
}

// slice returns the n bytes at addr, or nil if addr is NULL, outside its
// region, in a read-only region (for a write) or in a write-only one (for a
// read). n must be at least 1.
//
// It only sees what is mapped. An access that a program makes goes through
// [machine.access] or, inline, asks [machine.growStack] after a nil. The two
// are apart so that slice stays small enough to inline.
func (m *machine) slice(addr uint64, n uint64, write bool) []byte {
	id := addr >> 32
	if id >= uint64(len(m.regions)) {
		return nil
	}
	r := &m.regions[id]
	// n comes from the guest (through Call.Bytes) and may be huge: compare
	// without adding, which could wrap around. An offset below base wraps to
	// a huge one.
	off := uint64(uint32(addr)) - uint64(r.base)
	size := uint64(len(r.buf))
	if n > size || off > size-n || (write && !r.writable) || (!write && r.unreadable) {
		return nil
	}
	return r.buf[off : off+n]
}

// access is slice for an address that may be in a part of a stack that is not
// mapped yet.
func (m *machine) access(addr, n uint64, write bool) []byte {
	b := m.slice(addr, n, write)
	if b == nil && m.growStack(addr) {
		b = m.slice(addr, n, write)
	}
	return b
}

// rest returns the bytes from addr to the end of its region, for reads that
// end at a NUL, or nil if addr is in none. It ignores the access flags.
func (m *machine) rest(addr uint64) []byte {
	id := addr >> 32
	if id >= uint64(len(m.regions)) {
		return nil
	}
	m.growStack(addr)
	r := &m.regions[id]
	off := uint64(uint32(addr)) - uint64(r.base) // wraps below base
	if off >= uint64(len(r.buf)) {
		return nil
	}
	return r.buf[off:]
}

// growStack maps the rest of the stack that the program may use, zeroed, when
// addr is in the part of a frame's stack that is within the program's budget
// but not mapped yet. It reports whether it did: the region then starts at or
// below addr, so asking again for the same address is false.
func (m *machine) growStack(addr uint64) bool {
	f := addr>>32 - regionStack0
	if f >= maxFrames || m.vm == nil {
		return false
	}
	r := &m.regions[regionStack0+f]
	low := uint32(maxStack - m.vm.stack) //nolint:gosec // 0 to maxStack-stackSize
	if off := uint32(addr); r.buf == nil || off < low || off >= r.base {
		return false
	}
	clear(m.stacks[f][low:r.base])
	r.buf, r.base = m.stacks[f][low:], low
	return true
}

// stackPtr returns the frame pointer value of the given frame: the top of
// its stack.
func stackPtr(frame int) uint64 {
	return uint64(regionStack0+frame)<<32 | maxStack
}

// enterFrame maps a fresh, zeroed stack for the frame. Only the top
// stackSize bytes are zeroed and mapped; see growStack.
func (m *machine) enterFrame(f int) {
	m.loops[f] = maxMayGoto
	clear(m.stacks[f][maxStack-stackSize:])
	m.mapStack(f)
}

// mapStack maps the top stackSize bytes of the frame's stack, keeping what
// they hold.
func (m *machine) mapStack(f int) {
	m.regions[regionStack0+f] = region{buf: m.stacks[f][maxStack-stackSize:], base: maxStack - stackSize, writable: true}
}

// leaveFrame unmaps the stack of the frame so stale pointers fault.
func (m *machine) leaveFrame(f int) {
	m.regions[regionStack0+f] = region{}
}

var le = binary.LittleEndian

// ctxLoad is a load of n bytes from the typed context of a RunContext run, the
// slow path of a load whose address is in the (empty) context region. The
// access is checked against the layout, as the verifier checks it, and the
// value is what the kernel's rewritten load yields: packet pointer fields
// become pointers into the packet region.
func (m *machine) ctxLoad(addr, n uint64, signed bool) (uint64, error) {
	off := uint32(addr)
	if _, err := m.layout.Access(off, uint32(n), false, bpf.KernelVersion{}); err != nil {
		return 0, fmt.Errorf("%w: %w", bpf.ErrOutOfBounds, err)
	}
	val, err := m.ctx.Load(off, uint32(n))
	if err != nil {
		return 0, fmt.Errorf("%w: %w", bpf.ErrOutOfBounds, err)
	}
	v := val.V
	switch val.Kind {
	case ctx.KindPacket, ctx.KindPacketEnd, ctx.KindPacketMeta:
		v = uint64(regionPacket)<<32 | uint64(uint32(v))
	case ctx.KindSocket:
		// A pointer to the context's socket: a read-only image of
		// struct bpf_sock.
		h, ok := m.ctx.(ctx.SocketHolder)
		if !ok || h.Socket() == nil {
			return 0, fmt.Errorf("%w: the context has no socket", bpf.ErrOutOfBounds)
		}
		p, err := m.mapRegion(h.Socket().SockImage(), false)
		if err != nil {
			return 0, err
		}
		v = p
	}
	if signed {
		switch n {
		case 1:
			v = uint64(int64(int8(v)))
		case 2:
			v = uint64(int64(int16(v)))
		case 4:
			v = uint64(int64(int32(v)))
		}
	}
	return v, nil
}

// kernelLoad is a load of n bytes through a kernel pointer: an address that
// is not in one of the VM's regions, in a run whose Env has kernel memory. Like
// the kernel's PROBE_MEM loads of BTF pointers it never fails: an address that
// the modelled kernel memory does not map yields 0.
// Programs of the types in [probesBTFLoads] get the same 0 for the addresses
// that this function never sees, see the load instruction of the interpreter.
func (m *machine) kernelLoad(addr, n uint64, signed bool) uint64 {
	var buf [8]byte
	if m.env.Kernel.Read(buf[:n], addr) != nil {
		return 0
	}
	v := le.Uint64(buf[:])
	if signed {
		switch n {
		case 1:
			v = uint64(int64(int8(v)))
		case 2:
			v = uint64(int64(int16(v)))
		case 4:
			v = uint64(int64(int32(v)))
		}
	}
	return v
}

// ctxStore is a store of the low n bytes of v into the typed context of a
// RunContext run, from a register or (BPF_ST, which kernels from 6.6 on allow)
// an immediate.
func (m *machine) ctxStore(addr, n, v uint64) error {
	off := uint32(addr)
	if _, err := m.layout.Access(off, uint32(n), true, bpf.KernelVersion{}); err != nil {
		return fmt.Errorf("%w: %w", bpf.ErrOutOfBounds, err)
	}
	if err := m.ctx.Store(off, uint32(n), v); err != nil {
		return fmt.Errorf("%w: %w", bpf.ErrOutOfBounds, err)
	}
	return nil
}

// legacyIndex converts the offset of LD_ABS or LD_IND to an index into the
// packet region, or -1. A context that knows its headers (a socket buffer)
// says where the data and the link and network headers are in its buffer;
// otherwise the VM's rules for a plain packet apply.
func (m *machine) legacyIndex(vm *VM, off int32) int64 {
	if m.hdrs == nil {
		return vm.packetIndex(off)
	}
	data, link, net := m.hdrs.Offsets()
	switch {
	case off >= 0:
		return int64(data) + int64(off)
	case off >= skfNetOff:
		return int64(net) + int64(off) - skfNetOff
	case off >= skfLLOff:
		return int64(link) + int64(off) - skfLLOff
	}
	return -1
}
