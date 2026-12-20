package ebpf

import (
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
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

// ErrRegionLimit reports that a run looked up more distinct map values than
// the interpreter can map at once (256 per run). Repeated lookups of the same
// value share one region and do not count again. It wraps [bpf.ErrOutOfBounds].
var ErrRegionLimit = fmt.Errorf("%w: too many map value regions in one run", bpf.ErrOutOfBounds)

// atomicMu serialises the atomic instructions on shared (map value) memory,
// which several concurrent runs can reach.
var atomicMu sync.Mutex

const (
	// stackSize is the size of one call frame's stack.
	stackSize = 512

	// maxFrames is the maximum call depth, including the outermost frame.
	maxFrames = 8
)

// region is one mapped memory area.
type region struct {
	buf      []byte
	writable bool

	// shared marks memory that other runs can reach (map values).
	shared bool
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
	stacks  [maxFrames][stackSize]byte

	// vm is the program being executed; it changes on a tail call.
	vm        *VM
	tailCalls int
	call      Call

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

	// env and ctx are those of a run started by VM.RunCtx; env is never
	// nil during a run (the zero Env when the caller gave none), ctx is nil
	// for VM.Run and VM.RunContext.
	env *ctx.Env
	ctx ctx.Context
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

// mapValue maps a map value into the machine and returns a pointer to its
// first byte. Mapping the same storage again returns the same region.
func (m *machine) mapValue(buf []byte) (uint64, error) {
	return m.mapRegion(buf, true)
}

// mapRegion is mapValue with a choice of writability. A read-only region is
// not shared: it never changes, so atomics need no lock (and are refused).
func (m *machine) mapRegion(buf []byte, writable bool) (uint64, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	dyn := m.regions[regionDynamic:]
	for i := range dyn {
		if len(dyn[i].buf) == len(buf) && &dyn[i].buf[0] == &buf[0] && dyn[i].writable == writable {
			return uint64(regionDynamic+i) << 32, nil
		}
	}
	if len(dyn) >= maxDynamicRegions {
		return 0, ErrRegionLimit
	}
	m.regions = append(m.regions, region{buf: buf, writable: writable, shared: writable})
	return uint64(len(m.regions)-1) << 32, nil
}

// release drops all references to caller memory.
func (m *machine) release() {
	clear(m.regions)
	m.regions = m.regions[:regionDynamic]
	m.vm = nil
	m.halted, m.haltVal = false, 0
	m.env, m.ctx = &zeroEnv, nil
	m.call.reset()
}

// slice returns the n bytes at addr, or nil if addr is NULL, outside its
// region, or (for a write) in a read-only region. n must be at least 1.
func (m *machine) slice(addr uint64, n uint64, write bool) []byte {
	id := addr >> 32
	if id >= uint64(len(m.regions)) {
		return nil
	}
	r := &m.regions[id]
	// n comes from the guest (through Call.Bytes) and may be huge: compare
	// without adding, which could wrap around.
	off := uint64(uint32(addr))
	size := uint64(len(r.buf))
	if n > size || off > size-n || (write && !r.writable) {
		return nil
	}
	return r.buf[off : off+n]
}

// stackPtr returns the frame pointer value of the given frame: the top of
// its stack.
func stackPtr(frame int) uint64 {
	return uint64(regionStack0+frame)<<32 | stackSize
}

// enterFrame maps a fresh, zeroed stack for the frame.
func (m *machine) enterFrame(f int) {
	m.loops[f] = maxMayGoto
	m.stacks[f] = [stackSize]byte{}
	m.regions[regionStack0+f] = region{buf: m.stacks[f][:], writable: true}
}

// leaveFrame unmaps the stack of the frame so stale pointers fault.
func (m *machine) leaveFrame(f int) {
	m.regions[regionStack0+f] = region{}
}

var le = binary.LittleEndian
