package ebpf

import "encoding/binary"

// Memory regions. A pointer is uint64(regionID)<<32 | offset.
const (
	// regionNull is never mapped, so pointer value 0 faults.
	regionNull = 0
	// regionCtx is the read-write context (or Run memory).
	regionCtx = 1
	// regionPacket is the read-only packet.
	regionPacket = 2
	// regionStack0 is the region of the stack of frame 0; frame i uses
	// regionStack0+i.
	regionStack0 = 4
	// regionDynamic is the first region ID available for regions created at
	// run time (map values in a later phase). IDs below it are static.
	regionDynamic = 16
)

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
}

func newMachine() *machine {
	return &machine{regions: make([]region, regionDynamic, regionDynamic+16)}
}

// release drops all references to caller memory.
func (m *machine) release() {
	clear(m.regions)
	m.regions = m.regions[:regionDynamic]
}

// slice returns the n bytes at addr, or nil if addr is NULL, outside its
// region, or (for a write) in a read-only region. n must be at least 1.
func (m *machine) slice(addr uint64, n uint64, write bool) []byte {
	id := addr >> 32
	if id >= uint64(len(m.regions)) {
		return nil
	}
	r := &m.regions[id]
	end := uint64(uint32(addr)) + n
	if end > uint64(len(r.buf)) || (write && !r.writable) {
		return nil
	}
	return r.buf[uint32(addr):end]
}

// stackPtr returns the frame pointer value of the given frame: the top of
// its stack.
func stackPtr(frame int) uint64 {
	return uint64(regionStack0+frame)<<32 | stackSize
}

// enterFrame maps a fresh, zeroed stack for the frame.
func (m *machine) enterFrame(f int) {
	m.stacks[f] = [stackSize]byte{}
	m.regions[regionStack0+f] = region{buf: m.stacks[f][:], writable: true}
}

// leaveFrame unmaps the stack of the frame so stale pointers fault.
func (m *machine) leaveFrame(f int) {
	m.regions[regionStack0+f] = region{}
}

var le = binary.LittleEndian
