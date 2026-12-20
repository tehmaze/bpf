package ctx

import (
	"encoding/binary"
	"fmt"
)

// PerfEvent is the context of a perf_event program: struct
// bpf_perf_event_data, the registers at the sample, the sample period and the
// data address. The program reads the registers with 8-byte loads and the
// other two fields with loads of any size.
type PerfEvent struct {
	arch   Arch
	layout *Layout
	regs   *Regs
	period uint64
	addr   uint64
}

var _ Context = (*PerfEvent)(nil)

// NewPerfEvent returns a zeroed context for the architecture. It panics for
// an architecture without a layout.
func NewPerfEvent(a Arch) *PerfEvent {
	l := perfEventLayouts[a]
	if l == nil {
		panic(fmt.Sprintf("ctx: no perf_event layout for %v", a))
	}
	return &PerfEvent{arch: a, layout: l, regs: NewRegs(a)}
}

// Arch returns the architecture of p.
func (p *PerfEvent) Arch() Arch { return p.arch }

// Regs returns the registers of the sample, to set up the run. Changes show
// in the context. On arm64 the program sees the first 272 bytes
// (user_pt_regs) only.
func (p *PerfEvent) Regs() *Regs { return p.regs }

// SetSamplePeriod sets sample_period.
func (p *PerfEvent) SetSamplePeriod(v uint64) { p.period = v }

// SamplePeriod returns sample_period.
func (p *PerfEvent) SamplePeriod() uint64 { return p.period }

// SetAddr sets addr, the data address of the sample.
func (p *PerfEvent) SetAddr(v uint64) { p.addr = v }

// Addr returns addr.
func (p *PerfEvent) Addr() uint64 { return p.addr }

// Layout returns the layout of bpf_perf_event_data for the architecture.
func (p *PerfEvent) Layout() *Layout { return p.layout }

// Load returns the little-endian value of size bytes at off. A narrow load
// of sample_period or addr reads the bytes of the field at off.
func (p *PerfEvent) Load(off, size uint32) (Value, error) {
	end := p.layout.Size - 16
	switch {
	case uint64(off)+uint64(size) <= uint64(end):
		return p.regs.Load(off, size)
	case off >= end:
		var b [16]byte
		binary.LittleEndian.PutUint64(b[0:], p.period)
		binary.LittleEndian.PutUint64(b[8:], p.addr)
		v, err := loadLE(b[:], off-end, size)
		return Value{Kind: KindScalar, V: v}, err
	}
	return Value{}, fmt.Errorf("%w: %d bytes at %d of %d", ErrAccess, size, off, p.layout.Size)
}

// Store refuses every write: perf_event programs cannot store to their
// context. The error wraps [ErrAccess].
func (p *PerfEvent) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: perf_event context is read-only (%d bytes at %d)", ErrAccess, size, off)
}

// Packet returns nil, false: a perf event has no packet.
func (p *PerfEvent) Packet() ([]byte, bool) { return nil, false }
