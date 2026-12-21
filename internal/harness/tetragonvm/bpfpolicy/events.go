package bpfpolicy

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// The maps the programs post events to: a ring buffer, or in an object for
// kernels without one (before 5.11) a perf event array.
const (
	ringEvents = "tg_rb_events"
	perfEvents = "tcpmon_map"
)

// perfBufSize is the room for events of each CPU, many times the largest
// event. A run reads all its events, so they do not add up.
const perfBufSize = 1 << 20

// attachEvents gives the perf event array of an object without a ring buffer
// its buffers, as the sensor does when it opens the array.
func (m *Machine) attachEvents() error {
	if m.Map(ringEvents) != nil {
		return nil
	}
	if a, ok := m.Map(perfEvents).(*maps.PerfEventArray); ok {
		return a.AttachAll(perfBufSize)
	}
	return nil
}

// eventReader returns a function that reads the events posted since the call
// to eventReader. It fails when a sample was lost in that time.
func (m *Machine) eventReader() (func() ([][]byte, error), error) {
	if rb, ok := m.Map(ringEvents).(*maps.RingBuf); ok {
		r := rb.Reader()
		return func() (recs [][]byte, err error) {
			for rec := range r.All() {
				recs = append(recs, rec)
			}
			return recs, nil
		}, nil
	}
	a, ok := m.Map(perfEvents).(*maps.PerfEventArray)
	if !ok {
		return nil, fmt.Errorf("the object has neither %s nor %s", ringEvents, perfEvents)
	}
	_, args, err := m.eventOffsets()
	if err != nil {
		return nil, err
	}
	return perfReader(a, args), nil
}

// perfReader is eventReader for a perf event array, with events whose arguments
// start at offset args. The array tells its reader
// of a loss only along with the next sample it stores, so the loss is taken
// from its counters instead.
func perfReader(a *maps.PerfEventArray, args int) func() ([][]byte, error) {
	before := lostSamples(a)
	r := a.Reader()
	return func() (recs [][]byte, err error) {
		for rec := range r.All() {
			if rec.Raw == nil {
				continue
			}
			b, err := trimSample(rec.Raw, args)
			if err != nil {
				return recs, err
			}
			recs = append(recs, b)
		}
		if n := lostSamples(a) - before; n > 0 {
			return recs, fmt.Errorf("%d events lost", n)
		}
		return recs, nil
	}
}

func lostSamples(a *maps.PerfEventArray) (n uint64) {
	for i := range a.MaxEntries() {
		n += a.Lost(i)
	}
	return n
}

// trimSample cuts the padding off a perf sample. Every event starts with a
// struct msg_common, whose size at offset 4 is that of the arguments, which are
// the last part of the event and start at offset args.
func trimSample(raw []byte, args int) ([]byte, error) {
	if len(raw) < max(args, 8) {
		return nil, fmt.Errorf("event of %d bytes", len(raw))
	}
	size := uint64(args) + uint64(binary.LittleEndian.Uint32(raw[4:])) //nolint:gosec // an offset.
	if n := uint64(len(raw)); size > n || n-size >= 8 {
		return nil, fmt.Errorf("event says it has %d bytes, in a sample of %d", size, n)
	}
	return raw[:size], nil
}
