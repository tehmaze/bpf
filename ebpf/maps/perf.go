package maps

import (
	"encoding/binary"
	"fmt"
	"iter"
	"sync"
)

// perfRecordHeader is the size of struct perf_event_header, and
// perfLostRecordSize the size of a PERF_RECORD_LOST record: the header, the
// event id and the number of lost records.
const (
	perfRecordHeader   = 8
	perfLostRecordSize = perfRecordHeader + 16
)

// PerfEventArray is a BPF_MAP_TYPE_PERF_EVENT_ARRAY: the slots a program
// writes samples to with bpf_perf_event_output. In the kernel a slot holds the
// file descriptor of a perf event on one CPU; here a slot holds a buffer that
// the host attaches with [PerfEventArray.Attach] and reads with a
// [PerfReader]. Slot i belongs to CPU i, as in the usual setup of one event
// per CPU.
//
// A sample takes the room of the record the kernel writes for a
// PERF_COUNT_SW_BPF_OUTPUT event with PERF_SAMPLE_RAW: a perf event header of
// 8 bytes, a 4-byte length and the data padded so that the length and the data
// fill a multiple of 8 bytes. The reader gets the padded data, whose padding
// bytes are zero here and unspecified in the kernel. A sample that does not
// fit is dropped and counted as lost, with -ENOSPC for the program; the
// reader sees one lost record before the next sample that is stored (the
// kernel's PERF_RECORD_LOST, 24 bytes).
//
// Map operations from the host side follow the system calls on the kernel's
// map: [PerfEventArray.Lookup] returns the 4-byte id of the buffer in a slot
// or nil, [PerfEventArray.Delete] detaches a slot, and
// [PerfEventArray.Update] is not supported because a buffer is not a value;
// use [PerfEventArray.Attach].
//
// A PerfEventArray is safe for concurrent use.
type PerfEventArray struct {
	mapFlags

	mu     sync.Mutex
	slots  []*perfBuf
	nextID uint32
	notify chan struct{}
}

// perfBuf is the buffer of one slot.
type perfBuf struct {
	id       uint32
	capacity int
	used     int

	// queue holds the records not read yet, oldest first, with the room
	// each takes in capacity.
	queue []perfEntry

	// lost is the total of dropped samples; pending the part that the
	// reader has not been told about yet.
	lost, pending uint64
}

type perfEntry struct {
	rec  PerfRecord
	size int
}

// PerfRecord is an entry of a perf buffer.
type PerfRecord struct {
	// CPU is the CPU whose buffer the record came from, the index of the
	// slot.
	CPU uint32

	// Raw is the data of a sample, padded to the kernel's alignment; nil
	// for a lost record.
	Raw []byte

	// Lost is the number of samples dropped before this record, non-zero
	// only for a lost record.
	Lost uint64
}

// NewPerfEventArray returns a perf event array with maxEntries slots, none of
// them attached.
func NewPerfEventArray(maxEntries uint32) *PerfEventArray {
	return &PerfEventArray{
		slots:  make([]*perfBuf, maxEntries),
		notify: make(chan struct{}, 1),
	}
}

// Type returns [TypePerfEventArray].
func (a *PerfEventArray) Type() Type { return TypePerfEventArray }

// KeySize returns 4.
func (a *PerfEventArray) KeySize() uint32 { return 4 }

// ValueSize returns 4, the size of a file descriptor.
func (a *PerfEventArray) ValueSize() uint32 { return 4 }

// MaxEntries returns the number of slots.
func (a *PerfEventArray) MaxEntries() uint32 { return uint32(len(a.slots)) }

// Lookup returns the id of the buffer in the slot as 4 little-endian bytes,
// or nil if the key is invalid, out of range or the slot is not attached.
func (a *PerfEventArray) Lookup(key []byte) []byte {
	if len(key) != 4 {
		return nil
	}
	i := binary.LittleEndian.Uint32(key)
	a.mu.Lock()
	defer a.mu.Unlock()
	if i >= uint32(len(a.slots)) || a.slots[i] == nil {
		return nil
	}
	return binary.LittleEndian.AppendUint32(nil, a.slots[i].id)
}

// Update fails with [ErrInvalidOperation]: attach buffers with
// [PerfEventArray.Attach].
func (a *PerfEventArray) Update(key, value []byte, flags uint64) error {
	return ErrInvalidOperation
}

// Delete detaches the buffer of the slot and drops what it holds. An invalid
// key fails with [ErrInvalidKey], a slot out of range with [ErrFull] and an
// empty slot with [ErrKeyNotExist].
func (a *PerfEventArray) Delete(key []byte) error {
	if len(key) != 4 {
		return fmt.Errorf("%w: size %d, want 4", ErrInvalidKey, len(key))
	}
	return a.Detach(binary.LittleEndian.Uint32(key))
}

// Attach gives slot index, the buffer of CPU index, room for bufSize bytes of
// records, replacing a buffer that is already there. The kernel's buffers are
// a power of two number of pages; any positive size is accepted here. It
// fails with [ErrFull] for an index out of range and [ErrInvalidSize] for a
// size that is not positive.
func (a *PerfEventArray) Attach(index uint32, bufSize int) error {
	if bufSize <= 0 {
		return fmt.Errorf("%w: perf buffer of %d bytes", ErrInvalidSize, bufSize)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= uint32(len(a.slots)) {
		return fmt.Errorf("%w: slot %d of %d", ErrFull, index, len(a.slots))
	}
	a.nextID++
	a.slots[index] = &perfBuf{id: a.nextID, capacity: bufSize}
	return nil
}

// AttachAll attaches every slot with [PerfEventArray.Attach].
func (a *PerfEventArray) AttachAll(bufSize int) error {
	for i := range a.slots {
		if err := a.Attach(uint32(i), bufSize); err != nil {
			return err
		}
	}
	return nil
}

// Detach removes the buffer of slot index. See [PerfEventArray.Delete] for
// the errors.
func (a *PerfEventArray) Detach(index uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= uint32(len(a.slots)) {
		return fmt.Errorf("%w: slot %d of %d", ErrFull, index, len(a.slots))
	}
	if a.slots[index] == nil {
		return ErrKeyNotExist
	}
	a.slots[index] = nil
	return nil
}

// Lost returns the number of samples dropped by slot index since it was
// attached, 0 for a slot that is not attached.
func (a *PerfEventArray) Lost(index uint32) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= uint32(len(a.slots)) || a.slots[index] == nil {
		return 0
	}
	return a.slots[index].lost
}

// Output stores a sample in slot index on behalf of a program running on
// cpu, as bpf_perf_event_output does once it has resolved the index. The
// errors are those of the helper: [ErrFull] for an index out of range
// (-E2BIG), [ErrKeyNotExist] for a slot that is not attached (-ENOENT),
// [ErrWrongCPU] when the slot belongs to another CPU (-EOPNOTSUPP) and
// [ErrNoSpace] when the buffer is full (-ENOSPC).
func (a *PerfEventArray) Output(index, cpu uint32, data []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if index >= uint32(len(a.slots)) {
		return fmt.Errorf("%w: slot %d of %d", ErrFull, index, len(a.slots))
	}
	b := a.slots[index]
	if b == nil {
		return ErrKeyNotExist
	}
	if index != cpu {
		return ErrWrongCPU
	}
	raw := make([]byte, (len(data)+4+7)&^7-4)
	copy(raw, data)
	size := perfRecordHeader + 4 + len(raw)
	need := size
	if b.pending > 0 {
		need += perfLostRecordSize
	}
	if b.used+need > b.capacity {
		b.lost++
		b.pending++
		return ErrNoSpace
	}
	if b.pending > 0 {
		b.queue = append(b.queue, perfEntry{rec: PerfRecord{CPU: index, Lost: b.pending}, size: perfLostRecordSize})
		b.used += perfLostRecordSize
		b.pending = 0
	}
	b.queue = append(b.queue, perfEntry{rec: PerfRecord{CPU: index, Raw: raw}, size: size})
	b.used += size
	select {
	case a.notify <- struct{}{}:
	default:
	}
	return nil
}

// Reader returns a consumer of all the slots. Readers share the buffers, so
// each record goes to exactly one of them.
func (a *PerfEventArray) Reader() *PerfReader { return &PerfReader{a: a} }

// PerfReader reads the records of a [PerfEventArray]. Records of one CPU
// come in the order they were written; the reader takes turns between the
// CPUs that have records.
type PerfReader struct {
	a    *PerfEventArray
	next int
}

// Read returns the next record and true, or the zero record and false when
// every buffer is empty. It does not block.
func (r *PerfReader) Read() (PerfRecord, bool) {
	a := r.a
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.slots)
	for i := range n {
		idx := (r.next + i) % n
		b := a.slots[idx]
		if b == nil || len(b.queue) == 0 {
			continue
		}
		e := b.queue[0]
		b.queue[0] = perfEntry{}
		b.queue = b.queue[1:]
		b.used -= e.size
		r.next = (idx + 1) % n
		return e.rec, true
	}
	return PerfRecord{}, false
}

// All returns an iterator over the records that are available now.
func (r *PerfReader) All() iter.Seq[PerfRecord] {
	return func(yield func(PerfRecord) bool) {
		for {
			rec, ok := r.Read()
			if !ok || !yield(rec) {
				return
			}
		}
	}
}

// Wakeup returns a channel that receives a value after a sample was stored.
// It holds one pending wakeup and is shared by all readers.
func (r *PerfReader) Wakeup() <-chan struct{} { return r.a.notify }
