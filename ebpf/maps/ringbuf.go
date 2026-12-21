package maps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"sync"
	"unsafe"
)

// Ring buffer constants from include/uapi/linux/bpf.h (BPF_RB_*) and
// kernel/bpf/ringbuf.c.
const (
	// RingBufNoWakeup is BPF_RB_NO_WAKEUP: do not wake the consumer for
	// this record.
	RingBufNoWakeup uint64 = 1

	// RingBufForceWakeup is BPF_RB_FORCE_WAKEUP: wake the consumer even if
	// it has not caught up with this record.
	RingBufForceWakeup uint64 = 2

	// RingBufAvailData is BPF_RB_AVAIL_DATA: the number of bytes between
	// the consumer and the producer position.
	RingBufAvailData uint64 = 0

	// RingBufRingSize is BPF_RB_RING_SIZE: the size of the data area.
	RingBufRingSize uint64 = 1

	// RingBufConsPos is BPF_RB_CONS_POS: the consumer position.
	RingBufConsPos uint64 = 2

	// RingBufProdPos is BPF_RB_PROD_POS: the producer position.
	RingBufProdPos uint64 = 3

	// RingBufBusyBit is set in the length of a record header while the
	// record is reserved but not yet committed (BPF_RINGBUF_BUSY_BIT).
	RingBufBusyBit uint32 = 1 << 31

	// RingBufDiscardBit is set in the length of a discarded record
	// (BPF_RINGBUF_DISCARD_BIT).
	RingBufDiscardBit uint32 = 1 << 30

	// RingBufHeaderSize is the size of the record header in bytes
	// (BPF_RINGBUF_HDR_SZ): a u32 length with the two flag bits above,
	// followed by a u32 page offset.
	RingBufHeaderSize = 8

	// PageSize is the page size the ring buffer sizes are a multiple of.
	// The kernel uses the page size of the machine; this package always
	// uses 4096.
	PageSize = 4096

	// maxRingBufSize bounds the data area. The kernel accepts larger
	// sizes while it has the memory; this package allocates the area at
	// creation and stops at 1 GiB.
	maxRingBufSize = 1 << 30

	// maxRingBufRecord is the largest record the kernel reserves
	// (RINGBUF_MAX_RECORD_SZ, UINT_MAX/4).
	maxRingBufRecord = 1<<30 - 1

	// ringBufMetaPages is the number of pages that precede the data area
	// in the kernel's allocation: one of bookkeeping, the consumer page
	// and the producer page. The page offset field of a record header is
	// counted from the start of that allocation.
	ringBufMetaPages = 3
)

// Errors of the ring buffer and the perf event array. A full ring or perf
// buffer reports [ErrNoSpace].
var (
	// ErrInvalidSize reports a ring buffer size that is not a power of two
	// that is a multiple of [PageSize], or a perf buffer size that is not
	// positive (EINVAL at creation).
	ErrInvalidSize = errors.New("maps: invalid size")

	// ErrNotReserved reports a record that was not reserved from this ring
	// buffer, or was already submitted or discarded. The kernel's verifier
	// rejects such programs, so a helper turns it into an invalid-program
	// error.
	ErrNotReserved = errors.New("maps: not a live ring buffer reservation")

	// ErrWrongCPU reports a perf event output to a slot whose buffer
	// belongs to another CPU than the one the program runs on
	// (EOPNOTSUPP).
	ErrWrongCPU = errors.New("maps: perf buffer belongs to another CPU")
)

// RingBuf is a BPF_MAP_TYPE_RINGBUF (Linux 5.8): a ring of variable-length
// records that many producers fill and one consumer drains.
//
// A program reserves a record with [RingBuf.Reserve], fills it and commits it
// with [RingBuf.Submit] or [RingBuf.Discard], or writes it in one step with
// [RingBuf.Output]. The host consumes the records in order with a
// [RingBufReader].
//
// The layout follows kernel/bpf/ringbuf.c. Positions are byte counters that
// only grow; a position modulo the size of the data area is an offset in it.
// Every record has an 8-byte header and is padded to a multiple of 8 bytes.
// The header holds the length of the payload, with [RingBufBusyBit] set from
// the reservation until the commit and [RingBufDiscardBit] set when the
// record was discarded. A reservation succeeds when the record fits in the
// area and the producer would not get a full area ahead of the consumer,
// that is when producer position plus record size minus consumer position is
// below the size of the area.
//
// A RingBuf has no keys or values: [RingBuf.Lookup] returns nil and
// [RingBuf.Update] and [RingBuf.Delete] fail with [ErrInvalidOperation]. The
// kernel refuses the same system calls on a ring buffer.
//
// A RingBuf is safe for concurrent use. Record memory returned by Reserve is
// owned by the caller until it is submitted or discarded.
type RingBuf struct {
	mapFlags

	mu   sync.Mutex
	data []byte
	mask uint64

	// cons and prod are the consumer and producer positions.
	cons, prod uint64

	// live are the reservations that are not committed yet, by the first
	// byte of their payload.
	live map[*byte]*reservation

	// wake carries a token whenever a commit asks to wake the consumer.
	wake chan struct{}
}

// reservation is a record between Reserve and Submit or Discard.
type reservation struct {
	// hdr is the offset of the record header in the data area.
	hdr uint64

	size uint32

	// scratch holds the payload of a record that would wrap around the end
	// of the data area (the kernel maps the area twice to avoid this) and
	// of a record with no payload. It is copied into place on submit.
	scratch []byte
}

// NewRingBuf returns a ring buffer whose data area is size bytes: a power of
// two and a multiple of [PageSize], at most 1 GiB. Other sizes fail with
// [ErrInvalidSize], as the kernel fails the creation with EINVAL.
func NewRingBuf(size uint32) (*RingBuf, error) {
	if size == 0 || size&(size-1) != 0 || size%PageSize != 0 || size > maxRingBufSize {
		return nil, fmt.Errorf("%w: ring buffer of %d bytes must be a power of two and a multiple of %d", ErrInvalidSize, size, PageSize)
	}
	return &RingBuf{
		data: make([]byte, size),
		mask: uint64(size) - 1,
		live: make(map[*byte]*reservation),
		wake: make(chan struct{}, 1),
	}, nil
}

// Type returns [TypeRingBuf].
func (r *RingBuf) Type() Type { return TypeRingBuf }

// KeySize returns 0.
func (r *RingBuf) KeySize() uint32 { return 0 }

// ValueSize returns 0.
func (r *RingBuf) ValueSize() uint32 { return 0 }

// MaxEntries returns the size of the data area in bytes.
func (r *RingBuf) MaxEntries() uint32 { return uint32(len(r.data)) }

// Lookup returns nil: a ring buffer has no elements.
func (r *RingBuf) Lookup([]byte) []byte { return nil }

// Update fails with [ErrInvalidOperation].
func (r *RingBuf) Update(key, value []byte, flags uint64) error { return ErrInvalidOperation }

// Delete fails with [ErrInvalidOperation].
func (r *RingBuf) Delete([]byte) error { return ErrInvalidOperation }

func (r *RingBuf) recordSize(size uint32) uint64 {
	return (uint64(size) + RingBufHeaderSize + 7) &^ 7
}

// Reserve reserves a record with a payload of size bytes and returns its
// memory, or nil. The record is busy: the consumer cannot read it, nor the
// records reserved after it, until it is committed with [RingBuf.Submit] or
// [RingBuf.Discard]. The returned slice is writable and its capacity equals
// its length.
//
// Reserve returns nil, as bpf_ringbuf_reserve returns NULL, for non-zero
// flags, a size above 1<<30-1, a record larger than the data area and a
// full ring. The memory of a record that is never committed stays busy
// forever; the kernel's verifier rejects programs that can leave a
// reservation open.
func (r *RingBuf) Reserve(size uint32, flags uint64) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reserveLocked(size, flags)
}

func (r *RingBuf) reserveLocked(size uint32, flags uint64) []byte {
	if flags != 0 || size > maxRingBufRecord {
		return nil
	}
	total := r.recordSize(size)
	if total > r.mask+1 || r.prod+total-r.cons > r.mask {
		return nil
	}
	res := &reservation{hdr: r.prod & r.mask, size: size}
	binary.LittleEndian.PutUint32(r.data[res.hdr:], size|RingBufBusyBit)
	binary.LittleEndian.PutUint32(r.data[res.hdr+4:], uint32(ringBufMetaPages+res.hdr/PageSize))
	r.prod += total
	var payload []byte
	switch start := res.hdr + RingBufHeaderSize; {
	case size == 0:
		res.scratch = make([]byte, 0, 1)
		payload = res.scratch
	case start+uint64(size) > uint64(len(r.data)):
		res.scratch = make([]byte, size)
		payload = res.scratch
	default:
		payload = r.data[start : start+uint64(size) : start+uint64(size)]
	}
	r.live[unsafe.SliceData(payload)] = res
	return payload
}

// Submit commits a record reserved with [RingBuf.Reserve]: the consumer can
// read it, once all records before it are committed. flags may contain
// [RingBufNoWakeup] or [RingBufForceWakeup]; other bits are ignored, as in
// the kernel. A record that is not a live reservation of this ring fails with
// [ErrNotReserved].
func (r *RingBuf) Submit(rec []byte, flags uint64) error {
	return r.commit(rec, flags, false)
}

// Discard commits a record reserved with [RingBuf.Reserve] as discarded: the
// consumer skips it. The flags and the error are those of [RingBuf.Submit].
func (r *RingBuf) Discard(rec []byte, flags uint64) error {
	return r.commit(rec, flags, true)
}

func (r *RingBuf) commit(rec []byte, flags uint64, discard bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cap(rec) == 0 {
		return ErrNotReserved
	}
	key := unsafe.SliceData(rec)
	res, ok := r.live[key]
	if !ok {
		return ErrNotReserved
	}
	delete(r.live, key)
	r.commitLocked(res, flags, discard)
	return nil
}

func (r *RingBuf) commitLocked(res *reservation, flags uint64, discard bool) {
	n := res.size
	if discard {
		n |= RingBufDiscardBit
	} else if res.scratch != nil {
		r.copyIn(res.hdr+RingBufHeaderSize, res.scratch[:res.size])
	}
	binary.LittleEndian.PutUint32(r.data[res.hdr:], n)
	if flags&RingBufForceWakeup != 0 || (flags&RingBufNoWakeup == 0 && r.cons&r.mask == res.hdr) {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// copyIn copies b into the data area at off, wrapping around its end.
func (r *RingBuf) copyIn(off uint64, b []byte) {
	n := copy(r.data[off:], b)
	copy(r.data, b[n:])
}

// Output reserves a record, copies data into it and submits it, as
// bpf_ringbuf_output does. flags may only contain [RingBufNoWakeup] and
// [RingBufForceWakeup]; any other bit fails with [ErrInvalidFlags]. A full
// ring, or a record larger than the area, fails with [ErrNoSpace] (-EAGAIN).
func (r *RingBuf) Output(data []byte, flags uint64) error {
	if flags&^(RingBufNoWakeup|RingBufForceWakeup) != 0 {
		return fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	if uint64(len(data)) > maxRingBufRecord {
		return ErrNoSpace
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.reserveLocked(uint32(len(data)), 0)
	if rec == nil {
		return ErrNoSpace
	}
	copy(rec, data)
	res := r.live[unsafe.SliceData(rec)]
	delete(r.live, unsafe.SliceData(rec))
	r.commitLocked(res, flags, false)
	return nil
}

// Query returns what bpf_ringbuf_query returns for flag: the number of bytes
// pending ([RingBufAvailData]), the size of the data area ([RingBufRingSize]),
// the consumer position ([RingBufConsPos]) or the producer position
// ([RingBufProdPos]). Any other value yields 0.
func (r *RingBuf) Query(flag uint64) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch flag {
	case RingBufAvailData:
		return r.prod - r.cons
	case RingBufRingSize:
		return uint64(len(r.data))
	case RingBufConsPos:
		return r.cons
	case RingBufProdPos:
		return r.prod
	}
	return 0
}

// Reader returns a consumer of the ring. Readers of one ring share its
// consumer position, so each record goes to exactly one of them.
func (r *RingBuf) Reader() *RingBufReader { return &RingBufReader{rb: r} }

// RingBufReader consumes the records of a [RingBuf] in the order they were
// reserved, as the user space consumer of the kernel's ring does: it skips
// discarded records and stops at the first record that is still busy, even
// when records after it are committed. Every consumed record advances the
// consumer position that [RingBuf.Query] reports.
type RingBufReader struct {
	rb *RingBuf
}

// Read returns a copy of the payload of the next committed record and true,
// or nil and false when there is none (the ring is empty or the next record
// is still busy). It does not block.
func (rr *RingBufReader) Read() ([]byte, bool) {
	r := rr.rb
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.cons < r.prod {
		off := r.cons & r.mask
		n := binary.LittleEndian.Uint32(r.data[off:])
		if n&RingBufBusyBit != 0 {
			return nil, false
		}
		size := n &^ (RingBufBusyBit | RingBufDiscardBit)
		r.cons += r.recordSize(size)
		if n&RingBufDiscardBit != 0 {
			continue
		}
		out := make([]byte, size)
		start := off + RingBufHeaderSize
		c := copy(out, r.data[min(start, uint64(len(r.data))):])
		copy(out[c:], r.data)
		return out, true
	}
	return nil, false
}

// All returns an iterator over the records that are available now. It stops
// at the first record that is not committed and does not wait for more.
func (rr *RingBufReader) All() iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for {
			rec, ok := rr.Read()
			if !ok || !yield(rec) {
				return
			}
		}
	}
}

// Wakeup returns a channel that receives a value after a commit that wakes
// the consumer: one with [RingBufForceWakeup], or without [RingBufNoWakeup]
// when the consumer had caught up with the record. The channel holds one
// pending wakeup, like the kernel's epoll notification, and is shared by all
// readers of the ring.
func (rr *RingBufReader) Wakeup() <-chan struct{} { return rr.rb.wake }
