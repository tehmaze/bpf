//go:build linux

package tetragondiff

import (
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Header bits of a record of a BPF ring buffer (uapi linux/bpf.h).
const (
	ringBusy    = 1 << 31
	ringDiscard = 1 << 30
	ringHdrSize = 8
)

// ring reads the records of a BPF_MAP_TYPE_RINGBUF map from its mappings: the
// consumer page, which the reader writes, and the producer page followed by
// the data, which is mapped twice in a row so that a record never wraps.
type ring struct {
	consumer []byte
	producer []byte // the producer page, then the data area twice
	page     uint64
	size     uint64
}

// openRing maps the ring buffer behind fd, a map of size bytes of data.
func openRing(fd int, size uint32) (*ring, error) {
	page := os.Getpagesize()
	consumer, err := unix.Mmap(fd, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mapping the consumer page: %w", err)
	}
	producer, err := unix.Mmap(fd, int64(page), page+2*int(size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Munmap(consumer)
		return nil, fmt.Errorf("mapping the data: %w", err)
	}
	return &ring{consumer: consumer, producer: producer, page: uint64(page), size: uint64(size)}, nil
}

func (r *ring) close() {
	_ = unix.Munmap(r.consumer)
	_ = unix.Munmap(r.producer)
}

// drain returns the records the programs committed since the last call, as
// copies, and moves the consumer position past them. A record that is still
// being written ends the read.
func (r *ring) drain() [][]byte {
	cons := (*atomic.Uint64)(unsafe.Pointer(&r.consumer[0]))
	prod := (*atomic.Uint64)(unsafe.Pointer(&r.producer[0]))
	var out [][]byte
	pos := cons.Load()
	for pos < prod.Load() {
		at := r.page + pos&(r.size-1)
		hdr := (*atomic.Uint32)(unsafe.Pointer(&r.producer[at]))
		h := hdr.Load()
		if h&ringBusy != 0 {
			break
		}
		n := uint64(h &^ (ringBusy | ringDiscard))
		if h&ringDiscard == 0 {
			out = append(out, append([]byte(nil), r.producer[at+ringHdrSize:at+ringHdrSize+n]...))
		}
		pos += (n + ringHdrSize + 7) &^ 7
	}
	cons.Store(pos)
	return out
}
