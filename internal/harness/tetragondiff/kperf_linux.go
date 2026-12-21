//go:build linux

package tetragondiff

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Constants of perf_event_open(2) and of the perf ring buffer (uapi
// linux/perf_event.h).
const (
	perfTypeSoftware  = 1
	perfCountBPFOut   = 10 // PERF_COUNT_SW_BPF_OUTPUT
	perfSampleRaw     = 1 << 10
	perfRecordLost    = 2
	perfRecordSample  = 9
	perfHeaderSize    = 8
	perfDataHeadOff   = 1024 // data_head of struct perf_event_mmap_page
	perfDataTailOff   = 1032 // data_tail
	perfDataOffOff    = 1040 // data_offset
	perfDataSizeOff   = 1048 // data_size
	perfRingDataPages = 16
)

// source is where the records of the programs of an object come from: the
// ring buffer of the newer objects or the perf event array of the older ones.
type source interface {
	// drain returns the records that arrived since the last call.
	drain() [][]byte

	// lost is the number of records the kernel dropped for lack of room.
	lost() uint64

	close()
}

func (r *ring) lost() uint64 { return 0 }

// perfRing reads the samples of one PERF_COUNT_SW_BPF_OUTPUT event, which the
// programs write with bpf_perf_event_output to the slot of the event in a
// perf event array.
type perfRing struct {
	fd    int
	mem   []byte
	nlost uint64
}

// openPerf opens the event on CPU 0, maps its ring and puts it at index 0 of
// the perf event array mapFD, the CPU the child runs on.
func openPerf(mapFD int) (*perfRing, error) {
	attr := unix.PerfEventAttr{
		Type:        perfTypeSoftware,
		Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config:      perfCountBPFOut,
		Sample:      1,
		Sample_type: perfSampleRaw,
		Wakeup:      1,
	}
	fd, err := unix.PerfEventOpen(&attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("opening the perf event of the output: %w", err)
	}
	page := os.Getpagesize()
	mem, err := unix.Mmap(fd, 0, page*(1+perfRingDataPages), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("mapping the perf ring: %w", err)
	}
	var key, val [4]byte
	binary.NativeEndian.PutUint32(val[:], uint32(fd)) //nolint:gosec // a descriptor
	if errno := updateElem(mapFD, key[:], val[:]); errno != 0 {
		_ = unix.Munmap(mem)
		_ = unix.Close(fd)
		return nil, fmt.Errorf("putting the perf event in the array: %w", errno)
	}
	if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		_ = unix.Munmap(mem)
		_ = unix.Close(fd)
		return nil, fmt.Errorf("enabling the perf event: %w", err)
	}
	return &perfRing{fd: fd, mem: mem}, nil
}

func (p *perfRing) close() {
	_ = unix.Munmap(p.mem)
	_ = unix.Close(p.fd)
}

func (p *perfRing) lost() uint64 { return p.nlost }

// drain returns the raw data of the samples in the ring, without the length
// word of the record or its padding, and counts the lost records.
func (p *perfRing) drain() [][]byte {
	head := (*atomic.Uint64)(unsafe.Pointer(&p.mem[perfDataHeadOff]))
	tail := (*atomic.Uint64)(unsafe.Pointer(&p.mem[perfDataTailOff]))
	off := binary.NativeEndian.Uint64(p.mem[perfDataOffOff:])
	size := binary.NativeEndian.Uint64(p.mem[perfDataSizeOff:])
	data := p.mem[off : off+size]
	read := func(at uint64, n int) []byte {
		out := make([]byte, n)
		for i := range out {
			out[i] = data[(at+uint64(i))%size]
		}
		return out
	}
	var out [][]byte
	pos, end := tail.Load(), head.Load()
	for pos+perfHeaderSize <= end {
		hdr := read(pos, perfHeaderSize)
		typ, length := binary.NativeEndian.Uint32(hdr), uint64(binary.NativeEndian.Uint16(hdr[6:]))
		if length < perfHeaderSize || pos+length > end {
			break
		}
		body := read(pos+perfHeaderSize, int(length-perfHeaderSize))
		switch typ {
		case perfRecordSample:
			// A raw sample is a 4-byte size and the data, padded.
			if n := binary.NativeEndian.Uint32(body); int(n) <= len(body)-4 {
				out = append(out, body[4:4+n])
			}
		case perfRecordLost:
			// The event id and the count.
			p.nlost += binary.NativeEndian.Uint64(body[8:])
		}
		pos += length
	}
	tail.Store(pos)
	return out
}
