package ctx

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

// ErrFault reports a read of an address that the modelled memory does not
// map. The probe_read helpers turn it into -EFAULT and zero the
// destination, as the kernel does.
var ErrFault = errors.New("ctx: bad address")

// Memory is a sparse modelled address space: kernel memory (fake
// task_struct and the structs it points to) or the user memory of the
// current task. Addresses are 64-bit and need not be related to the
// interpreter's own pointers. The zero value is an empty space. A Memory
// must not be modified while a run reads it.
type Memory struct {
	// segs are the mapped ranges, sorted by address and never overlapping.
	segs []segment
}

type segment struct {
	addr uint64
	b    []byte
}

// last returns the address of the segment's last byte, which cannot wrap
// because Map refuses ranges that run past the top of the address space.
func (s segment) last() uint64 { return s.addr + uint64(len(s.b)-1) }

// Map makes b readable at addr, b aliased, not copied: the mapping holds b's
// array, so a write through b is seen by later reads, and [Memory.Write] is
// seen through b. The mapping has the length of b at the time of the call.
// Growing the slice with append does not grow it, and an append that
// reallocates leaves the mapping on the old array, which then no longer
// follows the caller's slice; map the full-length slice once and keep
// writing into it. It fails if the range
// overlaps a mapped one or wraps around. Mapping an empty b does nothing.
func (m *Memory) Map(addr uint64, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if uint64(len(b))-1 > ^uint64(0)-addr {
		return fmt.Errorf("ctx: mapping of %d bytes at %#x wraps around", len(b), addr)
	}
	s := segment{addr: addr, b: b}
	i := sort.Search(len(m.segs), func(i int) bool { return m.segs[i].addr > addr })
	if i > 0 && m.segs[i-1].last() >= addr {
		return fmt.Errorf("ctx: mapping at %#x overlaps the one at %#x", addr, m.segs[i-1].addr)
	}
	if i < len(m.segs) && m.segs[i].addr <= s.last() {
		return fmt.Errorf("ctx: mapping at %#x overlaps the one at %#x", addr, m.segs[i].addr)
	}
	m.segs = slices.Insert(m.segs, i, s)
	return nil
}

// find returns the index of the segment that holds addr, or -1.
func (m *Memory) find(addr uint64) int {
	if m == nil {
		return -1
	}
	i := sort.Search(len(m.segs), func(i int) bool { return m.segs[i].addr > addr }) - 1
	if i < 0 || m.segs[i].last() < addr {
		return -1
	}
	return i
}

// Read copies len(dst) bytes at addr into dst. A range that is not mapped in
// full fails with [ErrFault]. A range may span segments that touch each
// other. dst is not modified on failure.
func (m *Memory) Read(dst []byte, addr uint64) error {
	if len(dst) == 0 {
		return nil
	}
	if uint64(len(dst))-1 > ^uint64(0)-addr {
		return fmt.Errorf("%w: %d bytes at %#x wrap around", ErrFault, len(dst), addr)
	}
	i := m.find(addr)
	if i < 0 {
		return fmt.Errorf("%w: %#x", ErrFault, addr)
	}
	// Check the whole range first so that a fault leaves dst alone.
	want := addr + uint64(len(dst)-1)
	for j := i; m.segs[j].last() < want; j++ {
		if j+1 >= len(m.segs) || m.segs[j+1].addr != m.segs[j].last()+1 {
			return fmt.Errorf("%w: %d bytes at %#x", ErrFault, len(dst), addr)
		}
	}
	off := addr - m.segs[i].addr
	n := 0
	for n < len(dst) {
		n += copy(dst[n:], m.segs[i].b[off:])
		i++
		off = 0
	}
	return nil
}

// ReadString copies the NUL-terminated string at addr into dst, as
// bpf_probe_read_kernel_str does: at most len(dst)-1 bytes and a NUL. It
// returns the number of bytes written including the NUL, or [ErrFault] if
// the first byte is not mapped. A string that runs into unmapped memory is
// cut there. An empty dst receives nothing and yields 0, nil.
func (m *Memory) ReadString(dst []byte, addr uint64) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	i := m.find(addr)
	if i < 0 {
		return 0, fmt.Errorf("%w: %#x", ErrFault, addr)
	}
	room := len(dst) - 1
	n := 0
	off := addr - m.segs[i].addr
scan:
	for n < room {
		for _, ch := range m.segs[i].b[off:] {
			if ch == 0 || n == room {
				break scan
			}
			dst[n] = ch
			n++
		}
		if i+1 >= len(m.segs) || m.segs[i+1].addr != m.segs[i].last()+1 {
			break
		}
		i++
		off = 0
	}
	dst[n] = 0
	return n + 1, nil
}

// Write copies src into the memory at addr, as bpf_probe_write_user does
// for the user address space. The mapped bytes are the slices given to
// [Memory.Map], so the write changes them. A range that is not mapped in
// full fails with [ErrFault] and nothing is written. A range may span
// segments that touch each other.
func (m *Memory) Write(addr uint64, src []byte) error {
	if len(src) == 0 {
		return nil
	}
	if uint64(len(src))-1 > ^uint64(0)-addr {
		return fmt.Errorf("%w: %d bytes at %#x wrap around", ErrFault, len(src), addr)
	}
	i := m.find(addr)
	if i < 0 {
		return fmt.Errorf("%w: %#x", ErrFault, addr)
	}
	want := addr + uint64(len(src)-1)
	for j := i; m.segs[j].last() < want; j++ {
		if j+1 >= len(m.segs) || m.segs[j+1].addr != m.segs[j].last()+1 {
			return fmt.Errorf("%w: %d bytes at %#x", ErrFault, len(src), addr)
		}
	}
	off := addr - m.segs[i].addr
	n := 0
	for n < len(src) {
		n += copy(m.segs[i].b[off:], src[n:])
		i++
		off = 0
	}
	return nil
}
