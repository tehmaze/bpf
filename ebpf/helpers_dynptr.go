package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
)

// Helper IDs of the dynptr helpers, matching enum bpf_func_id in the Linux
// UAPI.
const (
	// HelperDynptrFromMem is bpf_dynptr_from_mem(data, size, flags, ptr).
	HelperDynptrFromMem int32 = 197

	// HelperRingbufReserveDynptr is bpf_ringbuf_reserve_dynptr(ringbuf,
	// size, flags, ptr).
	HelperRingbufReserveDynptr int32 = 198

	// HelperRingbufSubmitDynptr is bpf_ringbuf_submit_dynptr(ptr, flags).
	HelperRingbufSubmitDynptr int32 = 199

	// HelperRingbufDiscardDynptr is bpf_ringbuf_discard_dynptr(ptr, flags).
	HelperRingbufDiscardDynptr int32 = 200

	// HelperDynptrRead is bpf_dynptr_read(dst, len, src, offset, flags).
	HelperDynptrRead int32 = 201

	// HelperDynptrWrite is bpf_dynptr_write(dst, offset, src, len, flags).
	HelperDynptrWrite int32 = 202

	// HelperDynptrData is bpf_dynptr_data(ptr, offset, len).
	HelperDynptrData int32 = 203
)

const (
	// dynptrSize is sizeof(struct bpf_dynptr): 16 opaque bytes on the stack.
	dynptrSize = 16

	// dynptrMaxSize is DYNPTR_MAX_SIZE, the largest dynptr (24 bits).
	dynptrMaxSize = 1<<24 - 1

	// The size word of a dynptr holds the size in its low 24 bits, the
	// type in bits 28 to 30 and the read-only flag in bit 31, as the
	// kernel's does.
	dynptrSizeMask    = dynptrMaxSize
	dynptrTypeShift   = 28
	dynptrTypeMask    = 7 << dynptrTypeShift
	dynptrReadOnly    = 1 << 31
	dynptrTypeLocal   = 1 << dynptrTypeShift
	dynptrTypeRingBuf = 2 << dynptrTypeShift
)

// The dynptr helpers are part of [DefaultHelpers]:
//
//	197 bpf_dynptr_from_mem          0, or -errno (Linux 5.19)
//	198 bpf_ringbuf_reserve_dynptr   0, or -errno
//	199 bpf_ringbuf_submit_dynptr
//	200 bpf_ringbuf_discard_dynptr
//	201 bpf_dynptr_read              0, or -errno
//	202 bpf_dynptr_write             0, or -errno
//	203 bpf_dynptr_data              pointer into the dynptr's memory, or 0
//
// A struct bpf_dynptr is 16 bytes of the program's stack that only the
// helpers read and write. This interpreter stores in them, little endian:
// bytes 0 to 7 the guest pointer to the first byte of the memory (0 for a
// NULL, invalid dynptr), bytes 8 to 11 a size word with the size in bits 0 to
// 23, the type in bits 28 to 30 (1 local, 2 ringbuf) and the read-only flag
// in bit 31, and bytes 12 to 15 the offset into the memory, which is 0 for
// the dynptrs these helpers make. The layout follows the kernel's, but
// programs must not depend on it: the verifier rejects any direct access to
// a dynptr.
//
// bpf_dynptr_from_mem(data, size, flags, ptr) makes a local dynptr over size
// bytes of data, a map value. A size above 16777215 returns -E2BIG, non-zero
// flags -EINVAL; in both cases ptr is set to an invalid dynptr (all zero).
// bpf_ringbuf_reserve_dynptr(ringbuf, size, flags, ptr) does the same over a
// new ring buffer record: non-zero flags return -EINVAL, a size above 16777215
// -E2BIG, and a full ring or a record that cannot fit -EINVAL; on any
// failure ptr is invalid. Like bpf_ringbuf_reserve, the record counts
// towards the limit of regions of the run. bpf_ringbuf_submit_dynptr and
// bpf_ringbuf_discard_dynptr (ptr, flags) commit or drop the record and do
// nothing for an invalid dynptr; a dynptr of another type fails the run with
// an error wrapping [bpf.ErrInvalidProgram], as the verifier would not have
// loaded the program.
//
// bpf_dynptr_read(dst, len, src, offset, flags) copies len bytes from offset
// of src. It returns -EINVAL for an invalid dynptr or non-zero flags, and
// -E2BIG when offset+len exceeds the size of the dynptr; a len of 0 is
// allowed. bpf_dynptr_write(dst, offset, src, len, flags) is its mirror and
// also returns -EINVAL for a read-only dynptr. bpf_dynptr_data(ptr, offset,
// len) returns a pointer to len bytes at offset, or 0 for an invalid or
// read-only dynptr and for a range outside the dynptr. The checks are made in
// that order, so an invalid dynptr gives -EINVAL even when the range is also
// out of bounds. The offset and len arguments are 32-bit values.
func registerDynptrHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperDynptrFromMem, helperDynptrFromMem)
	h.Register(HelperRingbufReserveDynptr, helperRingbufReserveDynptr)
	h.Register(HelperRingbufSubmitDynptr, func(c *Call) (uint64, error) { return helperRingbufReleaseDynptr(c, false) })
	h.Register(HelperRingbufDiscardDynptr, func(c *Call) (uint64, error) { return helperRingbufReleaseDynptr(c, true) })
	h.Register(HelperDynptrRead, helperDynptrRead)
	h.Register(HelperDynptrWrite, helperDynptrWrite)
	h.Register(HelperDynptrData, helperDynptrData)
}

func init() {
	registrars = append(registrars, registerDynptrHelpers)
}

// dynptr is the decoded form of a struct bpf_dynptr.
type dynptr struct {
	data   uint64
	size   uint32 // bits 0 to 23 of the size word
	typ    uint32
	ro     bool
	offset uint32
}

func (d dynptr) valid() bool { return d.data != 0 }

// length is the number of bytes the program can reach.
func (d dynptr) length() uint64 {
	if uint64(d.offset) > uint64(d.size) {
		return 0
	}
	return uint64(d.size - d.offset)
}

// inRange reports whether offset and n lie within the dynptr.
func (d dynptr) inRange(offset, n uint32) bool {
	l := d.length()
	return uint64(n) <= l && uint64(offset) <= l-uint64(n)
}

func (d dynptr) encode(b []byte) {
	le.PutUint64(b[0:], d.data)
	word := d.size&dynptrSizeMask | d.typ
	if d.ro {
		word |= dynptrReadOnly
	}
	le.PutUint32(b[8:], word)
	le.PutUint32(b[12:], d.offset)
}

func loadDynptr(c *Call, ptr uint64) (dynptr, error) {
	b, err := c.Bytes(ptr, dynptrSize)
	if err != nil {
		return dynptr{}, err
	}
	word := le.Uint32(b[8:])
	return dynptr{
		data:   le.Uint64(b[0:]),
		size:   word & dynptrSizeMask,
		typ:    word & dynptrTypeMask,
		ro:     word&dynptrReadOnly != 0,
		offset: le.Uint32(b[12:]),
	}, nil
}

func storeDynptr(c *Call, ptr uint64, d dynptr) error {
	b, err := c.WritableBytes(ptr, dynptrSize)
	if err != nil {
		return err
	}
	d.encode(b)
	return nil
}

// dynptrBytes returns the n bytes at offset of d.
func dynptrBytes(c *Call, d dynptr, offset, n uint32, write bool) ([]byte, error) {
	addr := d.data + uint64(d.offset) + uint64(offset)
	if write {
		return c.WritableBytes(addr, uint64(n))
	}
	return c.Bytes(addr, uint64(n))
}

func helperDynptrFromMem(c *Call) (uint64, error) {
	data, size, flags, ptr := c.R1, uint32(c.R2), c.R3, c.R4
	switch {
	case size > dynptrMaxSize:
		return negErrno(e2BIG), storeDynptr(c, ptr, dynptr{})
	case flags != 0:
		return negErrno(eINVAL), storeDynptr(c, ptr, dynptr{})
	}
	if _, err := c.Bytes(data, uint64(size)); err != nil {
		return 0, err
	}
	_, werr := c.WritableBytes(data, uint64(size))
	d := dynptr{data: data, size: size, typ: dynptrTypeLocal, ro: werr != nil}
	if err := storeDynptr(c, ptr, d); err != nil {
		return 0, err
	}
	return 0, nil
}

func helperRingbufReserveDynptr(c *Call) (uint64, error) {
	size, flags, ptr := uint32(c.R2), c.R3, c.R4
	invalid := func(errno int) (uint64, error) {
		return negErrno(errno), storeDynptr(c, ptr, dynptr{})
	}
	switch {
	case flags != 0:
		return invalid(eINVAL)
	case size > dynptrMaxSize:
		return invalid(e2BIG)
	}
	if _, err := c.WritableBytes(ptr, dynptrSize); err != nil {
		return 0, err
	}
	rec, err := helperRingbufReserve(&Call{R1: c.R1, R2: uint64(size), m: c.m})
	if err != nil {
		return 0, err
	}
	if rec == 0 {
		return invalid(eINVAL)
	}
	if err := storeDynptr(c, ptr, dynptr{data: rec, size: size, typ: dynptrTypeRingBuf}); err != nil {
		return 0, err
	}
	return 0, nil
}

func helperRingbufReleaseDynptr(c *Call, discard bool) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	if !d.valid() {
		return 0, nil
	}
	if d.typ != dynptrTypeRingBuf {
		return 0, fmt.Errorf("%w: a dynptr of type %#x used as a ring buffer record", bpf.ErrInvalidProgram, d.typ>>dynptrTypeShift)
	}
	return helperRingbufRelease(&Call{R1: d.data, R2: c.R2, m: c.m}, discard)
}

func helperDynptrRead(c *Call) (uint64, error) {
	dst, n, src, offset, flags := c.R1, uint32(c.R2), c.R3, uint32(c.R4), c.R5
	d, err := loadDynptr(c, src)
	if err != nil {
		return 0, err
	}
	if !d.valid() || flags != 0 {
		return negErrno(eINVAL), nil
	}
	if !d.inRange(offset, n) {
		return negErrno(e2BIG), nil
	}
	from, err := dynptrBytes(c, d, offset, n, false)
	if err != nil {
		return 0, err
	}
	to, err := c.WritableBytes(dst, uint64(n))
	if err != nil {
		return 0, err
	}
	copy(to, from)
	return 0, nil
}

func helperDynptrWrite(c *Call) (uint64, error) {
	dst, offset, src, n, flags := c.R1, uint32(c.R2), c.R3, uint32(c.R4), c.R5
	d, err := loadDynptr(c, dst)
	if err != nil {
		return 0, err
	}
	if !d.valid() || d.ro {
		return negErrno(eINVAL), nil
	}
	// Linux 6.6 and later check the range before the flags; 5.19 to 6.1
	// check the flags first.
	if !d.inRange(offset, n) {
		return negErrno(e2BIG), nil
	}
	if flags != 0 {
		return negErrno(eINVAL), nil
	}
	from, err := c.Bytes(src, uint64(n))
	if err != nil {
		return 0, err
	}
	to, err := dynptrBytes(c, d, offset, n, true)
	if err != nil {
		return 0, err
	}
	copy(to, from)
	return 0, nil
}

func helperDynptrData(c *Call) (uint64, error) {
	d, err := loadDynptr(c, c.R1)
	if err != nil {
		return 0, err
	}
	offset, n := uint32(c.R2), uint32(c.R3)
	if !d.valid() || d.ro || !d.inRange(offset, n) {
		return 0, nil
	}
	return d.data + uint64(d.offset) + uint64(offset), nil
}
