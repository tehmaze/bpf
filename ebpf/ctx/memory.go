package ctx

import "errors"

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
}

// Map makes b readable at addr, b aliased, not copied. It fails if the range
// overlaps a mapped one or wraps around.
func (m *Memory) Map(addr uint64, b []byte) error {
	panic("ctx: Memory.Map not implemented")
}

// Read copies len(dst) bytes at addr into dst. A range that is not mapped in
// full fails with [ErrFault].
func (m *Memory) Read(dst []byte, addr uint64) error {
	panic("ctx: Memory.Read not implemented")
}

// ReadString copies the NUL-terminated string at addr into dst, as
// bpf_probe_read_kernel_str does: at most len(dst)-1 bytes and a NUL. It
// returns the number of bytes written including the NUL, or [ErrFault] if
// the first byte is not mapped. A string that runs into unmapped memory is
// cut there.
func (m *Memory) ReadString(dst []byte, addr uint64) (int, error) {
	panic("ctx: Memory.ReadString not implemented")
}
