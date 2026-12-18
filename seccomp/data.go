package seccomp

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
)

// DataSize is sizeof(struct seccomp_data): the size of the input of a
// seccomp filter, and what LD LEN yields.
const DataSize = 64

// Data is struct seccomp_data, the input of a seccomp filter.
type Data struct {
	// NR is the system call number.
	NR int32

	// Arch is the AUDIT_ARCH_* value of the calling convention.
	Arch uint32

	// InstructionPointer is the user-space program counter at the call.
	InstructionPointer uint64

	// Args are the six system call arguments.
	Args [6]uint64
}

// Marshal encodes d as the 64 bytes of struct seccomp_data in the byte order
// of the program's target machine: nr (s32), arch (u32), instruction_pointer
// (u64) and args (6 x u64). Words are laid out in the given order, so that a
// filter's 32-bit loads at offsets 0, 4, 8, ... see the halves of each u64
// as the kernel does for that endianness.
func (d *Data) Marshal(order binary.ByteOrder) []byte {
	b := make([]byte, DataSize)
	order.PutUint32(b[0:], uint32(d.NR))
	order.PutUint32(b[4:], d.Arch)
	order.PutUint64(b[8:], d.InstructionPointer)
	for i, a := range d.Args {
		order.PutUint64(b[16+8*i:], a)
	}
	return b
}

// Unmarshal decodes the 64 bytes of a struct seccomp_data laid out in the
// given byte order into d; it is the inverse of [Data.Marshal]. It
// fails with [bpf.ErrShortBuffer] unless len(b) is exactly [DataSize].
func (d *Data) Unmarshal(b []byte, order binary.ByteOrder) error {
	if len(b) != DataSize {
		return fmt.Errorf("%w: seccomp_data is %d bytes, want %d", bpf.ErrShortBuffer, len(b), DataSize)
	}
	d.NR = int32(order.Uint32(b[0:]))
	d.Arch = order.Uint32(b[4:])
	d.InstructionPointer = order.Uint64(b[8:])
	for i := range d.Args {
		d.Args[i] = order.Uint64(b[16+8*i:])
	}
	return nil
}

// put is Marshal into b with a concrete byte order, so that b stays on the
// stack of [Filter.Run].
func (d *Data) put(b []byte, big bool) {
	if big {
		binary.BigEndian.PutUint32(b[0:], uint32(d.NR))
		binary.BigEndian.PutUint32(b[4:], d.Arch)
		binary.BigEndian.PutUint64(b[8:], d.InstructionPointer)
		for i, a := range d.Args {
			binary.BigEndian.PutUint64(b[16+8*i:], a)
		}
		return
	}
	binary.LittleEndian.PutUint32(b[0:], uint32(d.NR))
	binary.LittleEndian.PutUint32(b[4:], d.Arch)
	binary.LittleEndian.PutUint64(b[8:], d.InstructionPointer)
	for i, a := range d.Args {
		binary.LittleEndian.PutUint64(b[16+8*i:], a)
	}
}

// Data returns the input of a seccomp filter for the system call nr of the
// ABI a with the given arguments, of which the first six count and the rest
// are zero. Arch is [Arch.AuditArch] of a, which is not the value of a itself
// for [ArchX32]. nr is stored as given: the x32 numbers of the syscall tables
// carry [X32SyscallBit] already.
func (a Arch) Data(nr int32, args ...uint64) *Data {
	d := &Data{NR: nr, Arch: a.AuditArch()}
	copy(d.Args[:], args)
	return d
}
