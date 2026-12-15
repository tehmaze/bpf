package bpf

import (
	"encoding/binary"
	"fmt"
)

// SeccompDataSize is sizeof(struct seccomp_data): the size of the input of a
// seccomp filter, and what LD LEN yields in seccomp mode.
const SeccompDataSize = 64

// Seccomp filter return values, as in <linux/seccomp.h>. A filter's verdict
// is an action, [SeccompRetActionFull] bits, ORed with up to 16 bits of
// data ([SeccompRetData]), for instance an errno for [SeccompRetErrno].
const (
	// SeccompRetKillProcess kills the whole process (SECCOMP_RET_KILL_PROCESS).
	SeccompRetKillProcess uint32 = 0x80000000

	// SeccompRetKillThread kills the calling thread (SECCOMP_RET_KILL_THREAD,
	// also SECCOMP_RET_KILL).
	SeccompRetKillThread uint32 = 0x00000000

	// SeccompRetTrap sends SIGSYS to the caller (SECCOMP_RET_TRAP).
	SeccompRetTrap uint32 = 0x00030000

	// SeccompRetErrno fails the call with the errno in the data bits
	// (SECCOMP_RET_ERRNO).
	SeccompRetErrno uint32 = 0x00050000

	// SeccompRetUserNotif asks a user-space supervisor (SECCOMP_RET_USER_NOTIF).
	SeccompRetUserNotif uint32 = 0x7fc00000

	// SeccompRetTrace notifies a tracer (SECCOMP_RET_TRACE).
	SeccompRetTrace uint32 = 0x7ff00000

	// SeccompRetLog allows the call and logs it (SECCOMP_RET_LOG).
	SeccompRetLog uint32 = 0x7ffc0000

	// SeccompRetAllow allows the call (SECCOMP_RET_ALLOW).
	SeccompRetAllow uint32 = 0x7fff0000

	// SeccompRetActionFull masks the action of a return value, including
	// the kill-process bit (SECCOMP_RET_ACTION_FULL).
	SeccompRetActionFull uint32 = 0xffff0000

	// SeccompRetAction masks the action without the top bit
	// (SECCOMP_RET_ACTION).
	SeccompRetAction uint32 = 0x7fff0000

	// SeccompRetData masks the data bits of a return value
	// (SECCOMP_RET_DATA).
	SeccompRetData uint32 = 0x0000ffff
)

// SeccompData is struct seccomp_data, the input of a seccomp filter.
type SeccompData struct {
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
func (d *SeccompData) Marshal(order binary.ByteOrder) []byte {
	b := make([]byte, SeccompDataSize)
	order.PutUint32(b[0:], uint32(d.NR))
	order.PutUint32(b[4:], d.Arch)
	order.PutUint64(b[8:], d.InstructionPointer)
	for i, a := range d.Args {
		order.PutUint64(b[16+8*i:], a)
	}
	return b
}

// Unmarshal decodes the 64 bytes of a struct seccomp_data laid out in the
// given byte order into d; it is the inverse of [SeccompData.Marshal]. It
// fails with [ErrShortBuffer] unless len(b) is exactly [SeccompDataSize].
func (d *SeccompData) Unmarshal(b []byte, order binary.ByteOrder) error {
	if len(b) != SeccompDataSize {
		return fmt.Errorf("%w: seccomp_data is %d bytes, want %d", ErrShortBuffer, len(b), SeccompDataSize)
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
// stack of RunSeccomp.
func (d *SeccompData) put(b []byte, big bool) {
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

// WithSeccomp makes the VM a seccomp filter. The program is checked with
// [ValidateSeccomp] instead of [Validate], and the packet is a
// struct seccomp_data of [SeccompDataSize] bytes, laid out in the given byte
// order (the native order of the machine the filter is meant for): see
// [SeccompData.Marshal], [VM.RunSeccomp] and [VM.Run].
//
// LD W ABS loads a 32-bit word in that byte order, not big-endian as for
// packets, and LD LEN and LDX LEN yield [SeccompDataSize]. The verdict is
// the filter's SECCOMP_RET_* return value. order must be little or big
// endian, [binary.NativeEndian] included, or NewRaw fails.
func WithSeccomp(order binary.ByteOrder) Option {
	return func(c *config) {
		c.seccomp = true
		c.order = order
	}
}

// isBigEndian classifies order by probing how it decodes a word.
func isBigEndian(order binary.ByteOrder) (bool, error) {
	switch order.Uint32([]byte{1, 2, 3, 4}) {
	case 0x01020304:
		return true, nil
	case 0x04030201:
		return false, nil
	}
	return false, fmt.Errorf("%w: unsupported byte order %v", ErrInvalidProgram, order)
}

// RunSeccomp runs a VM built with [WithSeccomp] over d and returns the
// filter's SECCOMP_RET_* value. It does not allocate. It fails with
// [ErrInvalidProgram] if the VM is not a seccomp VM.
func (v *VM) RunSeccomp(d *SeccompData) (uint32, error) {
	if !v.seccomp {
		return 0, fmt.Errorf("%w: not a seccomp VM", ErrInvalidProgram)
	}
	var buf [SeccompDataSize]byte
	d.put(buf[:], v.big)
	return v.run(buf[:], SeccompDataSize, &v.meta)
}

// ValidateSeccomp checks prog as the kernel does when a seccomp filter is
// installed: [Validate] (bpf_check_classic) and then seccomp_check_filter in
// kernel/seccomp.c. On top of the generic rules, the only memory access is
// LD W ABS at a 4-byte aligned offset below [SeccompDataSize]; LD H/B ABS,
// LD IND, LDX MSH and the ancillary loads are rejected, as is the modulus
// ALU operation (MOD), which the kernel does not list as allowed. LD LEN and
// LDX LEN are accepted.
//
// Errors wrap [ErrInvalidInstruction] or [ErrInvalidProgram] like those of
// [Validate].
func ValidateSeccomp(prog []RawInstruction) error {
	if err := Validate(prog); err != nil {
		return err
	}
	for pc, ins := range prog {
		bad := func(format string, a ...any) error {
			return &InstructionError{PC: pc, Err: fmt.Errorf("%w: %s", ErrInvalidInstruction, fmt.Sprintf(format, a...))}
		}
		switch ins.Op {
		case clsLD | sizeW | modeABS:
			if ins.K >= SeccompDataSize || ins.K&3 != 0 {
				return bad("seccomp load at offset %#x is out of bounds or unaligned", ins.K)
			}
		case clsLD | sizeW | modeLEN, clsLDX | sizeW | modeLEN:
		case clsALU | aluMOD | srcK, clsALU | aluMOD | srcX:
			return bad("modulus is not allowed in seccomp filters")
		case clsLD | sizeH | modeABS, clsLD | sizeB | modeABS,
			clsLD | sizeW | modeIND, clsLD | sizeH | modeIND, clsLD | sizeB | modeIND,
			clsLDX | sizeB | modeMSH:
			return bad("opcode %#04x is not allowed in seccomp filters", ins.Op)
		}
	}
	return nil
}
