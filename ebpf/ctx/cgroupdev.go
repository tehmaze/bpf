package ctx

import "fmt"

// The access and device type bits of [CgroupDevice.AccessType]
// (BPF_DEVCG_ACC_* and BPF_DEVCG_DEV_* in include/uapi/linux/bpf.h).
const (
	// DevcgAccMknod, DevcgAccRead and DevcgAccWrite are the accesses a
	// device hook decides on. A request can carry several: opening a device
	// for reading and writing is read and write together.
	DevcgAccMknod uint32 = 1 << 0
	DevcgAccRead  uint32 = 1 << 1
	DevcgAccWrite uint32 = 1 << 2

	// DevcgDevBlock and DevcgDevChar are the device types.
	DevcgDevBlock uint32 = 1 << 0
	DevcgDevChar  uint32 = 1 << 1
)

// CgroupDevice is the context of a BPF_PROG_TYPE_CGROUP_DEVICE program,
// struct bpf_cgroup_dev_ctx: an access to a device node that the cgroup
// controls, as open and mknod make it. The program reads the fields and
// writes none.
//
// The program returns 1 to allow the access and 0 to refuse it with EPERM,
// see [CgroupVerdict].
type CgroupDevice struct {
	// AccessType is access_type as the kernel exposes it: the access bits
	// (the Devcg Acc constants) in the upper 16 bits and the device type
	// (the Devcg Dev constants) in the lower 16, so a 2-byte load at
	// offset 0 gives the type and one at offset 2 the access.
	AccessType uint32

	// Major and Minor are the device numbers.
	Major, Minor uint32
}

var _ Context = (*CgroupDevice)(nil)

// Layout returns the layout of struct bpf_cgroup_dev_ctx.
func (*CgroupDevice) Layout() *Layout { return cgroupDevLayout }

// Packet returns nil: the context has no packet.
func (*CgroupDevice) Packet() ([]byte, bool) { return nil, false }

func (d *CgroupDevice) word(off uint32) uint32 {
	switch off {
	case cgroupDevAccessType:
		return d.AccessType
	case cgroupDevMajor:
		return d.Major
	case cgroupDevMinor:
		return d.Minor
	}
	return 0
}

// Load returns the little-endian value of size bytes at off.
func (d *CgroupDevice) Load(off, size uint32) (Value, error) {
	if off >= cgroupDevSize || off+size > cgroupDevSize {
		return Value{}, fmt.Errorf("%w: bpf_cgroup_dev_ctx load of %d bytes at %d", ErrAccess, size, off)
	}
	return Value{V: loadWords(d.word, off, size)}, nil
}

// Store always fails: the program cannot write the context.
func (*CgroupDevice) Store(off, size uint32, _ uint64) error {
	return fmt.Errorf("%w: bpf_cgroup_dev_ctx store of %d bytes at %d", ErrAccess, size, off)
}
