package ctx

import "fmt"

// CgroupDevice is the context of a BPF_PROG_TYPE_CGROUP_DEVICE program,
// struct bpf_cgroup_dev_ctx: an access to a device node that the cgroup
// controls, as open and mknod make it. The program reads the fields and
// writes none.
//
// The program returns 1 to allow the access and 0 to refuse it with EPERM,
// see [CgroupVerdict].
type CgroupDevice struct {
	// AccessType is access_type as the kernel exposes it: the access bits
	// (BPF_DEVCG_ACC_MKNOD 1, READ 2, WRITE 4) in the upper 16 bits and the
	// device type (BPF_DEVCG_DEV_BLOCK 1, CHAR 2) in the lower 16, so a 2-byte load at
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
