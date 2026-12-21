package ctx

import "github.com/tehmaze/bpf/ebpf/progs"

// Offsets of the fields of struct bpf_cgroup_dev_ctx
// (include/uapi/linux/bpf.h).
const (
	cgroupDevAccessType = 0
	cgroupDevMajor      = 4
	cgroupDevMinor      = 8
	cgroupDevSize       = 12
)

// cgroupDevLayout is the context of a BPF_PROG_TYPE_CGROUP_DEVICE program:
// the device access the program allows or refuses. access_type holds the
// access (BPF_DEVCG_ACC_*) in its upper 16 bits and the device type
// (BPF_DEVCG_DEV_*) in its lower 16, so it takes narrow loads; major and
// minor take 4-byte loads only. The program writes nothing.
var cgroupDevLayout = &Layout{
	Type: progs.TypeCgroupDevice, Struct: "bpf_cgroup_dev_ctx", Size: cgroupDevSize,
	Fields: []Field{
		{Name: "access_type", Off: cgroupDevAccessType, Size: 4, Read: true, Narrow: narrow12},
		{Name: "major", Off: cgroupDevMajor, Size: 4, Read: true},
		{Name: "minor", Off: cgroupDevMinor, Size: 4, Read: true},
	},
}

func init() {
	lookups = append(lookups, lookupCgroupDev)
}

// lookupCgroupDev answers for cgroup device programs, which the kernel loads
// with or without the expected attach type.
func lookupCgroupDev(t progs.Type, at progs.AttachType) (*Layout, bool) {
	if t != progs.TypeCgroupDevice || at != 0 && at != progs.AttachCgroupDevice {
		return nil, false
	}
	return cgroupDevLayout, true
}
