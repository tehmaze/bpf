package ctx

import "github.com/tehmaze/bpf/ebpf/progs"

// Offsets of the fields of struct bpf_sysctl (include/uapi/linux/bpf.h).
const (
	sysctlWrite   = 0
	sysctlFilePos = 4
	sysctlSize    = 8
)

// sysctlLayout is the context of a BPF_PROG_TYPE_CGROUP_SYSCTL program: a
// read or write of a file under /proc/sys. write says which of the two it
// is and is read-only; file_pos is the position in the file, which the
// program may change. Both take narrow loads.
var sysctlLayout = &Layout{
	Type: progs.TypeCgroupSysctl, Struct: "bpf_sysctl", Size: sysctlSize,
	Fields: []Field{
		{Name: "write", Off: sysctlWrite, Size: 4, Read: true, Narrow: narrow12},
		{Name: "file_pos", Off: sysctlFilePos, Size: 4, Read: true, Write: true, Narrow: narrow12},
	},
}

func init() {
	lookups = append(lookups, lookupSysctl)
}

// lookupSysctl answers for cgroup sysctl programs, which the kernel loads
// with or without the expected attach type.
func lookupSysctl(t progs.Type, at progs.AttachType) (*Layout, bool) {
	if t != progs.TypeCgroupSysctl || at != 0 && at != progs.AttachCgroupSysctl {
		return nil, false
	}
	return sysctlLayout, true
}
