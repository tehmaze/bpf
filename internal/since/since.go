package since

import (
	"sort"
	"sync"

	"github.com/tehmaze/bpf"
)

// Floor is the oldest release the tables date: every older target is treated
// as this one. What already existed at the floor is dated Floor, except for
// the explicit rows that testdata/explicit.txt dates earlier.
var Floor = bpf.KernelVersion{Major: 4, Minor: 19}

// kv builds a version for the generated tables.
func kv(major, minor uint16) bpf.KernelVersion {
	return bpf.KernelVersion{Major: major, Minor: minor}
}

// A Feature is a named thing, such as an instruction set feature, with the
// first release that has it.
type Feature struct {
	// Name is the identifier of the feature in the tables.
	Name string

	// Since is the first release with the feature.
	Since bpf.KernelVersion
}

// An Enum is a named, numbered thing, such as a helper function or a map
// type, with the first release that has it.
type Enum struct {
	// ID is the number the kernel gives it: the enumerator, or the value of
	// the flag.
	ID int64

	// Name is the kernel's name without its prefix, in lower case.
	Name string

	// Since is the first release with it.
	Since bpf.KernelVersion
}

// A Limit is the value of a verifier or loader limit from one release on.
// Limits has a row for every value a limit has had.
type Limit struct {
	// Name is the identifier of the limit in the table, such as tail_calls.
	Name string

	// Value is the limit.
	Value uint64

	// Since is the first release with this value.
	Since bpf.KernelVersion
}

// LimitAt returns the value of the limit with that name in release v: the
// row with the newest Since that is not after v. Releases older than Floor
// get the value of Floor, and the zero version means the newest release. It
// reports false for a name the table does not have.
func LimitAt(name string, v bpf.KernelVersion) (uint64, bool) {
	if v.Compare(Floor) < 0 {
		v = Floor
	}
	var val uint64
	found := false
	for _, l := range Limits {
		if l.Name == name && v.AtLeast(l.Since) {
			val, found = l.Value, true
		}
	}
	return val, found
}

// Arch names an architecture of the system call tables.
type Arch uint8

// The architectures of the system call tables.
const (
	ArchX86_64 Arch = iota
	ArchX32
	ArchI386
	ArchARM
	ArchAARCH64
	ArchRISCV64
)

// A Syscall is a system call of one architecture.
type Syscall struct {
	// Name is the name in the kernel's table.
	Name string

	// Nr is the system call number; for x32 it includes the x32 bit. Numbers
	// never change.
	Nr int64

	// Entry is the entry point of the newest table, such as sys_read. It is
	// empty when the table has none.
	Entry string

	// Since is the first release with the call, or the floor when the call
	// was already there.
	Since bpf.KernelVersion

	// Never is set for a call that the newest table does not implement: its
	// entry point is sys_ni_syscall or it has none. The kernel returns
	// ENOSYS for it, on every release.
	Never bool
}

// Syscalls returns the system calls of a in number order. The caller must not
// change it.
func Syscalls(a Arch) []Syscall { return syscallTables[a] }

type syscallIndex map[string]int

var syscallIndexes = sync.OnceValue(func() map[Arch]syscallIndex {
	m := map[Arch]syscallIndex{}
	for a, rows := range syscallTables {
		idx := make(syscallIndex, len(rows))
		for i, r := range rows {
			idx[r.Name] = i
		}
		m[a] = idx
	}
	return m
})

// LookupSyscall returns the system call of that name on a.
func LookupSyscall(a Arch, name string) (Syscall, bool) {
	i, ok := syscallIndexes()[a][name]
	if !ok {
		return Syscall{}, false
	}
	return syscallTables[a][i], true
}

// LookupISA returns the instruction set feature of that name.
func LookupISA(name string) (Feature, bool) {
	for _, f := range ISA {
		if f.Name == name {
			return f, true
		}
	}
	return Feature{}, false
}

// ByID returns the entry of an ID-sorted table with that ID.
func ByID(table []Enum, id int64) (Enum, bool) {
	i := sort.Search(len(table), func(i int) bool { return table[i].ID >= id })
	if i < len(table) && table[i].ID == id {
		return table[i], true
	}
	return Enum{}, false
}

// ByName returns the entry of a table with that name.
func ByName(table []Enum, name string) (Enum, bool) {
	for _, e := range table {
		if e.Name == name {
			return e, true
		}
	}
	return Enum{}, false
}

// Helper returns the helper function with that ID (enum bpf_func_id).
func Helper(id int32) (Enum, bool) { return ByID(Helpers, int64(id)) }
