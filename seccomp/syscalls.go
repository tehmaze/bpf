package seccomp

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
)

// ErrInvalidSyscallTable is wrapped by the errors [NewSyscallTable] returns.
var ErrInvalidSyscallTable = errors.New("seccomp: invalid system call table")

// SyscallTable is an immutable set of per-architecture system call tables.
// It is safe for concurrent use. A nil *SyscallTable stands for the built-in
// tables, [DefaultSyscalls], wherever the package accepts one.
type SyscallTable struct {
	arch map[Arch]*archSyscalls
}

// archSyscalls is the table of one architecture. Numbers include
// X32SyscallBit for x32.
type archSyscalls struct {
	byName map[string]int32
	byNR   map[int32]string
	sorted []syscallEntry // by number, then name
	nrs    []int32        // distinct numbers, ascending
}

type syscallEntry struct {
	name string
	nr   int32
}

// defaultSyscalls holds the built-in tables, which the generated
// zsyscalls_*.go files fill in at init time.
var defaultSyscalls = &SyscallTable{arch: map[Arch]*archSyscalls{}}

// newArchSyscalls indexes names, which it keeps.
func newArchSyscalls(names map[string]int32) *archSyscalls {
	t := &archSyscalls{
		byName: names,
		byNR:   make(map[int32]string, len(names)),
		sorted: make([]syscallEntry, 0, len(names)),
	}
	for n, nr := range names {
		if old, dup := t.byNR[nr]; !dup || n < old {
			t.byNR[nr] = n // deterministic choice for aliased numbers
		}
		t.sorted = append(t.sorted, syscallEntry{n, nr})
	}
	slices.SortFunc(t.sorted, func(x, y syscallEntry) int {
		return cmp.Or(cmp.Compare(x.nr, y.nr), strings.Compare(x.name, y.name))
	})
	for _, e := range t.sorted {
		if n := len(t.nrs); n == 0 || t.nrs[n-1] != e.nr {
			t.nrs = append(t.nrs, e.nr)
		}
	}
	return t
}

// DefaultSyscalls returns the built-in tables, those of Linux v6.12 that
// [Arch.Syscall], [Arch.SyscallName] and [Arch.Syscalls] read.
func DefaultSyscalls() *SyscallTable { return defaultSyscalls }

// NewSyscallTable returns a table with the given names and numbers per
// architecture, which it copies. Every architecture must be one of
// [Arches]; every name must be non-empty; every number must be
// non-negative, must have [X32SyscallBit] set on [ArchX32] and must not
// have it set on any other architecture. Two names may share a number, as
// aliases do in the built-in tables. An architecture without entries is
// allowed and has an empty table. The errors wrap [ErrInvalidSyscallTable]
// and name the architecture and the system call.
func NewSyscallTable(tables map[Arch]map[string]int32) (*SyscallTable, error) {
	t := &SyscallTable{arch: make(map[Arch]*archSyscalls, len(tables))}
	known := Arches()
	for _, a := range slices.Sorted(mapKeys(tables)) {
		if !slices.Contains(known, a) {
			return nil, fmt.Errorf("%w: unknown architecture %v", ErrInvalidSyscallTable, a)
		}
		names := make(map[string]int32, len(tables[a]))
		for _, n := range slices.Sorted(mapKeys(tables[a])) {
			nr := tables[a][n]
			switch {
			case n == "":
				return nil, fmt.Errorf("%w: %v: empty system call name (number %d)", ErrInvalidSyscallTable, a, nr)
			case nr < 0:
				return nil, fmt.Errorf("%w: %v: system call %q has the negative number %d", ErrInvalidSyscallTable, a, n, nr)
			case a == ArchX32 && nr&X32SyscallBit == 0:
				return nil, fmt.Errorf("%w: %v: system call %q has the number %d without X32SyscallBit", ErrInvalidSyscallTable, a, n, nr)
			case a != ArchX32 && nr&X32SyscallBit != 0:
				return nil, fmt.Errorf("%w: %v: system call %q has the number %#x with X32SyscallBit set", ErrInvalidSyscallTable, a, n, nr)
			}
			names[n] = nr
		}
		t.arch[a] = newArchSyscalls(names)
	}
	return t, nil
}

// tables returns t, or the built-in tables when t is nil.
func (t *SyscallTable) tables() *SyscallTable {
	if t == nil {
		return defaultSyscalls
	}
	return t
}

// isDefault reports whether t is the built-in table.
func (t *SyscallTable) isDefault() bool { return t == nil || t == defaultSyscalls }

// Number resolves a system call name to its number on a.
func (t *SyscallTable) Number(a Arch, name string) (nr int32, ok bool) {
	at := t.tables().arch[a]
	if at == nil {
		return 0, false
	}
	nr, ok = at.byName[name]
	return nr, ok
}

// Name resolves a system call number on a to its name. When several names
// share the number it returns the lexically smallest.
func (t *SyscallTable) Name(a Arch, nr int32) (name string, ok bool) {
	at := t.tables().arch[a]
	if at == nil {
		return "", false
	}
	name, ok = at.byNR[nr]
	return name, ok
}

// All iterates over the system calls of a in ascending number order, and by
// name among calls that share a number.
func (t *SyscallTable) All(a Arch) iter.Seq2[string, int32] {
	return func(yield func(string, int32) bool) {
		at := t.tables().arch[a]
		if at == nil {
			return
		}
		for _, e := range at.sorted {
			if !yield(e.name, e.nr) {
				return
			}
		}
	}
}

// Max returns the highest system call number of a. It reports false when a
// has no entries.
func (t *SyscallTable) Max(a Arch) (nr int32, ok bool) {
	at := t.tables().arch[a]
	if at == nil || len(at.nrs) == 0 {
		return 0, false
	}
	return at.nrs[len(at.nrs)-1], true
}

// numbers returns the distinct numbers of a in ascending order. The caller
// must not modify the result.
func (t *SyscallTable) numbers(a Arch) []int32 {
	if at := t.tables().arch[a]; at != nil {
		return at.nrs
	}
	return nil
}
