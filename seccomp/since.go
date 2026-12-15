package seccomp

import (
	"iter"

	"github.com/tehmaze/bpf"
)

// SyscallBaseline is the oldest kernel release whose system call tables are
// recorded. Every system call that already existed in it reports this
// version as its introduction; the true introduction may be older.
var SyscallBaseline = bpf.KernelVersion{Major: 4, Minor: 19}

// sinceTables holds, per architecture, the first release of every system
// call introduced after SyscallBaseline. Calls absent from the map exist
// since the baseline. It is filled by the generated zsince_*.go files from
// the per-release Linux tables (v4.19 to v6.12, see
// testdata/syscalls/history); the generator guarantees that no recorded
// call was ever removed or went missing in between, so a call is present in
// every release from its introduction on.
var sinceTables = map[Arch]map[string]bpf.KernelVersion{}

// registerSince is called from the generated zsince_*.go files.
func registerSince(a Arch, since map[string]bpf.KernelVersion) {
	sinceTables[a] = since
}

// SyscallSince reports the first kernel release in which name exists on a.
// Syscalls present in the oldest recorded release return SyscallBaseline. It
// reports false for names that are not in a's system call table. The
// numbers of a's table are those of Linux v6.12; syscall numbers never
// change once assigned.
func (a Arch) SyscallSince(name string) (bpf.KernelVersion, bool) {
	if _, ok := a.Syscall(name); !ok {
		return bpf.KernelVersion{}, false
	}
	if v, ok := sinceTables[a][name]; ok {
		return v, true
	}
	return SyscallBaseline, true
}

// SyscallsAt iterates over the syscalls that exist on a in kernel k, in
// ascending number order. The zero k means the latest kernel, which yields
// the same calls as Syscalls. Calls of the baseline release are included for
// every k, including kernels older than SyscallBaseline.
func (a Arch) SyscallsAt(k bpf.KernelVersion) iter.Seq2[string, int32] {
	return func(yield func(string, int32) bool) {
		for name, nr := range a.Syscalls() {
			if v, _ := a.SyscallSince(name); !k.AtLeast(v) && v != SyscallBaseline {
				continue
			}
			if !yield(name, nr) {
				return
			}
		}
	}
}
