package seccomp

import (
	"iter"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// SyscallBaseline is the oldest kernel release whose system call tables are
// recorded. Every system call that already existed in it reports this
// version as its introduction; the true introduction may be older.
var SyscallBaseline = since.Floor

// sinceArch maps the architectures to those of internal/since, which holds
// the release of every system call (derived from the Linux sources at the
// mainline tags v4.19 to v7.3; no recorded call was ever removed or went
// missing in between, so a call is present in every release from its
// introduction on).
var sinceArch = map[Arch]since.Arch{
	ArchX86_64:  since.ArchX86_64,
	ArchX32:     since.ArchX32,
	ArchI386:    since.ArchI386,
	ArchARM:     since.ArchARM,
	ArchAARCH64: since.ArchAARCH64,
	ArchRISCV64: since.ArchRISCV64,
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
	if c, ok := since.LookupSyscall(sinceArch[a], name); ok {
		return c.Since, true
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
