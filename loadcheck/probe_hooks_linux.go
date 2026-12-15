//go:build linux

package loadcheck

import (
	"context"

	"github.com/tehmaze/bpf/features"
)

// The seccomp and system call parts of [Probe] are hooks, so that the eBPF
// part stands on its own. Each measures one part of the kernel, records what
// it finds in the Builder of the set and returns one [ProbeResult] per
// feature it looked at, in a stable order. A hook that measured nothing
// returns a single result keyed by its part
// ("seccomp", "syscalls"), [features.Unknown] and the detail "not measured",
// and records nothing: the features of the part stay Unknown. A hook never
// fails the run: what it cannot decide, it reports as Unknown with the
// reason.
//
// logf writes one line of progress to [ProbeOptions.Log].

// probeSeccomp measures the seccomp actions, the filter flags and the user
// notification features of the kernel into b: SetSeccompAction,
// SetSeccompFlag and SetSeccompNotify, with the keys "seccompAction:...",
// "seccompFlag:..." and "seccompNotify:...". It has no function yet.
func probeSeccomp(ctx context.Context, b *features.Builder, logf func(string, ...any)) []ProbeResult {
	return []ProbeResult{{Key: "seccomp", State: features.Unknown, Detail: "not measured"}}
}

// probeSyscalls measures which system calls the kernel implements, for the
// architecture it runs on, into b with SetSyscall, with the keys
// "syscall:<arch>:<name>". method is [ProbeOptions.Syscalls]. It has no
// function yet.
func probeSyscalls(ctx context.Context, b *features.Builder, method SyscallMethod, logf func(string, ...any)) []ProbeResult {
	return []ProbeResult{{Key: "syscalls", State: features.Unknown, Detail: "not measured"}}
}
