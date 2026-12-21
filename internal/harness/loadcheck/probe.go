package loadcheck

import (
	"io"
	"syscall"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/kernel"
)

// ProbeCategory is a group of probes, for [ProbeOptions.Skip].
type ProbeCategory uint32

// The probe categories.
const (
	// ProbeProgramTypes loads a minimal program of every program type.
	ProbeProgramTypes ProbeCategory = 1 << iota

	// ProbeAttachTypes asks the kernel about every attach type.
	ProbeAttachTypes

	// ProbeMapTypes creates a map of every map type.
	ProbeMapTypes

	// ProbeMapFlags creates maps with every map flag.
	ProbeMapFlags

	// ProbeHelpers calls every helper ID, globally and from every program
	// type that can be loaded without a BTF target. It is by far the
	// largest category: thousands of loads.
	ProbeHelpers

	// ProbeISA loads one program per instruction set feature.
	ProbeISA

	// ProbeBTF loads a minimal BTF blob for every BTF kind.
	ProbeBTF

	// ProbeLimits measures the largest program size.
	ProbeLimits

	// ProbeSeccomp measures the seccomp actions, filter flags and user
	// notification features.
	ProbeSeccomp

	// ProbeSyscalls measures which system calls the kernel implements.
	ProbeSyscalls

	// ProbeFeatures reads the capabilities of [kernel.Feature] that the
	// kernel shows in securityfs and tracefs.
	ProbeFeatures
)

// SyscallMethod says how [Probe] finds out whether the kernel implements a
// system call.
type SyscallMethod uint8

// The methods to probe system calls.
const (
	// SyscallTracefs, the default, looks for the event directory
	// events/syscalls/sys_enter_<name> of tracefs.
	SyscallTracefs SyscallMethod = iota

	// SyscallKallsyms looks for the entry point in /proc/kallsyms. It can
	// only confirm that a call is present.
	SyscallKallsyms

	// SyscallExecute calls every system call from a child process with
	// invalid arguments and takes ENOSYS as absent. It runs only where
	// LOADCHECK_DISPOSABLE_KERNEL is 1.
	SyscallExecute
)

// ProbeOptions selects what [Probe] measures. The zero value probes
// everything that is safe on the host.
type ProbeOptions struct {
	// Skip is the categories not to probe. Their features stay
	// [kernel.Unknown].
	Skip ProbeCategory

	// Syscalls is the method to probe system calls with.
	Syscalls SyscallMethod

	// Log receives the progress, one line per group of probes. nil means no
	// progress.
	Log io.Writer

	// Timeout is how long one probe may take before it is given up and its
	// feature is left [kernel.Unknown]. A kernel that hangs in a system
	// call keeps that thread, but the run goes on. The default is 30
	// seconds. Probe stops with an error after three timeouts in a row,
	// since the kernel is then most likely stuck.
	Timeout time.Duration
}

// ProbeReport is the evidence behind the [kernel.Set] that [Probe]
// returns.
type ProbeReport struct {
	// Release is the kernel release (uname -r).
	Release string

	// Kernel is the major and minor version of the release.
	Kernel bpf.KernelVersion

	// Results has one entry for every feature probed, in a stable order:
	// by category, then by number. It also has a few canaries, probes of
	// IDs no kernel has ("helper:99999", "map:9999", "prog:9999"), which
	// must be [kernel.Absent] and which the set does not contain.
	Results []ProbeResult
}

// Result returns the result with the given key.
func (r *ProbeReport) Result(key string) (ProbeResult, bool) {
	if r == nil {
		return ProbeResult{}, false
	}
	for _, res := range r.Results {
		if res.Key == key {
			return res, true
		}
	}
	return ProbeResult{}, false
}

// ProbeResult is the outcome of one probe.
type ProbeResult struct {
	// Key names the feature in the form that [kernel.Difference] and
	// [kernel.Set.Notes] use: "prog:xdp", "map:arena", "mapFlag:mmapable",
	// "attach:cgroup_inet_ingress", "helper:ktime_get_ns" for the kernel's
	// helper and "helper:xdp:redirect_map" for one program type's,
	// "isa:may_goto", "btf:float", "limit:max_insns", and for the seccomp
	// and syscall parts "syscall:x86_64:clone3".
	Key string

	// State is what the probe decided.
	State kernel.State

	// Errno is the errno of the decisive attempt, zero when it succeeded.
	Errno syscall.Errno

	// Detail is the last line of the verifier log of the decisive attempt,
	// or a sentence that says why the state is what it is: the evidence
	// path for the syscall probes, the reason a feature is
	// [kernel.Unknown].
	Detail string
}
