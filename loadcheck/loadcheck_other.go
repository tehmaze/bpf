//go:build !linux

package loadcheck

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// The functions below exist so that code importing the package builds on
// every operating system; they all fail with [ErrUnsupportedOS].

// LoadEBPF always returns [ErrUnsupportedOS] on this operating system.
func LoadEBPF(spec ProgramSpec, opts ...Option) (Result, error) {
	return Result{}, ErrUnsupportedOS
}

// LoadSocketFilter always returns [ErrUnsupportedOS] on this operating system.
func LoadSocketFilter(prog []cbpf.RawInstruction) (Result, error) {
	return Result{}, ErrUnsupportedOS
}

// LoadSeccomp always returns [ErrUnsupportedOS] on this operating system.
func LoadSeccomp(prog []cbpf.RawInstruction, flags uint32) (Result, error) {
	return Result{}, ErrUnsupportedOS
}

// Available always returns [ErrUnsupportedOS] on this operating system.
func Available() error { return ErrUnsupportedOS }

// AvailableEBPF always returns [ErrUnsupportedOS] on this operating system.
func AvailableEBPF() error { return ErrUnsupportedOS }

// AvailableSeccomp always returns [ErrUnsupportedOS] on this operating system.
func AvailableSeccomp() error { return ErrUnsupportedOS }

// RunningKernel reports nothing on this operating system.
func RunningKernel() (bpf.KernelVersion, string) { return bpf.KernelVersion{}, "" }

// SeccompActions reports nothing on this operating system.
func SeccompActions() (actions []string, ok bool) { return nil, false }

// Seccomp filter flags, as on Linux.
const (
	SeccompFilterFlagTSync            uint32 = 1 << 0
	SeccompFilterFlagLog              uint32 = 1 << 1
	SeccompFilterFlagSpecAllow        uint32 = 1 << 2
	SeccompFilterFlagNewListener      uint32 = 1 << 3
	SeccompFilterFlagTSyncESRCH       uint32 = 1 << 4
	SeccompFilterFlagWaitKillableRecv uint32 = 1 << 5
)
