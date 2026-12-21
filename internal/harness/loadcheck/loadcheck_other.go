//go:build !linux

package loadcheck

import (
	"io"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// The functions below exist so that code importing the package builds on
// every operating system; they all fail with [ErrUnsupportedOS].

// LoadEBPF always returns [ErrUnsupportedOS] on this operating system.
func LoadEBPF(spec ProgramSpec, opts ...Option) (Result, error) {
	return Result{}, ErrUnsupportedOS
}

// LoadProgram always returns [ErrUnsupportedOS] on this operating system.
func LoadProgram(spec ProgramSpec, opts ...Option) (*Program, Result, error) {
	return nil, Result{}, ErrUnsupportedOS
}

// Close does nothing on this operating system; no Program exists.
func (p *Program) Close() error {
	if p != nil {
		p.fd, p.maps = -1, nil
	}
	return nil
}

// UpdateMap always returns [ErrUnsupportedOS] on this operating system.
func (p *Program) UpdateMap(i int, key, value []byte) error { return ErrUnsupportedOS }

// TestRun always returns [ErrUnsupportedOS] on this operating system.
func (p *Program) TestRun(data []byte, repeat int) (retval uint32, err error) {
	return 0, ErrUnsupportedOS
}

// TestRunWith always returns [ErrUnsupportedOS] on this operating system.
func (p *Program) TestRunWith(opts TestRunOptions) (retval uint32, err error) {
	return 0, ErrUnsupportedOS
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

// VmlinuxFuncID always returns [ErrUnsupportedOS] on this operating system.
func VmlinuxFuncID(name string) (uint32, error) { return 0, ErrUnsupportedOS }

// AttachTracing always returns [ErrUnsupportedOS] on this operating system.
func (p *Program) AttachTracing() (io.Closer, error) { return nil, ErrUnsupportedOS }

// IterRead always returns [ErrUnsupportedOS] on this operating system.
func (p *Program) IterRead() ([]byte, error) { return nil, ErrUnsupportedOS }
