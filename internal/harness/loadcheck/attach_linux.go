//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// bpfRawTracepointOpen is the BPF_RAW_TRACEPOINT_OPEN command of bpf(2).
const bpfRawTracepointOpen = 17

// bpfRawTracepointAttr is the BPF_RAW_TRACEPOINT_OPEN part of union bpf_attr.
type bpfRawTracepointAttr struct {
	Name   uint64
	ProgFD uint32
	_      uint32
}

var vmlinux struct {
	once sync.Once
	spec *btf.Spec
	err  error
}

// VmlinuxFuncID returns the BTF type id of the FUNC called name in the
// running kernel's BTF (/sys/kernel/btf/vmlinux), the value of
// [ProgramSpec.AttachBTFID] for a tracing or LSM program that targets that
// function. The file is read once per process. A kernel without vmlinux BTF
// (built without CONFIG_DEBUG_INFO_BTF) gives an error that wraps
// [os.ErrNotExist]; a function the BTF does not describe (inlined, or
// notrace) gives another error.
//
// The ids are those of the kernel: it numbers the types of a BTF blob from 1
// in file order, with id 0 for void, and [btf.Spec.Types] is indexed the same
// way, so [btf.Type.ID] is the id that bpf(2) expects.
func VmlinuxFuncID(name string) (uint32, error) {
	vmlinux.once.Do(func() { vmlinux.spec, vmlinux.err = btf.LoadFile(btf.KernelPath) })
	if vmlinux.err != nil {
		return 0, fmt.Errorf("loadcheck: vmlinux BTF: %w", vmlinux.err)
	}
	t := vmlinux.spec.Func(name)
	if t == nil {
		return 0, fmt.Errorf("loadcheck: vmlinux BTF has no function %q", name)
	}
	return t.ID, nil
}

// AttachTracing attaches the loaded fentry, fexit, fmod_ret or LSM program,
// whose target was given in [ProgramSpec.AttachBTFID], with
// BPF_RAW_TRACEPOINT_OPEN (Linux 5.5 for fentry, fexit and fmod_ret, 5.7 for
// LSM). The name is empty, which the kernel requires for these types. The
// returned closer closes the link: the program is detached when it is closed
// or the process exits.
//
// BPF_PROG_TEST_RUN of an fentry, fexit or fmod_ret program does not run
// the program on a context of the caller's making: the kernel calls its own
// test functions, bpf_fentry_test1 to bpf_fentry_test8 and
// bpf_modify_return_test, and the program runs wherever it is attached to
// one of them. A test attaches to one of those functions, runs the test and
// reads the result from a map.
func (p *Program) AttachTracing() (io.Closer, error) {
	if p == nil || p.fd < 0 {
		return nil, errors.New("loadcheck: program is closed")
	}
	attr := bpfRawTracepointAttr{ProgFD: uint32(p.fd)}
	fd, errno := bpfSyscall(bpfRawTracepointOpen, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		return nil, fmt.Errorf("loadcheck: BPF_RAW_TRACEPOINT_OPEN: %w", errno)
	}
	return &link{fd: fd}, nil
}

// link is the file descriptor of an attachment.
type link struct{ fd int }

// Close closes the link; it is safe to call twice.
func (l *link) Close() error {
	if l.fd < 0 {
		return nil
	}
	err := unix.Close(l.fd)
	l.fd = -1
	return err
}
