//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Commands of bpf(2) and the attach type that a BPF iterator needs.
const (
	// bpfLinkCreate is BPF_LINK_CREATE (Linux 5.7).
	bpfLinkCreate = 28

	// bpfIterCreate is BPF_ITER_CREATE (Linux 5.8).
	bpfIterCreate = 33

	// attachTraceIter is BPF_TRACE_ITER, the expected attach type of an
	// iterator program (type tracing, SEC("iter/<target>")).
	attachTraceIter = 28
)

// bpfIterCreateAttr is the BPF_ITER_CREATE part of union bpf_attr.
type bpfIterCreateAttr struct {
	LinkFD uint32
	Flags  uint32
}

// iterReadBuf is the size of the buffer that IterRead reads the iterator
// file with.
const iterReadBuf = 1 << 16

// IterRead runs the loaded iterator program over its whole target and
// returns what it wrote with bpf_seq_write and bpf_seq_printf. The program
// must have been loaded as type tracing with the attach type BPF_TRACE_ITER (28)
// and [ProgramSpec.AttachBTFID] of the iterator function, which is
// [VmlinuxFuncID] of "bpf_iter_" and the target name ("bpf_iter_task").
//
// It creates a link with BPF_LINK_CREATE (target_fd 0, no iterator
// information, so the iterator walks everything the calling process can
// see), an iterator file with BPF_ITER_CREATE, reads the file until end of
// file and closes both. Reading is what runs the program: once per object and
// once more, with the object NULL, after the last. A failing system call is
// returned as an error that wraps its errno: EINVAL or EOPNOTSUPP for a
// kernel that cannot make a link of the program, which a test can take for a
// skip.
func (p *Program) IterRead() ([]byte, error) {
	if p == nil || p.fd < 0 {
		return nil, errors.New("loadcheck: program is closed")
	}
	la := bpfLinkCreateAttr{ProgFD: uint32(p.fd), AttachType: attachTraceIter} //nolint:gosec // a descriptor
	linkFD, errno := bpfSyscall(bpfLinkCreate, unsafe.Pointer(&la), unsafe.Sizeof(la))
	if errno != 0 {
		return nil, fmt.Errorf("loadcheck: BPF_LINK_CREATE: %w", errno)
	}
	defer func() { _ = unix.Close(linkFD) }()

	ia := bpfIterCreateAttr{LinkFD: uint32(linkFD)} //nolint:gosec // a descriptor
	iterFD, errno := bpfSyscall(bpfIterCreate, unsafe.Pointer(&ia), unsafe.Sizeof(ia))
	if errno != 0 {
		return nil, fmt.Errorf("loadcheck: BPF_ITER_CREATE: %w", errno)
	}
	defer func() { _ = unix.Close(iterFD) }()

	var out []byte
	buf := make([]byte, iterReadBuf)
	for {
		n, err := unix.Read(iterFD, buf)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			return out, fmt.Errorf("loadcheck: reading the iterator: %w", err)
		case n == 0:
			return out, nil
		}
		out = append(out, buf[:n]...)
	}
}
