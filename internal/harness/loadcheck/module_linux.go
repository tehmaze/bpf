//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// InsertModule loads the kernel module in the file at path, as insmod does
// (finit_module, no parameters). A module that is loaded already is not an
// error.
func InsertModule(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("loadcheck: loading module %s: %w", filepath.Base(path), err)
	}
	return nil
}

// bpfBTFInfo is struct bpf_btf_info.
type bpfBTFInfo struct {
	BTF       uint64
	BTFSize   uint32
	ID        uint32
	Name      uint64
	NameLen   uint32
	KernelBTF uint32
}

// bpfGetIDAttr is the BPF_*_GET_NEXT_ID and BPF_*_GET_FD_BY_ID part of union
// bpf_attr.
type bpfGetIDAttr struct {
	ID        uint32
	NextID    uint32
	OpenFlags uint32
}

// bpfInfoAttr is the BPF_OBJ_GET_INFO_BY_FD part of union bpf_attr.
type bpfInfoAttr struct {
	FD      uint32
	InfoLen uint32
	Info    uint64
}

// OpenModuleBTF finds the BTF of the loaded module called name: its types
// from /sys/kernel/btf/<name> (split BTF on top of vmlinux's), and a file
// descriptor of it from the kernel's BTF objects. A module that is not
// loaded gives an error that wraps [os.ErrNotExist].
func OpenModuleBTF(name string) (*ModuleBTF, error) {
	base, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		return nil, fmt.Errorf("loadcheck: vmlinux BTF: %w", err)
	}
	blob, err := os.ReadFile(filepath.Join("/sys/kernel/btf", name))
	if err != nil {
		return nil, fmt.Errorf("loadcheck: BTF of module %s: %w", name, err)
	}
	_, baseIndex, err := btfTypes(base)
	if err != nil {
		return nil, fmt.Errorf("loadcheck: vmlinux BTF: %w", err)
	}
	if len(base) < 24 {
		return nil, errors.New("loadcheck: vmlinux BTF: short header")
	}
	baseStrLen := binary.LittleEndian.Uint32(base[20:])
	_, index, err := splitBTFTypes(blob, baseStrLen)
	if err != nil {
		return nil, fmt.Errorf("loadcheck: BTF of module %s: %w", name, err)
	}
	m := &ModuleBTF{Name: name, FD: -1, funcs: map[string]uint32{}}
	for i, t := range index {
		if t.kind == btfKindFunc && t.name != "" {
			if _, dup := m.funcs[t.name]; !dup {
				m.funcs[t.name] = uint32(len(baseIndex) + 1 + i) //nolint:gosec // a BTF type id
			}
		}
	}
	if m.FD, err = moduleBTFFD(name); err != nil {
		return nil, err
	}
	return m, nil
}

// moduleBTFFD walks the kernel's BTF objects for the one of the module
// called name and returns a file descriptor of it.
func moduleBTFFD(name string) (int, error) {
	var id uint32
	for {
		attr := bpfGetIDAttr{ID: id}
		_, errno := bpfSyscall(unix.BPF_BTF_GET_NEXT_ID, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		if errno == syscall.ENOENT {
			return -1, fmt.Errorf("loadcheck: no BTF object of module %s: %w", name, os.ErrNotExist)
		}
		if errno != 0 {
			return -1, fmt.Errorf("loadcheck: walking BTF objects: %w", errno)
		}
		id = attr.NextID
		get := bpfGetIDAttr{ID: id}
		fd, errno := bpfSyscall(unix.BPF_BTF_GET_FD_BY_ID, unsafe.Pointer(&get), unsafe.Sizeof(get))
		if errno == syscall.ENOENT {
			continue // unloaded meanwhile
		}
		if errno != 0 {
			return -1, fmt.Errorf("loadcheck: opening BTF object %d: %w", id, errno)
		}
		buf := make([]byte, 64)
		info := bpfBTFInfo{Name: uint64(uintptr(unsafe.Pointer(&buf[0]))), NameLen: uint32(len(buf))}
		ia := bpfInfoAttr{FD: uint32(fd), InfoLen: uint32(unsafe.Sizeof(info)), Info: uint64(uintptr(unsafe.Pointer(&info)))} //nolint:gosec // a file descriptor
		_, errno = bpfSyscall(unix.BPF_OBJ_GET_INFO_BY_FD, unsafe.Pointer(&ia), unsafe.Sizeof(ia))
		if errno == 0 && info.KernelBTF != 0 && cString(buf) == name {
			return fd, nil
		}
		_ = unix.Close(fd)
	}
}

// Close closes the BTF file descriptor.
func (m *ModuleBTF) Close() error {
	if m == nil || m.FD < 0 {
		return nil
	}
	err := unix.Close(m.FD)
	m.FD = -1
	return err
}
