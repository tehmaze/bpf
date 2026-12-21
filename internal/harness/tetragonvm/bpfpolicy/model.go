package bpfpolicy

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Addresses of the memory the model places itself: names of dentries in the
// kernel, strings in the user space. The kernel builder puts its objects
// from ctx.KernelBase up.
const (
	nameBase = 0xffff8a0000000000
	userBase = 0x00007f0000000000
)

// Process is the task a call runs in.
type Process struct {
	// PID is the thread ID, TGID the process ID.
	PID, TGID uint32

	// UID is the user of the process.
	UID uint32

	// Comm is the command name, Binary the path of the executable.
	Binary, Comm string

	// NSPID is the process ID inside the PID namespace of the process, which
	// the execve map holds; 0 for none.
	NSPID uint32

	// PPID is the process ID of the parent, 0 when it is not known. The
	// execve map holds the parent and the processes above it, up to PID 1,
	// for the filters that follow forks.
	PPID uint32

	// Namespaces are the inode numbers of the namespaces of the task when
	// the function is called, by name (see NamespaceNames); the ones left
	// out are the initial namespaces. ExecNamespaces are those the exec
	// sensor recorded, which matchNamespaceChanges compares them with; nil
	// means the same.
	Namespaces, ExecNamespaces map[string]uint32

	// Compat says that the task runs a system call of the 32-bit ABI: the
	// programs read it from the status word of its thread_info (TS_COMPAT)
	// and set bit 31 of the system call identifier they match.
	Compat bool

	// Caps are the capability sets of the task, ExecCaps those recorded at
	// exec, which matchCapabilityChanges compares them with; nil means the
	// same.
	Caps     Capabilities
	ExecCaps *Capabilities

	// Execs are the binaries that the process and its ancestors ran after
	// the policy was loaded and before Binary, oldest first, and whose
	// binary sets reached the entry of the process; see [Machine.WriteProcessTo].
	// The model puts the sets of these paths and of Binary into the entry,
	// which needs an object with the binary sets.
	Execs []string

	// Parent is the binary of the direct parent, "" for the placeholder
	// "/parent". It needs a PPID.
	Parent string

	// Backfilled says that the entry already has the current generation of
	// the binary sets, so that the filter does not look at the binary of
	// the parent.
	Backfilled bool
}

// Capabilities are the capability sets of a task as bit masks, bit n for
// capability n.
type Capabilities struct {
	Permitted, Effective, Inheritable uint64
}

// File is a struct file the program reads: its path and mode.
type File struct {
	// Path is the absolute path of the file on the root mount.
	Path string

	// Mode is i_mode of the inode, the file type and permissions.
	Mode uint16
}

// Arg is one argument of the hooked function. Exactly one of the fields is
// meaningful, by the type of the argument in the hook.
type Arg struct {
	// File is a struct file pointer.
	File *File

	// Str is a user space string; Text says that the argument is one even
	// when Str is empty.
	Str  string
	Text bool

	// Int is a scalar.
	Int uint64

	// Sock is a struct sock pointer.
	Sock *Sock
}

// Call is one entry to the hooked function.
type Call struct {
	Process Process

	// Args are the arguments of the function by index.
	Args []Arg

	// Fields are the fields of the record of a tracepoint call by name,
	// "id" for raw_syscalls/sys_enter; the others are zero.
	Fields map[string]uint64

	// Syscall says that the function is a system call entry point, which
	// gets the arguments in the registers of the user space caller.
	Syscall bool

	// CPU is the CPU the thread runs on, which picks the slot of the
	// per-CPU maps; a call and its return run on the same one. Threads on
	// different CPUs can overlap without sharing per-CPU state.
	CPU uint32

	// Hook is the index of the hook the function is attached for, which a
	// kprobe-multi program gets as its attach cookie; 0 without it.
	Hook uint32

	// Return says that the function returns after the call: the return
	// probe runs with Result in the return value register, in the hook with
	// ReturnHook as its index among those with a return probe.
	Return     bool
	Result     uint64
	ReturnHook uint32

	// Continue says that the process made an earlier call on this machine
	// and that call is not the first of its step: its entry in the execve
	// map stays as the programs left it, with the baseline of the changes
	// filters they moved. Process.ExecNamespaces and ExecCaps then play no
	// part, only the state of the task at the call does.
	Continue bool
}

// world builds the kernel and user memory of one call.
type world struct {
	k     *ctx.Kernel
	names uint64
	user  uint64
	umem  ctx.Memory

	root  *ctx.Object // the root dentry
	mount *ctx.Object // the root mount
	dirs  map[string]*ctx.Object
}

// newWorld starts the memory of a call. The names of dentries go above those
// of the earlier calls, which stay mapped.
func (m *Machine) newWorld() (*world, error) {
	w := &world{k: m.Kernel, names: m.names, user: userBase, dirs: map[string]*ctx.Object{}}
	var err error
	if w.root, err = w.k.Alloc("dentry"); err != nil {
		return nil, err
	}
	if err := w.dentry(w.root, "/", w.root); err != nil {
		return nil, err
	}
	if w.mount, err = w.k.Alloc("mount"); err != nil {
		return nil, err
	}
	if err := w.mount.SetPtr("mnt_parent", w.mount); err != nil {
		return nil, err
	}
	if err := w.mount.SetPtr("mnt_mountpoint", w.root); err != nil {
		return nil, err
	}
	if err := w.mount.SetPtr("mnt.mnt_root", w.root); err != nil {
		return nil, err
	}
	w.dirs["/"] = w.root
	return w, nil
}

// vfsmount is the address of the struct vfsmount inside the mount.
func (w *world) vfsmount() (uint64, error) {
	off, err := w.mount.Offset("mnt")
	if err != nil {
		return 0, err
	}
	return w.mount.Addr() + uint64(off), nil
}

// bytes places b in kernel memory outside the objects.
func (w *world) bytes(b []byte) (uint64, error) {
	addr := w.names
	w.names += (uint64(len(b)) + 16) &^ 7
	if err := w.k.Memory().Map(addr, b); err != nil {
		return 0, err
	}
	return addr, nil
}

// dentry fills d as a hashed dentry named name below parent.
func (w *world) dentry(d *ctx.Object, name string, parent *ctx.Object) error {
	addr, err := w.bytes(append([]byte(name), 0))
	if err != nil {
		return err
	}
	if err := d.Set("d_name.name", addr); err != nil {
		return err
	}
	if err := d.Set("d_name.len", uint64(len(name))); err != nil {
		return err
	}
	if err := d.SetPtr("d_parent", parent); err != nil {
		return err
	}
	// A dentry that is not the root and has no hash chain pointer is
	// unlinked, which the program reports as " (deleted)".
	return d.Set("d_hash.pprev", d.Addr()+8)
}

// file makes the struct file of f and the dentries on its path.
func (w *world) file(f *File) (*ctx.Object, error) {
	if !strings.HasPrefix(f.Path, "/") {
		return nil, fmt.Errorf("bpfpolicy: path %q is not absolute", f.Path)
	}
	parent := w.root
	dir := ""
	parts := strings.Split(strings.Trim(f.Path, "/"), "/")
	var leaf *ctx.Object
	for i, p := range parts {
		dir += "/" + p
		d, ok := w.dirs[dir]
		if !ok {
			var err error
			if d, err = w.k.Alloc("dentry"); err != nil {
				return nil, err
			}
			if err := w.dentry(d, p, parent); err != nil {
				return nil, err
			}
			w.dirs[dir] = d
		}
		parent, leaf = d, d
		_ = i
	}
	inode, err := w.k.Alloc("inode")
	if err != nil {
		return nil, err
	}
	if err := inode.Set("i_mode", uint64(f.Mode)); err != nil {
		return nil, err
	}
	if err := leaf.SetPtr("d_inode", inode); err != nil {
		return nil, err
	}
	file, err := w.k.Alloc("file")
	if err != nil {
		return nil, err
	}
	if err := file.SetPtr("f_path.dentry", leaf); err != nil {
		return nil, err
	}
	vfs, err := w.vfsmount()
	if err != nil {
		return nil, err
	}
	if err := file.Set("f_path.mnt", vfs); err != nil {
		return nil, err
	}
	if err := file.SetPtr("f_inode", inode); err != nil {
		return nil, err
	}
	return file, nil
}

// fs makes the fs_struct of the task, whose root is the root mount.
func (w *world) fs() (*ctx.Object, error) {
	fs, err := w.k.Alloc("fs_struct")
	if err != nil {
		return nil, err
	}
	vfs, err := w.vfsmount()
	if err != nil {
		return nil, err
	}
	if err := fs.SetPtr("root.dentry", w.root); err != nil {
		return nil, err
	}
	if err := fs.Set("root.mnt", vfs); err != nil {
		return nil, err
	}
	if err := fs.SetPtr("pwd.dentry", w.root); err != nil {
		return nil, err
	}
	if err := fs.Set("pwd.mnt", vfs); err != nil {
		return nil, err
	}
	return fs, nil
}

// userString places s, NUL terminated, in the user address space.
func (w *world) userString(s string) (uint64, error) {
	addr := w.user
	b := append([]byte(s), 0)
	w.user += (uint64(len(b)) + 16) &^ 7
	return addr, w.umem.Map(addr, b)
}
