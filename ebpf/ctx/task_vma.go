package ctx

// VMA is one mapping in the memory map of a [Task], as bpf_find_vma sees
// it. The program reads it through a struct vm_area_struct that
// [Kernel.AddVMA] lays out from the BTF.
type VMA struct {
	// Start and End are vm_start and vm_end: the mapping covers the
	// addresses from Start up to but not including End.
	Start, End uint64

	// Flags is vm_flags (VM_READ is 1, VM_WRITE 2, VM_EXEC 4, VM_SHARED 8)
	// and Pgoff is vm_pgoff, the offset into the file in pages.
	Flags, Pgoff uint64

	// File is the path that bpf_d_path returns for the file of the
	// mapping. Empty means an anonymous mapping and vm_file is NULL.
	File string

	// Addr is the address of the struct vm_area_struct that the helper
	// passes to the callback, and PathAddr the address of its
	// vm_file->f_path. [Kernel.AddVMA] sets both. A VMA with Addr zero is
	// not found.
	Addr, PathAddr uint64
}

// FindVMA returns the mapping of the task that holds addr, or nil.
func (t *Task) FindVMA(addr uint64) *VMA {
	for _, v := range t.VMAs {
		if v.Addr != 0 && v.Start <= addr && addr < v.End {
			return v
		}
	}
	return nil
}

// AddVMA lays v out as a struct vm_area_struct, and, when v.File is set, as a
// struct file that vm_file points to. It fills v.Addr and v.PathAddr and
// appends v to t.VMAs. The members vm_start, vm_end, vm_flags and vm_pgoff
// are set, those that the BTF lacks are skipped.
func (k *Kernel) AddVMA(t *Task, v *VMA) error {
	o, err := k.Alloc("vm_area_struct")
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		v    uint64
	}{{"vm_start", v.Start}, {"vm_end", v.End}, {"vm_flags", v.Flags}, {"vm_pgoff", v.Pgoff}} {
		if err := optSet(o, f.path, f.v); err != nil {
			return err
		}
	}
	var pathAddr uint64
	if v.File != "" {
		file, err := k.Alloc("file")
		if err != nil {
			return err
		}
		off, err := file.Offset("f_path")
		if err != nil {
			return err
		}
		if err := o.SetPtr("vm_file", file); err != nil {
			return err
		}
		pathAddr = file.addr + uint64(off)
	}
	v.Addr, v.PathAddr = o.addr, pathAddr
	t.VMAs = append(t.VMAs, v)
	return nil
}

// Path allocates a struct path and registers s as the string that
// bpf_d_path writes for it, in e.Paths.
func (k *Kernel) Path(e *Env, s string) (*Object, error) {
	o, err := k.Alloc("path")
	if err != nil {
		return nil, err
	}
	e.SetPath(o.addr, s)
	return o, nil
}

// SetPath makes bpf_d_path write s for the struct path at addr.
func (e *Env) SetPath(addr uint64, s string) {
	if e.Paths == nil {
		e.Paths = map[uint64]string{}
	}
	e.Paths[addr] = s
}

// FindTask returns the task whose [Task.Addr] is addr: the current task or
// one of [Env.Tasks]. It returns nil for an unknown address and for zero.
func (e *Env) FindTask(addr uint64) *Task {
	if e == nil || addr == 0 {
		return nil
	}
	if e.Task != nil && e.Task.Addr == addr {
		return e.Task
	}
	for _, t := range e.Tasks {
		if t.Addr == addr {
			return t
		}
	}
	return nil
}

// FindPath returns the string of the struct path at addr: an entry of
// [Env.Paths], or the file of a mapping of the current task or of
// [Env.Tasks].
func (e *Env) FindPath(addr uint64) (string, bool) {
	if e == nil {
		return "", false
	}
	if s, ok := e.Paths[addr]; ok {
		return s, true
	}
	for _, t := range append([]*Task{e.Task}, e.Tasks...) {
		if t == nil {
			continue
		}
		for _, v := range t.VMAs {
			if v.PathAddr == addr && addr != 0 {
				return v.File, true
			}
		}
	}
	return "", false
}
