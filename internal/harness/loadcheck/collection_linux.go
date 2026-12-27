//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Program flags that libbpf derives from a section name.
const (
	bpfFXDPHasFrags = 1 << 5
)

// LoadCollection creates every map of coll once, as libbpf does, and loads
// the programs called names against them, so that the programs share their
// maps: an entry program and the programs it tail-calls use the same file
// descriptors. The program arrays are created empty; fill them with
// [Collection.UpdateMap].
//
// The BTF of coll is fixed up as libbpf fixes it ([FixupBTF], with the
// layout of the data sections that ebpf/object read), with the functions that
// ebpf/object made static sent as static ([StaticFuncs]), and loaded first; the
// maps are created with their BTF types, the programs with their func_info.
// Global data maps start with the bytes of their sections, so variables set
// with [object.VariableSpec.Set] before reach the kernel, and the read-only
// ones are frozen. A program of a type that attaches to a kernel function
// gets its target from [VmlinuxAttachID]. The kfunc and ksym externs are
// resolved against the running kernel's vmlinux BTF and /proc/kallsyms, as
// libbpf resolves them at load time ([KernelSyms.ResolveExterns]); a strong
// extern the kernel lacks gives an [ExternError], told apart from a refusal,
// while a weak kfunc it lacks is poisoned as libbpf poisons it. Line
// info and jump tables are not supported: a program that needs them, or a map
// with an error in the object, gives an error.
//
// A program that the kernel rejects is not an error: its [Result] says why.
// On error, everything created is closed.
func LoadCollection(coll *object.Collection, names []string, opts ...Option) (*Collection, error) {
	cfg := newConfig(opts)
	raiseMemlock()
	c := &Collection{Programs: map[string]*Program{}, Results: map[string]Result{}, Maps: map[string]int{}, btfFD: -1}
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()

	btfRes := newResult()
	if coll.BTF != nil {
		kv, _ := RunningKernel()
		blob, err := FixupBTF(slices.Clone(coll.BTF.Raw()), objectLayout(coll.BTF), kv)
		if err != nil {
			return nil, fmt.Errorf("loadcheck: fixing up the BTF: %w", err)
		}
		if err := StaticFuncs(blob, coll.BTF); err != nil {
			return nil, fmt.Errorf("loadcheck: fixing up the BTF: %w", err)
		}
		fd, errno, log := loadBTF(blob)
		if errno == unix.EINVAL {
			// A kernel before 5.6 knows no global functions in BTF.
			if err := SanitizeBTF(blob, BTFSanitize{AllStatic: true}); err != nil {
				return nil, fmt.Errorf("loadcheck: sanitizing the BTF: %w", err)
			}
			if again, e, _ := loadBTF(blob); e == 0 {
				fd, errno = again, 0
			}
		}
		if errno != 0 {
			btfRes.BTF, btfRes.BTFErrno, btfRes.BTFLog = BTFDropped, errno, log
		} else {
			c.btfFD, btfRes.BTF = fd, BTFUsed
		}
	}

	for i, m := range coll.Maps {
		if m.Err != nil || len(m.JumpTable) > 0 {
			c.mapFDs = append(c.mapFDs, -1)
			continue
		}
		spec := objectMapSpec(m)
		n, err := LibbpfMaxEntries(spec.Type, spec.MaxEntries)
		if err != nil {
			return nil, fmt.Errorf("loadcheck: sizing map %s: %w", m.Name, err)
		}
		spec.MaxEntries = n
		fd, withBTF, errno := createMapBTF(spec, c.btfFD)
		if errno != 0 {
			return nil, mapError(i, spec, errno)
		}
		if c.btfFD >= 0 && spec.BTFValue != 0 && !withBTF {
			btfRes.MapBTFDropped = append(btfRes.MapBTFDropped, i)
		}
		c.mapFDs = append(c.mapFDs, fd)
		c.Maps[m.Name] = fd
	}

	// The externs of every program index this, in order, as libbpf's do.
	externs := make([]ebpf.Extern, len(coll.Externs))
	for i, x := range coll.Externs {
		externs[i] = x.Extern
	}

	for _, name := range names {
		p := coll.Program(name)
		if p == nil {
			return nil, fmt.Errorf("loadcheck: the object has no program %q", name)
		}
		if p.Err != nil {
			return nil, fmt.Errorf("loadcheck: program %s: %w", name, p.Err)
		}
		for _, mi := range p.Maps {
			if mi < 0 || mi >= len(c.mapFDs) || c.mapFDs[mi] < 0 {
				return nil, fmt.Errorf("loadcheck: program %s uses map %d, which was not created", name, mi)
			}
		}
		spec, err := objectProgramSpec(coll, p)
		if err != nil {
			return nil, err
		}
		if len(p.Externs) > 0 {
			// Resolve the kfunc and ksym sites against the running kernel,
			// as libbpf does at load time. An extern the kernel lacks gives
			// an *ExternError, so a loader gap is told apart from a refusal.
			insns, fdArray, err := defaultKernelSyms().ResolveExterns(spec.Instructions, externs)
			if err != nil {
				return nil, fmt.Errorf("loadcheck: program %s: %w", name, err)
			}
			spec.Instructions, spec.FDArray = insns, fdArray
		}
		fd, res, err := loadInsns(spec, cfg, btfRes, c.btfFD, c.mapFDs)
		if err != nil {
			return nil, fmt.Errorf("loadcheck: program %s: %w", name, err)
		}
		c.Results[name] = res
		if fd >= 0 {
			c.Programs[name] = &Program{fd: fd}
		}
	}
	ok = true
	return c, nil
}

// objectProgramSpec is the ProgramSpec of a program of an object, with the
// map loads naming the object's maps by index.
func objectProgramSpec(coll *object.Collection, p *object.Program) (ProgramSpec, error) {
	spec := ProgramSpec{
		Type: p.Type, AttachType: uint32(p.AttachType), Name: p.Name,
		Instructions: p.Instructions, License: coll.License, KernelVersion: coll.KernelVersion,
	}
	if p.Sleepable {
		spec.Flags |= bpfFSleepable
	}
	if sec := strings.TrimPrefix(p.Section, "?"); sec == "xdp.frags" || strings.HasPrefix(sec, "xdp.frags/") {
		spec.Flags |= bpfFXDPHasFrags
	}
	switch p.Type {
	case progs.TypeTracing, progs.TypeLSM:
		id, ok, err := VmlinuxAttachID(p.Section)
		if err != nil {
			return spec, fmt.Errorf("loadcheck: program %s: %w", p.Name, err)
		}
		if !ok {
			return spec, fmt.Errorf("loadcheck: program %s: section %q names no kernel target", p.Name, p.Section)
		}
		spec.AttachBTFID = id
	}
	for _, f := range p.FuncInfo {
		spec.FuncInfo = append(spec.FuncInfo, FuncInfo{InsnOff: f.InsnOff, TypeID: f.TypeID})
	}
	return spec, nil
}

// UpdateMap stores value under key in the map called name, with BPF_ANY:
// for a program array, value is the file descriptor of a program of the
// collection, from [Collection.ProgramFD].
func (c *Collection) UpdateMap(name string, key, value []byte) error {
	fd, ok := c.Maps[name]
	if !ok {
		return fmt.Errorf("loadcheck: no map %q", name)
	}
	if errno := updateElem(fd, key, value); errno != 0 {
		return fmt.Errorf("loadcheck: updating map %s: %w", name, errno)
	}
	return nil
}

// ProgramFD returns the file descriptor of the loaded program called name,
// or -1.
func (c *Collection) ProgramFD(name string) int {
	if p := c.Programs[name]; p != nil {
		return p.fd
	}
	return -1
}

// Close closes the programs, the maps and the BTF.
func (c *Collection) Close() error {
	if c == nil {
		return nil
	}
	var errs []error
	for _, p := range c.Programs {
		errs = append(errs, p.Close())
	}
	for _, fd := range c.mapFDs {
		if fd >= 0 {
			errs = append(errs, unix.Close(fd))
		}
	}
	if c.btfFD >= 0 {
		errs = append(errs, unix.Close(c.btfFD))
	}
	c.Programs, c.Maps, c.mapFDs, c.btfFD = nil, nil, nil, -1
	return errors.Join(errs...)
}

// objectMapSpec is the MapSpec of a map of an object, as libbpf creates it:
// a global data map starts with its section's bytes (with the variables
// that were set) and a read-only one is frozen. The BTF types are kept; the
// slots of a program array are not filled.
func objectMapSpec(m *object.MapSpec) MapSpec {
	s := MapSpec{
		Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize,
		MaxEntries: m.MaxEntries, Flags: m.Flags, MapExtra: m.MapExtra,
		BTFKey: m.Key, BTFValue: m.Value,
	}
	if m.Internal {
		s.Init, s.Freeze = m.Init, m.ReadOnly
	}
	if m.Inner != nil {
		in := objectMapSpec(m.Inner)
		s.Inner = &in
	}
	return s
}

// objectLayout is the layout of the data sections that the DATASECs of b
// give, after ebpf/object fixed them up from the ELF symbols.
func objectLayout(b *btf.Spec) DatasecLayout {
	return func(section string) (uint32, map[string]uint32, bool) {
		ds := b.Datasec(section)
		if ds == nil || ds.Size == 0 {
			return 0, nil, false
		}
		offs := map[string]uint32{}
		for _, si := range ds.Secs {
			if v := b.Type(si.Type); v != nil {
				offs[v.Name] = si.Offset
			}
		}
		return ds.Size, offs, true
	}
}

// numPossibleCPUs counts the CPUs in /sys/devices/system/cpu/possible.
func numPossibleCPUs() (int, error) {
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 0, err
	}
	return parseCPUList(string(b))
}

// parseCPUList counts the CPUs of a kernel CPU list such as "0-3" or "0,2-5".
func parseCPUList(s string) (int, error) {
	n := 0
	start, cur, inRange := 0, 0, false
	flush := func() {
		if inRange {
			n += cur - start + 1
		} else {
			n++
		}
	}
	digits := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			cur = cur*10 + int(c-'0')
			digits = true
		case c == '-':
			start, cur, inRange = cur, 0, true
		case c == ',' || c == '\n':
			if digits {
				flush()
			}
			cur, inRange, digits = 0, false, false
		default:
			return 0, syscall.EINVAL
		}
	}
	if digits {
		flush()
	}
	return n, nil
}
