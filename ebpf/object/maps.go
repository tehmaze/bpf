package object

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// newMaps implements [Collection.NewMaps]; opts are given to the VMs of the
// programs that program arrays hold.
//
// The second result holds, by map index, what went wrong with each map: its
// creation, or the programs of its slots.
func (c *Collection) newMaps(opts []ebpf.Option) ([]maps.Map, []error) {
	ms := make([]maps.Map, len(c.Maps))
	errs := make([]error, len(c.Maps))
	shared := make([]bool, len(c.Maps))
	for i, spec := range c.Maps {
		m, ok, err := c.sharedMap(spec)
		if !ok {
			m, err = newMap(spec, c.cpus)
		}
		shared[i] = ok
		if err != nil {
			errs[i] = fmt.Errorf("map %q: %w", spec.Name, err)
			continue
		}
		ms[i] = m
	}
	for i, spec := range c.Maps {
		if shared[i] {
			continue // its entries are those of the collection that made it
		}
		if err := fillSlots(spec, ms[i], ms); err != nil {
			errs[i] = errors.Join(errs[i], fmt.Errorf("map %q: %w", spec.Name, err))
		}
	}
	vms := map[string]*ebpf.VM{}
	for i, spec := range c.Maps {
		pa, ok := ms[i].(*maps.ProgArray)
		if !ok || shared[i] {
			continue
		}
		for _, sl := range spec.Slots {
			if sl.Program == "" {
				continue
			}
			vm, ok := vms[sl.Program]
			if !ok {
				var err error
				if vm, err = c.slotVM(sl.Program, ms, opts); err != nil {
					errs[i] = errors.Join(errs[i], fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
				}
				vms[sl.Program] = vm
			}
			if vm == nil {
				continue
			}
			if err := pa.Set(sl.Index, vm); err != nil {
				errs[i] = errors.Join(errs[i], fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
			}
		}
	}
	return ms, errs
}

// slotVM makes the VM of the program a program array slot names.
func (c *Collection) slotVM(name string, ms []maps.Map, opts []ebpf.Option) (*ebpf.VM, error) {
	p := c.Program(name)
	if p == nil || p.Instructions == nil {
		if p != nil {
			return nil, fmt.Errorf("program %q cannot run: %w", name, p.Err)
		}
		return nil, fmt.Errorf("no program %q", name)
	}
	return ebpf.New(p.Instructions, append(c.options(p, ms), opts...)...)
}

// mapsSpec converts the definition of a map to the spec of ebpf/maps. The
// template of a map of maps becomes the Inner spec; the maps of the slots
// are added by the caller.
func mapsSpec(spec *MapSpec, cpus int) (maps.Spec, error) {
	entries := spec.MaxEntries
	if spec.Type == maps.TypePerfEventArray && entries == 0 {
		// libbpf sizes a perf event array that has no size by the CPU count.
		entries = uint32(cpus)
	}
	out := maps.Spec{
		Type:       spec.Type,
		KeySize:    spec.KeySize,
		ValueSize:  spec.ValueSize,
		MaxEntries: entries,
		Flags:      spec.Flags,
		MapExtra:   spec.MapExtra,
		CPUs:       cpus,
	}
	switch spec.Type {
	case maps.TypeArrayOfMaps, maps.TypeHashOfMaps:
		if spec.Inner == nil {
			return out, fmt.Errorf("%w: map of maps %q has no inner map template", ErrUnsupportedMap, spec.Name)
		}
		in, err := mapsSpec(spec.Inner, cpus)
		if err != nil {
			return out, err
		}
		out.ValueSize = 4
		out.Inner = &in
	}
	return out, nil
}

// fillSlots puts the inner maps of the slots into the map of maps made for
// spec. ms holds the maps by index, so an inner map is the very map that
// programs reach through its own index.
func fillSlots(spec *MapSpec, outer maps.Map, ms []maps.Map) error {
	mm, ok := outer.(*maps.MapOfMaps)
	if !ok {
		return nil
	}
	var errs []error
	for _, sl := range spec.Slots {
		if sl.Map < 0 || sl.Map >= len(ms) || ms[sl.Map] == nil {
			errs = append(errs, fmt.Errorf("slot %d: inner map %d was not created", sl.Index, sl.Map))
			continue
		}
		key := make([]byte, mm.KeySize())
		binary.LittleEndian.PutUint32(key, sl.Index)
		if err := mm.Set(key, ms[sl.Map]); err != nil {
			errs = append(errs, fmt.Errorf("slot %d: %w", sl.Index, err))
		}
	}
	return errors.Join(errs...)
}

// newMap creates the map of spec, without the entries of its slots.
func newMap(spec *MapSpec, cpus int) (maps.Map, error) {
	if spec.Err != nil {
		return nil, spec.Err
	}
	switch spec.Type {
	case maps.TypeInsnArray:
		return maps.NewInsnArray(spec.JumpTable...), nil
	}
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	ms, err := mapsSpec(spec, cpus)
	if err != nil {
		return nil, err
	}
	m, err := maps.New(ms)
	if err != nil {
		if errors.Is(err, maps.ErrUnsupportedType) || errors.Is(err, maps.ErrInvalidSpec) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedMap, err)
		}
		return nil, err
	}
	if spec.Internal {
		if a, ok := m.(*maps.Array); ok {
			if err := a.Update(make([]byte, 4), spec.Init, maps.UpdateAny); err != nil {
				return nil, fmt.Errorf("initial value: %w", err)
			}
		}
	}
	return m, nil
}
