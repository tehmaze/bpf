package object

import (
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
	for i, spec := range c.Maps {
		m, err := newMap(spec, c.cpus)
		if err != nil {
			errs[i] = fmt.Errorf("map %q: %w", spec.Name, err)
			continue
		}
		ms[i] = m
	}
	vms := map[string]*ebpf.VM{}
	for i, spec := range c.Maps {
		pa, ok := ms[i].(*maps.ProgArray)
		if !ok {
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

// newMap creates the map of spec, without its program array entries.
func newMap(spec *MapSpec, cpus int) (maps.Map, error) {
	if spec.Err != nil {
		return nil, spec.Err
	}
	switch spec.Type {
	case maps.TypeInsnArray:
		return maps.NewInsnArray(spec.JumpTable...), nil
	case maps.TypeArrayOfMaps, maps.TypeHashOfMaps:
		return nil, fmt.Errorf("%w: map type %v (ebpf/maps has no map of maps)", ErrUnsupportedMap, spec.Type)
	}
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	entries := spec.MaxEntries
	if spec.Type == maps.TypePerfEventArray && entries == 0 {
		// libbpf sizes a perf event array that has no size by the CPU count.
		entries = uint32(cpus)
	}
	m, err := maps.New(maps.Spec{
		Type:       spec.Type,
		KeySize:    spec.KeySize,
		ValueSize:  spec.ValueSize,
		MaxEntries: entries,
		Flags:      spec.Flags,
		MapExtra:   spec.MapExtra,
		CPUs:       cpus,
	})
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
