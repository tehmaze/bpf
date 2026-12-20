package object

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// maxMapBytes is the largest array a collection creates.
const maxMapBytes = 1 << 28

// newMaps implements [Collection.NewMaps]; opts are given to the VMs of the
// programs that program arrays hold.
func (c *Collection) newMaps(opts []ebpf.Option) ([]maps.Map, error) {
	ms := make([]maps.Map, len(c.Maps))
	var errs []error
	for i, spec := range c.Maps {
		m, err := newMap(spec)
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", spec.Name, err))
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
					errs = append(errs, fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
				}
				vms[sl.Program] = vm
			}
			if vm == nil {
				continue
			}
			if err := pa.Set(sl.Index, vm); err != nil {
				errs = append(errs, fmt.Errorf("map %q slot %d: %w", spec.Name, sl.Index, err))
			}
		}
	}
	return ms, errors.Join(errs...)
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
	if err := c.unbound(p); err != nil {
		return nil, err
	}
	return ebpf.New(p.Instructions, append([]ebpf.Option{ebpf.WithMaps(ms...)}, opts...)...)
}

// newMap creates the map of spec, without its program array entries.
func newMap(spec *MapSpec) (maps.Map, error) {
	if spec.Err != nil {
		return nil, spec.Err
	}
	unsupported := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrUnsupportedMap, fmt.Sprintf(format, args...))
	}
	switch spec.Type {
	case maps.TypeArray:
		if spec.KeySize != 4 {
			return nil, unsupported("array with key size %d", spec.KeySize)
		}
		if spec.ValueSize == 0 || uint64(spec.ValueSize)*uint64(spec.MaxEntries) > maxMapBytes {
			return nil, unsupported("array of %d entries of %d bytes", spec.MaxEntries, spec.ValueSize)
		}
		a := maps.NewArray(spec.ValueSize, spec.MaxEntries)
		if spec.Internal {
			if err := a.Update(make([]byte, 4), spec.Init, maps.UpdateAny); err != nil {
				return nil, fmt.Errorf("initial value: %w", err)
			}
		}
		return a, nil
	case maps.TypeHash:
		if spec.KeySize == 0 || spec.ValueSize == 0 {
			return nil, unsupported("hash with key size %d and value size %d", spec.KeySize, spec.ValueSize)
		}
		return maps.NewHash(spec.KeySize, spec.ValueSize, spec.MaxEntries), nil
	case maps.TypeProgArray:
		if uint64(spec.MaxEntries)*16 > maxMapBytes {
			return nil, unsupported("program array of %d entries", spec.MaxEntries)
		}
		return maps.NewProgArray(spec.MaxEntries), nil
	case maps.TypeInsnArray:
		return maps.NewInsnArray(spec.JumpTable...), nil
	default:
		return nil, unsupported("map type %v", spec.Type)
	}
}
