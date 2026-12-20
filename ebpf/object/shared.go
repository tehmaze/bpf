package object

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// ErrSharedMap is wrapped by the errors of a map given with [WithSharedMaps]
// that does not fit the definition it replaces, or that names no map of the
// collection.
var ErrSharedMap = errors.New("object: shared map does not match")

// WithSharedMaps makes [Collection.NewMaps] and [Collection.NewVM] use
// shared[name] for the map of that name instead of creating one, as a loader
// reuses a map that another object already created: two collections that
// are given the same map see each other's writes. Take the maps from the
// NewMaps of the other collection, with [Collection.MapsByName].
//
// A shared map must match the definition it replaces in type, key size,
// value size and maximum entries, and in flags when the map reports them;
// otherwise the map is not used and the error wraps [ErrSharedMap] and names
// it. A shared map is used as it is: its contents, the initial value of a
// global data map and the entries of a program array or map of maps are
// those of the collection that created it. A name that is not a map of the
// collection is an error of NewMaps. Repeated uses add up.
func WithSharedMaps(shared map[string]maps.Map) Option {
	return func(c *config) {
		if c.shared == nil {
			c.shared = map[string]maps.Map{}
		}
		for n, m := range shared {
			c.shared[n] = m
		}
	}
}

// MapsByName returns the maps of ms, the result of [Collection.NewMaps], by
// the names of the collection's maps, for [WithSharedMaps]. Maps that were
// not created are left out.
func (c *Collection) MapsByName(ms []maps.Map) map[string]maps.Map {
	out := map[string]maps.Map{}
	for i, spec := range c.Maps {
		if i < len(ms) && ms[i] != nil {
			out[spec.Name] = ms[i]
		}
	}
	return out
}

// sharedMap returns the shared map that replaces spec, if any, after
// checking that it matches.
func (c *Collection) sharedMap(spec *MapSpec) (maps.Map, bool, error) {
	m, ok := c.shared[spec.Name]
	if !ok {
		return nil, false, nil
	}
	if m == nil {
		return nil, true, fmt.Errorf("%w: %q is nil", ErrSharedMap, spec.Name)
	}
	cpus := c.cpus
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	want := maps.Spec{Type: spec.Type, KeySize: spec.KeySize, ValueSize: spec.ValueSize, MaxEntries: spec.MaxEntries, Flags: spec.Flags}
	if spec.Type != maps.TypeInsnArray {
		s, err := mapsSpec(spec, cpus)
		if err != nil {
			return nil, true, err
		}
		want = s
	}
	var diffs []string
	if m.Type() != want.Type {
		diffs = append(diffs, fmt.Sprintf("type %v, want %v", m.Type(), want.Type))
	}
	if m.KeySize() != want.KeySize {
		diffs = append(diffs, fmt.Sprintf("key size %d, want %d", m.KeySize(), want.KeySize))
	}
	if m.ValueSize() != want.ValueSize {
		diffs = append(diffs, fmt.Sprintf("value size %d, want %d", m.ValueSize(), want.ValueSize))
	}
	if m.MaxEntries() != want.MaxEntries {
		diffs = append(diffs, fmt.Sprintf("max entries %d, want %d", m.MaxEntries(), want.MaxEntries))
	}
	if f, ok := m.(interface{ Flags() uint32 }); ok && f.Flags() != want.Flags {
		diffs = append(diffs, fmt.Sprintf("flags %#x, want %#x", f.Flags(), want.Flags))
	}
	if len(diffs) > 0 {
		return nil, true, fmt.Errorf("%w: %q has %s", ErrSharedMap, spec.Name, strings.Join(diffs, ", "))
	}
	return m, true, nil
}

// unknownShared returns an error naming the shared maps that are not maps of
// the collection, or nil.
func (c *Collection) unknownShared() error {
	var names []string
	for n := range c.shared {
		if c.Map(n) == nil {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return fmt.Errorf("%w: no map named %s", ErrSharedMap, strings.Join(names, ", "))
}
