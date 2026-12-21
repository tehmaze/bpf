//go:build linux

package tetragondiff

import (
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
)

// kernelWriter writes the maps of a hook to the kernel maps of an object. It
// is the kernel's twin of the writer of bpfpolicy.Machine: every write is a
// BPF_MAP_UPDATE_ELEM with BPF_ANY, and an inner map is made from the
// template of its outer map.
type kernelWriter struct{ k *kernelObject }

var _ bpfpolicy.MapWriter = kernelWriter{}

// Update implements [bpfpolicy.MapWriter].
func (w kernelWriter) Update(name string, key, value []byte) error {
	fd, ok := w.k.maps[name]
	spec := w.k.coll.Map(name)
	if !ok || spec == nil {
		return fmt.Errorf("the kernel object has no map %q", name)
	}
	if err := fits(spec.KeySize, spec.ValueSize, key, value); err != nil {
		return fmt.Errorf("map %s: %w", name, err)
	}
	if errno := updateElem(fd, key, value); errno != 0 {
		return fmt.Errorf("map %s: %w", name, errno)
	}
	return nil
}

// Inner implements [bpfpolicy.MapWriter]: the inner map has the type, key
// size, value size and flags of the template of the outer map, and room for n
// entries, at least one.
func (w kernelWriter) Inner(outer string, key uint32, n int) (bpfpolicy.InnerWriter, error) {
	ofd, ok := w.k.maps[outer]
	spec := w.k.coll.Map(outer)
	if !ok || spec == nil || spec.Inner == nil {
		return nil, fmt.Errorf("the kernel object has no map of maps %q", outer)
	}
	t := spec.Inner
	tkey, tvalue, _, flags, err := Template(t)
	if err != nil {
		return nil, fmt.Errorf("an inner map of %s: %w", outer, err)
	}
	fd, err := newMap(t.Type, tkey, tvalue, uint32(max(n, 1)), flags, "") //nolint:gosec // a small count.
	if err != nil {
		return nil, fmt.Errorf("an inner map of %s: %w", outer, err)
	}
	w.k.inner = append(w.k.inner, fd)
	return &kernelInner{outer: outer, outerFD: ofd, slot: key, fd: fd, keySize: tkey, valueSize: tvalue}, nil
}

// kernelInner is an inner map that is not stored in its outer map yet.
type kernelInner struct {
	outer     string
	outerFD   int
	slot      uint32
	fd        int
	keySize   uint32
	valueSize uint32
}

// Update implements [bpfpolicy.InnerWriter].
func (i *kernelInner) Update(key, value []byte) error {
	if err := fits(i.keySize, i.valueSize, key, value); err != nil {
		return fmt.Errorf("an inner map of %s: %w", i.outer, err)
	}
	if errno := updateElem(i.fd, key, value); errno != 0 {
		return fmt.Errorf("an inner map of %s: %w", i.outer, errno)
	}
	return nil
}

// Store implements [bpfpolicy.InnerWriter]: the outer map takes the
// descriptor of the inner map at the slot.
func (i *kernelInner) Store() error {
	key := binary.NativeEndian.AppendUint32(nil, i.slot)
	val := binary.NativeEndian.AppendUint32(nil, uint32(i.fd)) //nolint:gosec // a descriptor.
	if errno := updateElem(i.outerFD, key, val); errno != 0 {
		return fmt.Errorf("map %s[%d]: %w", i.outer, i.slot, errno)
	}
	return nil
}

// fits checks the sizes of a key and a value against those of the map. The
// kernel reads that many bytes from the pointers it gets.
func fits(keySize, valueSize uint32, key, value []byte) error {
	if uint32(len(key)) != keySize || len(key) == 0 { //nolint:gosec // a small length.
		return fmt.Errorf("a key of %d bytes for a map with keys of %d", len(key), keySize)
	}
	if uint32(len(value)) != valueSize || len(value) == 0 { //nolint:gosec // a small length.
		return fmt.Errorf("a value of %d bytes for a map with values of %d", len(value), valueSize)
	}
	return nil
}

// idWriter is a [kernelWriter] that gives the configs of the hooks an id for
// their events: the value of config_map, an event_config, has the func_id of
// its events at off, and id says what to put there for the entry at key.
type idWriter struct {
	kernelWriter
	off int
	id  func(key uint32) uint32
}

// Update implements [bpfpolicy.MapWriter].
func (w idWriter) Update(name string, key, value []byte) error {
	if name == "config_map" && len(key) == 4 && w.off+4 <= len(value) {
		value = slices.Clone(value)
		binary.NativeEndian.PutUint32(value[w.off:], w.id(binary.NativeEndian.Uint32(key)))
	}
	return w.kernelWriter.Update(name, key, value)
}
