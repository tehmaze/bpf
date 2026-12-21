package bpfpolicy

import "github.com/tehmaze/bpf/ebpf/maps"

// MapWriter is where a hook's map entries are written: the pure-Go maps of a
// Machine, or a set of kernel map fds. Every write is an upsert (UpdateAny).
type MapWriter interface {
	// Update writes one entry to the named map.
	Update(name string, key, value []byte) error
	// Inner makes an inner map for the map of maps `outer` with room for n
	// entries. Fill the returned InnerWriter, then Store stores it at `key`
	// in the outer map.
	Inner(outer string, key uint32, n int) (InnerWriter, error)
}

// InnerWriter fills one inner map and stores it in its outer map of maps.
type InnerWriter interface {
	// Update adds one entry to the inner map.
	Update(key, value []byte) error
	// Store stores the filled inner map at its key in the outer map.
	Store() error
}

// machineWriter writes to the pure-Go maps of a Machine.
type machineWriter struct{ m *Machine }

func (w machineWriter) Update(name string, key, value []byte) error {
	return w.m.update(name, key, value)
}

func (w machineWriter) Inner(outer string, key uint32, n int) (InnerWriter, error) {
	mp, err := w.m.inner(outer, n)
	if err != nil {
		return nil, err
	}
	return &machineInner{m: w.m, outer: outer, key: key, mp: mp}, nil
}

// machineInner is an inner map of a Machine, not yet stored in its outer map.
type machineInner struct {
	m     *Machine
	outer string
	key   uint32
	mp    maps.Map
}

func (i *machineInner) Update(key, value []byte) error {
	return i.mp.Update(key, value, maps.UpdateAny)
}

func (i *machineInner) Store() error { return i.m.slot(i.outer, i.key, i.mp) }
