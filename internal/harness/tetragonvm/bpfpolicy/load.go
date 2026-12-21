package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// key32 is a little-endian u32, the key of an array.
func key32(v uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, v)
}

// Load puts what the sensor loads for a hook into the maps of the machine;
// it is LoadAt for the first hook.
func (m *Machine) Load(h *Hook) error {
	return m.LoadAt(0, h)
}

// LoadAt puts what the sensor loads for the hook with the given index into
// the maps of the machine: the event configuration and the selector buffer at
// that index and the maps of the filters. The sensor loads the hooks of a
// kprobe-multi program in order, and what is not keyed by hook is keyed by
// what the hook numbers itself: the matchBinaries of selector 2 of a hook
// replaces that of selector 2 of the hooks before it. The machine has to be
// made with [WithHooks] for the features of the hook.
func (m *Machine) LoadAt(index uint32, h *Hook) error {
	if err := m.needFeatures(h.Features); err != nil {
		return err
	}
	return m.WriteHookTo(machineWriter{m}, index, h)
}

// needFeatures checks that the programs were loaded with the given features.
func (m *Machine) needFeatures(mask uint32) error {
	if missing := mask &^ m.features; missing != 0 {
		return fmt.Errorf("bpfpolicy: the hook needs the features %#x, which the machine was not made with (WithHooks)", missing)
	}
	return nil
}

// WriteHookTo writes the maps of LoadAt for the hook to w. The feature mask is
// not in a map of the hook but in the read-only data of the programs, which the
// caller sets when it loads them.
func (m *Machine) WriteHookTo(w MapWriter, index uint32, h *Hook) error {
	cfg, err := m.eventConfig(h)
	if err != nil {
		return err
	}
	if err := w.Update("config_map", key32(index), cfg); err != nil {
		return err
	}
	if err := w.Update("filter_map", key32(index), h.Selectors); err != nil {
		return err
	}
	if err := w.Update("policy_conf", key32(0), []byte{h.Mode}); err != nil {
		return err
	}

	ids, err := m.sets.assign(m, h)
	if err != nil {
		return err
	}
	for key, sel := range h.Binaries {
		if sel.follow {
			sel.mbset = ids[key]
		}
		r, err := newRecord(m.Collection.BTF, "match_binaries_sel_opts")
		if err != nil {
			return err
		}
		for _, f := range []struct {
			name string
			v    uint32
		}{{"op", sel.op}, {"map_id", sel.mapID}, {"mbset_id", sel.mbset}} {
			if err := r.set(f.name, uint64(f.v)); err != nil {
				return err
			}
		}
		b, err := r.bytes()
		if err != nil {
			return err
		}
		if err := w.Update("tg_mb_sel_opts", key32(key), b); err != nil {
			return err
		}
	}
	for key, paths := range h.BinaryPaths {
		iw, err := w.Inner("tg_mb_paths", key, len(paths))
		if err != nil {
			return err
		}
		for _, p := range paths {
			if err := iw.Update(p[:], []byte{1}); err != nil {
				return err
			}
		}
		if err := iw.Store(); err != nil {
			return err
		}
	}
	if err := m.sets.write(w, h, ids); err != nil {
		return err
	}
	for id, entries := range h.Prefixes {
		iw, err := w.Inner("string_prefix_maps", uint32(id), len(entries))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := iw.Update(lpmKey(e.bits, e.data[:]), []byte{1}); err != nil {
				return err
			}
		}
		if err := iw.Store(); err != nil {
			return err
		}
	}
	for id, entries := range h.Postfixes {
		iw, err := w.Inner("string_postfix_maps", uint32(id), len(entries))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := iw.Update(lpmKey(e.bits, e.data[:]), []byte{1}); err != nil {
				return err
			}
		}
		if err := iw.Store(); err != nil {
			return err
		}
	}
	for class, inners := range h.Strings {
		outer := fmt.Sprintf("string_maps_%d", class)
		for id, keys := range inners {
			iw, err := w.Inner(outer, uint32(id), len(keys))
			if err != nil {
				return err
			}
			for _, k := range keys {
				if err := iw.Update(k, []byte{1}); err != nil {
					return err
				}
			}
			if err := iw.Store(); err != nil {
				return err
			}
		}
	}
	for id, nums := range h.ValueMaps {
		iw, err := w.Inner("argfilter_maps", uint32(id), len(nums)) //nolint:gosec // a small count.
		if err != nil {
			return err
		}
		for _, n := range nums {
			if err := iw.Update(binary.LittleEndian.AppendUint64(nil, n), []byte{1}); err != nil {
				return err
			}
		}
		if err := iw.Store(); err != nil {
			return err
		}
	}
	for name, lists := range map[string][][][]byte{"addr4lpm_maps": h.Addr4, "addr6lpm_maps": h.Addr6} {
		for id, keys := range lists {
			iw, err := w.Inner(name, uint32(id), len(keys)) //nolint:gosec // a small count.
			if err != nil {
				return err
			}
			for _, k := range keys {
				if err := iw.Update(k, []byte{1}); err != nil {
					return err
				}
			}
			if err := iw.Store(); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadReturnAt puts what the sensor loads for the return probe of a hook
// into the machine of the return probes: the same event configuration and the
// selector buffer with the return filters and actions. index is the position
// among the hooks that have a return probe.
func (m *Machine) LoadReturnAt(index uint32, h *Hook) error {
	r := m.Return
	if r == nil {
		return errors.New("bpfpolicy: the machine has no return probe object")
	}
	if err := r.needFeatures(h.ReturnFeatures); err != nil {
		return err
	}
	return r.WriteReturnHookTo(machineWriter{r}, index, h)
}

// WriteReturnHookTo writes the maps of LoadReturnAt for the hook to w; like
// WriteHookTo it leaves the feature mask to the caller. m is the machine of the
// return probes.
func (m *Machine) WriteReturnHookTo(w MapWriter, index uint32, h *Hook) error {
	cfg, err := m.eventConfig(h)
	if err != nil {
		return err
	}
	if err := w.Update("config_map", key32(index), cfg); err != nil {
		return err
	}
	if err := w.Update("filter_map", key32(index), h.ReturnSelectors); err != nil {
		return err
	}
	if err := w.Update("policy_conf", key32(0), []byte{h.Mode}); err != nil {
		return err
	}
	return nil
}

func lpmKey(bits uint32, data []byte) []byte {
	return append(key32(bits), data...)
}

func (m *Machine) update(name string, key, value []byte) error {
	mp := m.Map(name)
	if mp == nil {
		return fmt.Errorf("no map %q", name)
	}
	if err := mp.Update(key, value, maps.UpdateAny); err != nil {
		return fmt.Errorf("map %s: %w", name, err)
	}
	return nil
}

// inner makes an inner map for the map of maps called outer, with the flags
// of its template and room for n entries.
func (m *Machine) inner(outer string, n int) (maps.Map, error) {
	spec := m.MapSpec(outer)
	if spec == nil || spec.Inner == nil {
		return nil, fmt.Errorf("no map of maps %q", outer)
	}
	t := spec.Inner
	return maps.New(maps.Spec{
		Type:       t.Type,
		KeySize:    t.KeySize,
		ValueSize:  t.ValueSize,
		MaxEntries: uint32(max(n, 1)),
		Flags:      t.Flags,
		CPUs:       m.cpus,
	})
}

func (m *Machine) slot(outer string, key uint32, inner maps.Map) error {
	mm, ok := m.Map(outer).(*maps.MapOfMaps)
	if !ok {
		return fmt.Errorf("map %q is not a map of maps", outer)
	}
	if err := mm.Set(key32(key), inner); err != nil {
		return fmt.Errorf("map %s: %w", outer, err)
	}
	return nil
}

// eventConfig is the value of config_map: the arguments of the hook.
func (m *Machine) eventConfig(h *Hook) ([]byte, error) {
	r, err := newRecord(m.Collection.BTF, "event_config")
	if err != nil {
		return nil, err
	}
	sets := map[string]uint64{"syscall": 0}
	if h.Syscall {
		sets["syscall"] = 1
	}
	if h.Return {
		sets["argreturn"] = uint64(uint32(h.ReturnArg))
		sets["argreturncopy"] = uint64(uint32(h.ReturnCopy))
	}
	for path, v := range sets {
		if err := r.set(path, v); err != nil {
			return nil, err
		}
	}
	for i := range 5 {
		idx := int32(-1)
		var ty int32
		var meta, off uint32
		if i < len(h.Args) {
			ty, meta, idx, off = h.Args[i].Type, h.Args[i].Meta, h.Args[i].Index, h.Args[i].Offset
		}
		for _, f := range []struct {
			path string
			v    uint64
		}{
			{fmt.Sprintf("arg[%d]", i), uint64(uint32(ty))},
			{fmt.Sprintf("arm[%d]", i), uint64(meta)},
			{fmt.Sprintf("idx[%d]", i), uint64(uint32(idx))},
			{fmt.Sprintf("off[%d]", i), uint64(off)},
		} {
			if err := r.set(f.path, f.v); err != nil {
				return nil, err
			}
		}
	}
	return r.bytes()
}
