package bpfpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// maxBinarySets is the number of sets: each set is a bit of the u64 in
// tg_mbset_map. The agent shares them among all loaded policies; a machine
// has one policy.
const maxBinarySets = 64

// setKey names a matchBinaries section with followChildren: the hook and the
// key of the section in the binary maps of the hook.
type setKey struct {
	hook *Hook
	key  uint32
}

// binarySets is the model of the binary sets of the sensor. Every section
// with followChildren is a set, which has an ID from 0 to 63 in the order in
// which the machine saw the sections. tg_mbset_map holds, per path, the
// sets that list it, and tg_mbset_gen the number of sets. The map has no read
// through [MapWriter], so the machine keeps the merged contents itself.
type binarySets struct {
	ids   map[setKey]uint32
	paths map[[binaryPathLen]byte]uint64
}

// assign returns the set IDs of the followChildren sections of h by key,
// giving out new ones for sections it has not seen. A hook gets the same IDs
// each time it is written, so that LoadAt and WriteHookTo agree whichever
// comes first. It returns nil for a hook without such sections.
func (s *binarySets) assign(m *Machine, h *Hook) (map[uint32]uint32, error) {
	var keys []uint32
	for key, sel := range h.Binaries {
		if sel.follow {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	if m.Map("tg_mbset_map") == nil || m.Map("tg_mbset_gen") == nil {
		return nil, errors.New("bpfpolicy: followChildren needs an object with the binary sets (tg_mbset_map)")
	}
	slices.Sort(keys)
	if s.ids == nil {
		s.ids = map[setKey]uint32{}
		s.paths = map[[binaryPathLen]byte]uint64{}
	}
	ids := map[uint32]uint32{}
	for _, key := range keys {
		id, ok := s.ids[setKey{h, key}]
		if !ok {
			if len(s.ids) >= maxBinarySets {
				return nil, fmt.Errorf("bpfpolicy: more than %d matchBinaries sections with followChildren", maxBinarySets)
			}
			id = uint32(len(s.ids)) //nolint:gosec // below 64.
			s.ids[setKey{h, key}] = id
		}
		ids[key] = id
	}
	return ids, nil
}

// write adds the paths of the followChildren sections of h to the sets and
// writes the sets and their count to w. A section that a later hook replaces
// under kprobe multi keeps its ID and its paths.
func (s *binarySets) write(w MapWriter, h *Hook, ids map[uint32]uint32) error {
	if len(ids) == 0 {
		return nil
	}
	for key, id := range ids {
		for _, p := range h.BinaryPaths[key] {
			s.paths[p] |= 1 << id
		}
	}
	for key := range ids {
		for _, p := range h.BinaryPaths[key] {
			if err := w.Update("tg_mbset_map", p[:], binary.LittleEndian.AppendUint64(nil, s.paths[p])); err != nil {
				return err
			}
		}
	}
	return w.Update("tg_mbset_gen", key32(0), binary.LittleEndian.AppendUint64(nil, uint64(len(s.ids))))
}

// bitsetOf is the union of the sets that list one of the paths.
func (s *binarySets) bitsetOf(paths ...string) uint64 {
	var bits uint64
	for _, p := range paths {
		if len(p) >= binaryPathLen {
			continue
		}
		var k [binaryPathLen]byte
		copy(k[:], p)
		bits |= s.paths[k]
	}
	return bits
}
