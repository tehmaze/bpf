package tetragondiff

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
)

// Map flags of the uapi, the ones that matter for the template of a map of maps.
const (
	flagNoPrealloc  = 1 << 0
	flagNoCommonLRU = 1 << 1
	flagNumaNode    = 1 << 2
	flagRdonly      = 1 << 3
	flagWronly      = 1 << 4
	flagZeroSeed    = 1 << 6
	flagRdonlyProg  = 1 << 7
	flagWronlyProg  = 1 << 8
	flagMmapable    = 1 << 10
	flagInnerMap    = 1 << 12
)

// templateFlagMask is the set of flags the kernel accepts when it creates a map
// of a type. BPF_F_INNER_MAP (Linux 5.10) is valid for arrays only: the kernel
// compares the other types without looking at max_entries, so their inner maps
// may differ in size without it.
func templateFlagMask(t maps.Type) (uint32, bool) {
	access := uint32(flagRdonly | flagWronly | flagRdonlyProg | flagWronlyProg)
	switch t {
	case maps.TypeHash:
		return flagNoPrealloc | flagNoCommonLRU | flagNumaNode | flagZeroSeed | access, true
	case maps.TypeLPMTrie:
		return flagNoPrealloc | flagNumaNode | access, true
	case maps.TypeArray:
		return flagNumaNode | flagMmapable | flagInnerMap | access, true
	}
	return 0, false
}

// maxTemplateSize bounds a key or a value of a template.
const maxTemplateSize = 1 << 16

// Template returns what the kernel creates the template of a map of maps with,
// and so the flags of its inner maps: the type, key and value sizes and flags
// of the template in the object, and at least one entry. A flag the type does
// not take is an error, and so is a size of 0. The flags are the object's own,
// with BPF_F_INNER_MAP added to an array so that its inner maps may differ in
// size.
func Template(in *object.MapSpec) (key, value, entries, flags uint32, err error) {
	mask, ok := templateFlagMask(in.Type)
	if !ok {
		return 0, 0, 0, 0, fmt.Errorf("inner map type %v is not one the differential knows", in.Type)
	}
	flags = in.Flags
	if in.Type == maps.TypeArray {
		flags |= flagInnerMap
	}
	if bad := flags &^ mask; bad != 0 {
		return 0, 0, 0, 0, fmt.Errorf("flags %#x of a %v template are not valid for the type (%#x are)", flags, in.Type, bad)
	}
	if in.Type == maps.TypeLPMTrie && flags&flagNoPrealloc == 0 {
		return 0, 0, 0, 0, fmt.Errorf("an LPM trie template needs BPF_F_NO_PREALLOC")
	}
	if in.KeySize == 0 || in.KeySize > maxTemplateSize || in.ValueSize == 0 || in.ValueSize > maxTemplateSize {
		return 0, 0, 0, 0, fmt.Errorf("key size %d and value size %d of the template are out of range", in.KeySize, in.ValueSize)
	}
	return in.KeySize, in.ValueSize, max(in.MaxEntries, 1), flags, nil
}
