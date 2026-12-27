package main

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
)

// setMapSizes sets max_entries of maps of c from the values of -map, each
// NAME=ENTRIES.
func setMapSizes(c *object.Collection, values []string) error {
	for _, s := range values {
		name, value, _ := strings.Cut(s, "=")
		if name == "" || value == "" {
			return fmt.Errorf("%q: want NAME=ENTRIES", s)
		}

		n, err := strconv.ParseUint(value, 0, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("%q: ENTRIES must be a number from 1 to 4294967295", s)
		}

		m := c.Map(name)
		if m == nil {
			return fmt.Errorf("no map %q (the object has %s)", name, mapList(c))
		}

		m.MaxEntries = uint32(n)
	}

	return nil
}

func mapList(c *object.Collection) string {
	if len(c.Maps) == 0 {
		return "no maps"
	}

	names := make([]string, len(c.Maps))
	for i, m := range c.Maps {
		names[i] = m.Name
	}

	return strings.Join(names, ", ")
}

// A standIn is a size that a map was judged with because the object leaves it
// to the loader. A member is zero when that size is the object's own.
type standIn struct {
	Map        string `json:"map"`
	MaxEntries uint32 `json:"maxEntries,omitempty"`
	ValueSize  uint32 `json:"valueSize,omitempty"`

	// Inner says that Map is a map of maps, and the sizes are those of its
	// inner map template.
	Inner bool `json:"inner,omitempty"`
}

// ringSize is the smallest size of a ring buffer: one page.
const ringSize = 4096

// sizeMaps gives the used maps of c that have no size one, in copies of their
// specs, and returns the sizes that are stand-ins. c.Maps must be a slice of
// its own.
func sizeMaps(c *object.Collection, used map[int]bool) []standIn {
	var out []standIn

	for i, m := range c.Maps {
		if !used[i] {
			continue
		}

		sized := *m
		if s, ok := sizeMap(&sized); ok {
			s.Map = m.Name
			out = append(out, s)
		}

		if m.Inner != nil {
			inner := *m.Inner
			if s, ok := sizeMap(&inner); ok {
				s.Map, s.Inner = m.Name, true
				out = append(out, s)
			}

			sized.Inner = &inner
		}

		c.Maps[i] = &sized
	}

	return out
}

// sizeMap gives m the smallest sizes that its type allows where it has none.
// ok reports that one of them is a stand-in.
//
// The walk of ebpf/verifier accepts with any larger size what it accepts with
// these: it reads the size of no map but an array. Arrays are left without
// one. From Linux 6.18 a constant key below the size of an array makes the
// walk follow the value of the key, and a program can then be too complex for
// a size that is larger than the smallest.
func sizeMap(m *object.MapSpec) (s standIn, ok bool) {
	switch m.Type {
	case maps.TypePerfEventArray:
		// As libbpf does, which makes this the loader's size.
		if m.MaxEntries == 0 {
			m.MaxEntries = uint32(runtime.NumCPU())
		}

		return s, false
	case maps.TypeArray, maps.TypePerCPUArray:
		return s, false
	case maps.TypeTaskStorage, maps.TypeInodeStorage, maps.TypeSkStorage, maps.TypeCgrpStorage,
		maps.TypeCgroupStorage, maps.TypePerCPUCgroupStorage:
		// max_entries must be 0.
		return s, false
	case maps.TypeArena, maps.TypeInsnArray, maps.TypeStructOps:
		// The loader that reads the object sizes these.
		return s, false
	case maps.TypeStackTrace:
		if m.ValueSize == 0 {
			entry := uint32(8)
			if m.Flags&maps.StackBuildID != 0 {
				entry = maps.StackBuildIDSize
			}

			m.ValueSize = maps.StackMaxDepth * entry
			s.ValueSize, ok = m.ValueSize, true
		}
	}

	if m.MaxEntries == 0 {
		m.MaxEntries = 1
		if m.Type == maps.TypeRingBuf || m.Type == maps.TypeUserRingBuf {
			m.MaxEntries = ringSize
		}

		s.MaxEntries, ok = m.MaxEntries, true
	}

	return s, ok
}

// String is the line of the text output about s.
func (s standIn) String() string {
	name := s.Map
	if s.Inner {
		name += " (inner maps)"
	}

	var parts []string
	if s.MaxEntries != 0 {
		parts = append(parts, fmt.Sprintf("max entries 0, judged with %d as a stand-in", s.MaxEntries))
	}

	if s.ValueSize != 0 {
		parts = append(parts, fmt.Sprintf("value size 0, judged with %d as a stand-in", s.ValueSize))
	}

	line := "map " + name + ": " + strings.Join(parts, "; ")
	if s.MaxEntries != 0 && !s.Inner {
		line += fmt.Sprintf("; give the loader's size with -map %s=N", s.Map)
	}

	return line
}
