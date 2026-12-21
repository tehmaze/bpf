//go:build linux

package loadcheck

import (
	"os"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// LibbpfMaxEntries returns the max_entries that libbpf creates a map of an
// object with, for a map of type t declared with n entries. A perf event
// array without a size gets one slot per possible CPU (the kernel refuses
// zero), and the size of a ring buffer or user ring buffer is rounded up to
// a power-of-two number of pages (the kernel refuses any other). Other maps
// keep n.
func LibbpfMaxEntries(t maps.Type, n uint32) (uint32, error) {
	switch t {
	case maps.TypePerfEventArray:
		if n != 0 {
			return n, nil
		}
		cpus, err := numPossibleCPUs()
		return uint32(cpus), err
	case maps.TypeRingBuf, maps.TypeUserRingBuf:
		if n == 0 {
			return 0, nil
		}
		size := uint64(os.Getpagesize())
		for size < uint64(n) {
			size <<= 1
		}
		if size > 1<<31 {
			// The kernel takes up to this; leave the refusal to it.
			return n, nil
		}
		return uint32(size), nil
	}
	return n, nil
}
