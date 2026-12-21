//go:build linux

package loadcheck

import (
	"os"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

func TestLibbpfMaxEntries(t *testing.T) {
	pg := uint32(os.Getpagesize())
	for _, tt := range []struct {
		typ     maps.Type
		in, out uint32
	}{
		{maps.TypeRingBuf, 8, pg},
		{maps.TypeUserRingBuf, 8, pg},
		{maps.TypeRingBuf, pg, pg},
		{maps.TypeRingBuf, pg + 1, 2 * pg},
		{maps.TypeRingBuf, 3 * pg, 4 * pg},
		{maps.TypeRingBuf, 0, 0},
		{maps.TypeHash, 8, 8},
		{maps.TypePerfEventArray, 3, 3},
	} {
		got, err := LibbpfMaxEntries(tt.typ, tt.in)
		if err != nil || got != tt.out {
			t.Errorf("%v %d: %d, %v; want %d", tt.typ, tt.in, got, err, tt.out)
		}
	}
	cpus, err := LibbpfMaxEntries(maps.TypePerfEventArray, 0)
	if err != nil || cpus == 0 {
		t.Errorf("perf event array without a size: %d, %v", cpus, err)
	}
}
