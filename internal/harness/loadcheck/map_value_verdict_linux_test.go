//go:build linux

package loadcheck

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestOracleUnreachedMapValue loads the address of a map value in code that is
// never reached.
func TestOracleUnreachedMapValue(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	array := MapSpec{Name: "val", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	two, hash := array, array
	two.MaxEntries, hash.Type = 2, maps.TypeHash
	for _, c := range []struct {
		name string
		m    MapSpec
		off  uint32
	}{
		{"start", array, 0},
		{"last byte", array, 7},
		{"past the end", array, 8},
		{"far past the end", array, 1 << 29},
		{"negative offset", array, 1<<32 - 1},
		{"array of two values", two, 0},
		{"hash", hash, 0},
	} {
		for _, reached := range []bool{false, true} {
			name := "map value, " + c.name + ", never reached"
			first := ebpf.JeqImm(cR0, 0, 2)
			if reached {
				name = "map value, " + c.name + ", reached"
				first = ebpf.Mov64Imm(cR2, 0)
			}
			t.Run(name, func(t *testing.T) {
				cilCheck(t, k, rel, cilCase{helper: "spill", name: name, env: cilEnvNamed("sched_cls"), license: "GPL", maps: []MapSpec{c.m},
					insns: []ebpf.Instruction{ebpf.Mov64Imm(cR0, 0), first, ebpf.LdMapValue(cR1, 0, c.off), ebpf.Exit()}})
			})
		}
	}
}
