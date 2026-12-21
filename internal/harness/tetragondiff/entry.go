package tetragondiff

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// BinarySets are the binary-set members of an execve map entry: the sets of
// the binaries the process ran, and the generation of the sets they were
// computed for.
type BinarySets struct {
	Bitset, Generation uint64
}

// BinarySetsOf reads the members out of the bytes of an entry, as the BTF spec
// of the object lays it out.
func BinarySetsOf(spec *btf.Spec, entry []byte) (BinarySets, error) {
	var out BinarySets
	for path, dst := range map[string]*uint64{"bin.mb_bitset": &out.Bitset, "bin.mb_gen": &out.Generation} {
		sp, err := fieldSpan(spec, "execve_map_value", path)
		if err != nil {
			return out, err
		}
		if sp.len != 8 || sp.off+8 > len(entry) {
			return out, fmt.Errorf("%s: %d bytes at %d in an entry of %d", path, sp.len, sp.off, len(entry))
		}
		*dst = binary.NativeEndian.Uint64(entry[sp.off:])
	}
	return out, nil
}

// EntrySets are the binary sets in the entry of a process after a step, on
// each side.
type EntrySets struct {
	Kernel, Machine BinarySets
}
