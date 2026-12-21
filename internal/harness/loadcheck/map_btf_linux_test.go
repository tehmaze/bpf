//go:build linux

package loadcheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// spinLockBTF returns a blob with int (1), struct bpf_spin_lock { int val; }
// (2) and struct val { struct bpf_spin_lock lock; int x; } (3).
func spinLockBTF() []byte {
	b := btfBase()
	lock := b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, b.name("val"), 1, 0)
	b.add("val", kernel.BTFStruct, false, 2, 8, b.name("lock"), lock, 0, b.name("x"), 1, 32)
	return b.bytes()
}

// spinLockProgram looks up key 0 of map 0 and takes and releases the
// bpf_spin_lock at the start of the value.
var spinLockProgram = []ebpf.Instruction{
	ebpf.LdMapFD(ebpf.R1, 0),
	ebpf.StW(ebpf.R10, -4, 0),
	ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
	ebpf.Add64Imm(ebpf.R2, -4),
	ebpf.CallImm(1), // bpf_map_lookup_elem
	ebpf.JeqImm(ebpf.R0, 0, 5),
	ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
	ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
	ebpf.CallImm(93), // bpf_spin_lock
	ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
	ebpf.CallImm(94), // bpf_spin_unlock
	ebpf.Mov64Imm(ebpf.R0, 0),
	ebpf.Exit(),
}

// TestMapBTF loads a program that takes a bpf_spin_lock in a map value: with
// the map's BTF types the kernel accepts it, without them it wants BTF.
func TestMapBTF(t *testing.T) {
	spec := ProgramSpec{
		Type: ProgSchedCLS, Name: "map_btf", Instructions: spinLockProgram, BTF: spinLockBTF(),
		Maps: []MapSpec{{Name: "locked", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, BTFKey: 1, BTFValue: 3}},
	}
	res, err := LoadEBPF(spec)
	if errors.Is(err, ErrEBPFUnavailable) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.BTF != BTFUsed {
		t.Skipf("the kernel refuses the BTF blob (%v): %s", res.BTFErrno, res.BTFLog)
	}
	if !res.Loaded && strings.Contains(res.Log, "unknown func") {
		t.Skip("the kernel has no bpf_spin_lock (it came in 5.1)")
	}
	if !res.Loaded || len(res.MapBTFDropped) != 0 {
		t.Fatalf("with map BTF: loaded %v, map BTF dropped %v, %v: %s", res.Loaded, res.MapBTFDropped, res.Errno, res.Log)
	}

	spec.Maps[0].BTFKey, spec.Maps[0].BTFValue = 0, 0
	res, err = LoadEBPF(spec)
	if err != nil {
		t.Fatal(err)
	}
	if res.Loaded || !strings.Contains(res.Log, "has to have BTF") {
		t.Errorf("without map BTF: loaded %v, %v: %s", res.Loaded, res.Errno, res.Log)
	}
}
