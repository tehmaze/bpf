package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestReadOnlyMapHelpers checks, through ebpf.New, which helpers a program may
// call on a map that it can only read or only write.
func TestReadOnlyMapHelpers(t *testing.T) {
	const update, del, push, pop, peek = 2, 3, 87, 88, 89
	for _, tc := range []struct {
		name   string
		typ    maps.Type
		helper int32

		// changes says that the helper changes the map.
		changes bool
	}{
		{"lookup in an array", maps.TypeArray, hMapLookup, false},
		{"update of an array", maps.TypeArray, update, true},
		{"lookup in a hash", maps.TypeHash, hMapLookup, false},
		{"update of a hash", maps.TypeHash, update, true},
		{"delete from a hash", maps.TypeHash, del, true},
		{"push to a queue", maps.TypeQueue, push, true},
		{"pop from a queue", maps.TypeQueue, pop, true},
		{"peek at a queue", maps.TypeQueue, peek, false},
	} {
		for flags, name := range map[uint32]string{0: "", mapFlagRdonlyProg: ", read-only", mapFlagWronlyProg: ", write-only"} {
			t.Run(tc.name+name, func(t *testing.T) {
				spec := maps.Spec{Type: tc.typ, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: flags}
				value := r3
				if tc.typ == maps.TypeQueue {
					spec.KeySize, value = 0, r2
				}
				m, err := maps.New(spec)
				if err != nil {
					t.Fatal(err)
				}
				insns := []ebpf.Instruction{ebpf.StDW(r10, -8, 0), ebpf.StW(r10, -12, 0), ebpf.LdMapFD(r1, 0)}
				if tc.typ != maps.TypeQueue {
					insns = append(insns, ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -12))
				}
				insns = append(insns, ebpf.Mov64Reg(value, r10), ebpf.Add64Imm(value, -8))
				if tc.helper == push {
					insns = append(insns, ebpf.Mov64Imm(r3, 0))
				}
				insns = append(insns, ebpf.Mov64Imm(r4, 0), ebpf.CallImm(tc.helper), ebpf.Mov64Imm(r0, 0), ebpf.Exit())

				vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSchedCLS), ebpf.WithMaps(m), ebpf.WithVerifier(New()))
				if tc.changes && flags == mapFlagRdonlyProg {
					var e *Error
					if !errors.As(err, &e) || e.Kind != KindMemAccess || e.Msg != "write into map forbidden" {
						t.Fatalf("got %v, want the write refused", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				if vm.Unverified() != nil {
					t.Fatalf("not judged: %v", vm.Unverified())
				}
			})
		}
	}
}
