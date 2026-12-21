package verifier

import (
	"errors"
	"strings"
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

// TestLocalStorageMapFlags checks that a cgroup storage that the program can
// only read or only write stays so for the value that bpf_get_local_storage
// returns.
func TestLocalStorageMapFlags(t *testing.T) {
	const getLocalStorage = 81
	load, store := ebpf.LdxDW(r3, r0, 0), ebpf.StDW(r0, 0, 1)
	for _, tc := range []struct {
		name   string
		flags  uint32
		access ebpf.Instruction

		// want is the refusal, "" when the access is accepted.
		want string
	}{
		{"load", 0, load, ""},
		{"store", 0, store, ""},
		{"load, read-only", mapFlagRdonlyProg, load, ""},
		{"store, read-only", mapFlagRdonlyProg, store, "write into map forbidden"},
		{"load, write-only", mapFlagWronlyProg, load, "read from map forbidden"},
		{"store, write-only", mapFlagWronlyProg, store, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(&Program{
				Instructions: []ebpf.Instruction{
					ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(getLocalStorage),
					tc.access, ebpf.Mov64Imm(r0, 1), ebpf.Exit(),
				},
				Type: progs.TypeCgroupSKB, GPL: true,
				Maps: []MapSpec{{Type: maps.TypeCgroupStorage, KeySize: 8, ValueSize: 8, Flags: tc.flags}},
			})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) || !strings.Contains(e.Msg, tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
