package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// storageCases are the walk cases of bpf_get_local_storage, run on a
// cgroup_skb program whose map 6 is a cgroup storage of 64-byte values and
// map 7 a per-CPU one.
var storageCases = []walkCase{
	{name: "read the storage", prog: storageCall(6, 0, ebpf.LdxW(r0, r0, 60))},
	{name: "per-CPU storage", prog: storageCall(7, 0, ebpf.LdxW(r0, r0, 0))},
	{name: "read past the storage", prog: storageCall(6, 0, ebpf.LdxW(r0, r0, 64)),
		want: "invalid access to map value, value_size=64 off=64 size=4", insn: 4, kind: KindMemAccess},
	{name: "non-zero flags", prog: storageCall(6, 1, ebpf.Mov64Imm(r0, 0)),
		want: "get_local_storage() doesn't support non-zero flags", insn: 3, kind: KindHelper},
	{name: "an array map", prog: storageCall(0, 0, ebpf.Mov64Imm(r0, 0)),
		want: "cannot pass map_type 2 into func get_local_storage#81", insn: 3, kind: KindHelper},
	{name: "not a map", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(helperGetLocalStorage), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 type=ctx expected=map_ptr", insn: 1, kind: KindHelper},
	{name: "flags not set", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 6), ebpf.CallImm(helperGetLocalStorage), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "R2 !read_ok", insn: 2, kind: KindUninit},
	{name: "lookup in a cgroup storage", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -8, 0), ebpf.LdMapFD(r1, 6), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
			ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "cannot pass map_type 19 into func map_lookup_elem#1", insn: 5, kind: KindHelper},
}

// storageCall gets the storage of map m with the given flags into R0, runs
// then, and returns.
func storageCall(m, flags int32, then ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, m), ebpf.Mov64Imm(r2, flags), ebpf.CallImm(helperGetLocalStorage), then,
			ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}
}

func TestLocalStorage(t *testing.T) {
	ms := append(testMaps(),
		MapSpec{Name: "storage", Type: maps.TypeCgroupStorage, KeySize: 16, ValueSize: 64},
		MapSpec{Name: "percpu", Type: maps.TypePerCPUCgroupStorage, KeySize: 16, ValueSize: 64})
	for _, c := range storageCases {
		t.Run(c.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, c.prog), Type: progs.TypeCgroupSKB, Maps: ms, GPL: true}
			checkWalk(t, c, p)
		})
	}
}
