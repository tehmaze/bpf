package ebpf

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// loadInfoProg is a main function that calls a second one, with an LD_IMM64
// in between: the second function starts at slot 5.
var loadInfoProg = []Instruction{
	LdImm64(R1, 7),
	CallRel(2),
	Mov64Imm(R0, 0),
	Exit(),
	Mov64Imm(R0, 1),
	Exit(),
}

// loadInfoBTF has a FUNC at IDs 1 and 2 and an INT at 3.
var loadInfoBTF = &btf.Spec{Types: []btf.Type{
	{},
	{ID: 1, Kind: btf.KindFunc, Name: "main"},
	{ID: 2, Kind: btf.KindFunc, Name: "sub"},
	{ID: 3, Kind: btf.KindInt, Name: "int", Size: 4},
}}

func TestLoadInfoReachesVerifier(t *testing.T) {
	v := &fakeVerifier{}
	if _, err := New(loadInfoProg, WithVerifier(v)); err != nil {
		t.Fatal(err)
	}
	if v.in.Load != nil {
		t.Errorf("Load %+v without WithLoadInfo, want nil", v.in.Load)
	}

	li := LoadInfo{
		AttachType: progs.AttachCgroupInetIngress, AttachTo: "x", Flags: 1 << 4,
		BTF: loadInfoBTF, FuncInfo: []btf.FuncInfo{{InsnOff: 0, TypeID: 1}, {InsnOff: 5, TypeID: 2}},
	}
	if _, err := New(loadInfoProg, WithLoadInfo(li), WithVerifier(v)); err != nil {
		t.Fatal(err)
	}
	got := v.in.Load
	if got == nil || got.AttachType != 0 || got.AttachTo != "x" || got.Flags != 1<<4 || got.BTF != loadInfoBTF || len(got.FuncInfo) != 2 {
		t.Errorf("Load %+v, want %+v", got, li)
	}
}

func TestLoadInfoShape(t *testing.T) {
	fi := func(recs ...[2]uint32) []btf.FuncInfo {
		out := make([]btf.FuncInfo, len(recs))
		for i, r := range recs {
			out[i] = btf.FuncInfo{InsnOff: r[0], TypeID: r[1]}
		}
		return out
	}
	for _, tc := range []struct {
		name string
		li   LoadInfo
		want string // substring of the error; empty for none
	}{
		{"no func_info", LoadInfo{AttachTo: "x"}, ""},
		{"no func_info, BTF", LoadInfo{BTF: loadInfoBTF}, ""},
		{"both functions", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1}, [2]uint32{5, 2})}, ""},
		{"main only", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1})}, ""},
		{"without BTF", LoadInfo{FuncInfo: fi([2]uint32{0, 1})}, "without BTF"},
		{"first not at 0", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{2, 1})}, "not 0"},
		{"unsorted", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1}, [2]uint32{5, 2}, [2]uint32{3, 2})}, "not after"},
		{"duplicate", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1}, [2]uint32{0, 2})}, "not after"},
		{"second slot of LD_IMM64", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1}, [2]uint32{1, 2})}, "not the start"},
		{"past the end", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 1}, [2]uint32{7, 2})}, "not the start"},
		{"not a FUNC", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 3})}, "not a FUNC"},
		{"unknown type", LoadInfo{BTF: loadInfoBTF, FuncInfo: fi([2]uint32{0, 9})}, "not a FUNC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(loadInfoProg, WithLoadInfo(tc.li))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("New: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("New: %v, want an error with %q", err, tc.want)
			}
		})
	}
}
