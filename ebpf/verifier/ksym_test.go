package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// percpuBTF has the per-CPU variables first (at offset 0 of the section),
// count (an int), hot (a struct), hot_alias (a typedef of it) and list (an
// array of int), and the variable plain outside the section.
func percpuBTF() *btf.Spec {
	b := &btf.Spec{Types: make([]btf.Type, 1)}
	add := func(t btf.Type) uint32 {
		t.ID = uint32(len(b.Types)) //nolint:gosec // a handful of types
		b.Types = append(b.Types, t)
		return t.ID
	}
	integer := add(btf.Type{Kind: btf.KindInt, Name: "int", Size: 4, Bits: 32})
	u8 := add(btf.Type{Kind: btf.KindInt, Name: "u8", Size: 1, Bits: 8})
	bytes := add(btf.Type{Kind: btf.KindArray, Ref: u8, IndexType: integer, Nelems: 16})
	task := add(btf.Type{Kind: btf.KindStruct, Name: "task_struct", Size: 8, Members: []btf.Member{{Name: "a", Type: integer}}})
	taskPtr := add(btf.Type{Kind: btf.KindPtr, Ref: task})
	inner := add(btf.Type{Kind: btf.KindStruct, Size: 16, Members: []btf.Member{
		{Name: "task", Type: taskPtr}, {Name: "count", Type: integer, Offset: 64},
	}})
	either := add(btf.Type{Kind: btf.KindUnion, Size: 16, Members: []btf.Member{
		{Type: inner}, {Name: "pad", Type: bytes},
	}})
	hot := add(btf.Type{Kind: btf.KindStruct, Name: "hot", Size: 16, Members: []btf.Member{{Type: either}}})
	alias := add(btf.Type{Kind: btf.KindTypedef, Name: "hot_t", Ref: hot})
	list := add(btf.Type{Kind: btf.KindArray, Ref: integer, IndexType: integer, Nelems: 4})
	sec := btf.Type{Kind: btf.KindDatasec, Name: percpuSection}
	for i, v := range []struct {
		name string
		typ  uint32
	}{{"first", integer}, {"count", integer}, {"hot", hot}, {"hot_alias", alias}, {"list", list}} {
		id := add(btf.Type{Kind: btf.KindVar, Name: v.name, Ref: v.typ, Linkage: btf.LinkageGlobal})
		sec.Secs = append(sec.Secs, btf.SecInfo{Type: id, Offset: uint32(i * 64), Size: 16}) //nolint:gosec // a handful of variables
	}
	add(btf.Type{Kind: btf.KindVar, Name: "plain", Ref: integer, Linkage: btf.LinkageGlobal})
	add(sec)
	return b
}

// TestKsymPercpu holds the verdicts that TestOracleKsym in
// internal/harness/loadcheck records on Linux 5.10 to 7.3.
func TestKsymPercpu(t *testing.T) {
	const (
		this = ebpf.HelperThisCPUPtr
		per  = ebpf.HelperPerCPUPtr
	)
	v510, v61, v66, v73 := bpf.KernelVersion{Major: 5, Minor: 10}, bpf.KernelVersion{Major: 6, Minor: 1},
		bpf.KernelVersion{Major: 6, Minor: 6}, bpf.KernelVersion{Major: 7, Minor: 3}
	bad := ebpf.LdxDW(r1, r3, 0)
	call := func(more ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(this))
			a.Emit(more...)
		}
	}
	for _, tc := range []struct {
		name string
		sym  string
		// body runs with the address of sym in R1. A jump to "out" ends it.
		body func(a *ebpf.Assembler)
		// The verdicts on Linux 5.10, 6.1, 6.6 and 7.3.
		want [4]verdictWant
	}{
		{"read an int", "count", call(ebpf.LdxW(r1, r0, 0)), [4]verdictWant{}},
		{"read past an int", "count", call(ebpf.LdxB(r1, r0, 4)), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"write an int", "count", call(ebpf.StW(r0, 0, 0)), [4]verdictWant{accept, refuse, refuse, refuse}},
		{"read a struct", "hot", call(ebpf.LdxW(r1, r0, 8)), [4]verdictWant{}},
		{"read a struct moved to a member", "hot", call(ebpf.Add64Imm(r0, 8), ebpf.LdxW(r1, r0, 0)), [4]verdictWant{}},
		{"read a struct moved past its end", "hot", call(ebpf.Add64Imm(r0, 16), ebpf.LdxW(r1, r0, 0)), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"write a struct that was moved", "hot", call(ebpf.Add64Imm(r0, 8), ebpf.StW(r0, 0, 0)), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"write a struct", "hot", call(ebpf.StW(r0, 8, 0)), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"read past a struct", "hot", call(ebpf.LdxW(r1, r0, 16)), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"read half a pointer that a union also has as bytes", "hot", call(ebpf.LdxW(r1, r0, 0)), [4]verdictWant{unjudged, unjudged, unjudged, unjudged}},
		{"read a pointer", "hot", call(ebpf.LdxDW(r1, r0, 0)), [4]verdictWant{unjudged, unjudged, unjudged, unjudged}},
		{"read through a typedef", "hot_alias", call(ebpf.LdxW(r1, r0, 8)), [4]verdictWant{unjudged, unjudged, accept, accept}},
		{"an array", "list", call(), [4]verdictWant{unjudged, unjudged, unjudged, unjudged}},
		{"the first variable", "first", call(), [4]verdictWant{unjudged, unjudged, unjudged, accept}},
		{"the address of the first variable", "first", func(*ebpf.Assembler) {}, [4]verdictWant{unjudged, unjudged, unjudged, accept}},
		{"a variable outside the section", "plain", call(), [4]verdictWant{unjudged, unjudged, unjudged, unjudged}},
		{"read the address", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r1, r1, 0))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"both ways of a null check of the address", "count", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JneImm(r1, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(r3, 0), bad)
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"both ways of a null check of an int", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(this))
			a.Jump(ebpf.JneImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(r3, 0), bad)
		}, [4]verdictWant{refuse, refuse, accept, accept}},
		{"both ways of a null check of a struct", "hot", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(this))
			a.Jump(ebpf.JneImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(r3, 0), bad)
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"a missing variable is zero", "gone", func(a *ebpf.Assembler) {
			a.Jump(ebpf.JeqImm(r1, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(r3, 0), bad)
		}, [4]verdictWant{}},
		{"this CPU's copy of zero", "gone", call(), [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"this CPU's copy of the stack", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.CallImm(this))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"another CPU, not checked", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(per), ebpf.LdxW(r1, r0, 0))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"another CPU, checked", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, -1), ebpf.CallImm(per))
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.LdxW(r1, r0, 0))
		}, [4]verdictWant{}},
		{"another CPU's struct, not checked", "hot", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(per), ebpf.LdxW(r1, r0, 8))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"another CPU's struct, checked", "hot", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(per))
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.LdxW(r1, r0, 8))
		}, [4]verdictWant{}},
		{"no CPU given", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(per))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
		{"probe_read_kernel from this CPU's copy", "hot", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(this), ebpf.Mov64Reg(r3, r0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8),
				ebpf.Mov64Imm(r2, 4), ebpf.CallImm(ebpf.HelperProbeReadKernel))
		}, [4]verdictWant{}},
		{"a map key in this CPU's copy", "count", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(this), ebpf.Mov64Reg(r2, r0), ebpf.LdMapFD(r1, 0), ebpf.CallImm(ebpf.HelperMapLookupElem))
		}, [4]verdictWant{refuse, refuse, refuse, refuse}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := build(t, func(a *ebpf.Assembler) {
				a.Emit(ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: r1, Src: ebpf.PseudoBTFID})
				tc.body(a)
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			for i, v := range []bpf.KernelVersion{v510, v61, v66, v73} {
				_, err := Verify(&Program{Instructions: insns, Type: progs.TypeKprobe, GPL: true,
					Externs: []ebpf.Extern{{Name: tc.sym, Kind: ebpf.ExternKsym, Weak: true, Typed: true}},
					Maps:    []MapSpec{{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
				}, WithKernel(v), WithKernelBTF(percpuBTF()))
				if got := verdictOf(err); got != tc.want[i] {
					t.Errorf("Linux %v: %v (%v), want %v", v, got, err, tc.want[i])
				}
			}
		})
	}
}

// TestKfuncAddress checks what the address of a kfunc is in kernels with and
// without it. TestOracleStringKfuncs of the harness has the verdicts of the
// kernels.
func TestKfuncAddress(t *testing.T) {
	with, without, noFuncs := kernelBTF(), kernelBTF(), &btf.Spec{Types: make([]btf.Type, 1)}
	with.Types = append(with.Types, btf.Type{ID: uint32(len(with.Types)), Kind: btf.KindFunc, Name: "bpf_strncasestr"})
	const call, addr, strong = 0, 1, 2
	externs := []ebpf.Extern{
		{Name: "bpf_strncasestr", Kind: ebpf.ExternKfunc, Weak: true},
		{Name: "bpf_strncasestr", Kind: ebpf.ExternKsym, Weak: true},
		{Name: "bpf_strncasestr", Kind: ebpf.ExternKsym},
	}
	load := func(x int32) ebpf.Instruction {
		return ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: r8, Src: ebpf.PseudoBTFID, Imm: x}
	}
	search := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 8), kcall(call))
	}
	bad := func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Reg(r0, r5)) }
	where := func(x int32, skip ebpf.Instruction, body func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(load(x))
			a.Jump(skip, "out")
			body(a)
			a.Label("out")
			exit0(a)
		}
	}
	notZero, zero := ebpf.JeqImm(r8, 0, 0), ebpf.JneImm(r8, 0, 0)
	for _, c := range []struct {
		name         string
		major, minor uint16
		spec         *btf.Spec
		prog         func(a *ebpf.Assembler)
		want         string
	}{
		{"tested call of a missing kfunc", 6, 18, without, where(addr, notZero, search), ""},
		{"tested call of a missing kfunc", 6, 6, without, where(addr, notZero, search), ""},
		{"tested call of a kfunc", 7, 3, with, where(addr, notZero, search), ""},
		{"tested call without kernel BTF", 6, 18, nil, where(addr, notZero, search), "not implemented"},
		{"tested call with a kernel BTF that has no functions", 6, 18, noFuncs, where(addr, notZero, search), "not implemented"},
		{"bad read where a missing kfunc is not 0", 6, 18, without, where(addr, notZero, bad), ""},
		{"bad read where a missing kfunc is 0", 6, 18, without, where(addr, zero, bad), "R5 !read_ok"},
		{"bad read where a kfunc is not 0", 7, 3, with, where(addr, notZero, bad), "R5 !read_ok"},
		{"bad read where a kfunc is 0", 7, 3, with, where(addr, zero, bad), ""},
		{"bad read where a missing kfunc that is not weak is 0", 7, 3, without, where(strong, zero, bad), "R5 !read_ok"},
		{"address on a kernel that refuses it", 6, 1, with, where(addr, zero, bad), "not implemented"},
		{"load from the address", 7, 3, with, func(a *ebpf.Assembler) {
			a.Emit(load(addr), ebpf.LdxB(r0, r8, 0))
			exit0(a)
		}, "invalid access to memory"},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := onKernel(c.major, c.minor)
			if c.spec != nil {
				opts = append(opts, WithKernelBTF(c.spec))
			}
			_, err := Verify(&Program{Instructions: build(t, c.prog), Type: progs.TypeKprobe, GPL: true, Externs: externs}, opts...)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}
