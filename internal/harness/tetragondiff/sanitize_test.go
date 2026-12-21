package tetragondiff

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

func TestLegacyHelpers(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperProbeReadKernel),
		ebpf.CallImm(ebpf.HelperProbeReadUser),
		ebpf.CallImm(ebpf.HelperProbeReadKernelStr),
		ebpf.CallImm(ebpf.HelperProbeReadUserStr),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.Mov64Imm(ebpf.R0, ebpf.HelperProbeReadKernel), // not a call
		ebpf.Exit(),
	}
	old := slices.Clone(prog)
	want := []int32{ebpf.HelperProbeRead, ebpf.HelperProbeRead, ebpf.HelperProbeReadStr, ebpf.HelperProbeReadStr, ebpf.HelperMapLookupElem}
	got := LegacyHelpers(bpf.KernelVersion{Major: 5, Minor: 4}, prog)
	for i, w := range want {
		if got[i].Imm != w {
			t.Errorf("instruction %d calls helper %d, want %d", i, got[i].Imm, w)
		}
	}
	if got[5].Imm != ebpf.HelperProbeReadKernel {
		t.Error("a move of the number was rewritten")
	}
	if !slices.Equal(prog, old) {
		t.Error("the input was changed")
	}
	for _, kv := range []bpf.KernelVersion{{}, {Major: 5, Minor: 5}, {Major: 6, Minor: 1}} {
		if g := LegacyHelpers(kv, prog); !slices.Equal(g, prog) {
			t.Errorf("kernel %v got the helpers rewritten", kv)
		}
	}
}

func TestPoisonWeakKfunc(t *testing.T) {
	for kv, want := range map[bpf.KernelVersion]bool{
		{Major: 5, Minor: 4}: true, {Major: 5, Minor: 15}: true, {Major: 6, Minor: 0}: true,
		{Major: 6, Minor: 1}: false, {Major: 7, Minor: 0}: false, {}: false,
	} {
		if got := PoisonWeakKfunc(kv); got != want {
			t.Errorf("kernel %v: %v, want %v", kv, got, want)
		}
	}
}

// TestLegacyRewriteObjects rewrites every program of the generic kprobe
// objects for the kernels before 6.1 and checks that nothing is left that
// those kernels lack: no probe_read_kernel before 5.5, and no call of a weak
// kfunc that the kernel's BTF does not have.
func TestLegacyRewriteObjects(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)
	for _, tc := range []struct {
		ver, object string
		kv          bpf.KernelVersion
	}{
		{"5.4", "bpf_generic_kprobe_v53.o", bpf.KernelVersion{Major: 5, Minor: 4}},
		{"5.10", "bpf_generic_kprobe_v53.o", bpf.KernelVersion{Major: 5, Minor: 10}},
		{"5.15", "bpf_generic_kprobe_v511.o", bpf.KernelVersion{Major: 5, Minor: 15}},
	} {
		t.Run(tc.ver, func(t *testing.T) {
			target := kernelbtf.Spec(t, tc.ver)
			path := filepath.Join(dir, tc.object)
			rw, err := LegacyRewrite(target, tc.kv, path)
			if err != nil {
				t.Fatal(err)
			}
			coll, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs()))
			if err != nil {
				t.Fatal(err)
			}
			var helpers, poisoned int
			for _, p := range coll.Programs {
				out, err := rw(p.Name, p.Instructions)
				if err != nil {
					t.Fatal(err)
				}
				if tc.ver == "5.4" && len(p.Subprograms) > 0 {
					if n := len(callTargets(out)); n != 0 || len(out) >= len(p.Instructions) {
						t.Errorf("%s: %d of %d instructions and %d subprograms are left", p.Name, len(out), len(p.Instructions), n)
					}
					continue
				}
				if len(out) != len(p.Instructions) {
					t.Fatalf("%s: %d instructions became %d", p.Name, len(p.Instructions), len(out))
				}
				for i, ins := range out {
					switch {
					case ins.Op != ebpf.OpCall:
					case ins.Src == ebpf.CallHelper && ins.Imm == PoisonHelper:
						poisoned++
					case ins.Src == ebpf.CallHelper && tc.kv.Compare(bpf.KernelVersion{Major: 5, Minor: 5}) < 0 &&
						(ins.Imm == ebpf.HelperProbeReadKernel || ins.Imm == ebpf.HelperProbeReadUser ||
							ins.Imm == ebpf.HelperProbeReadKernelStr || ins.Imm == ebpf.HelperProbeReadUserStr):
						t.Errorf("%s instruction %d still calls helper %d", p.Name, i, ins.Imm)
					case ins.Src == ebpf.CallKfunc:
						e := coll.Externs[ins.Imm]
						if len(target.TypesByName(e.Name, btf.KindFunc)) == 0 {
							t.Errorf("%s instruction %d still calls the kfunc %s, which the kernel lacks", p.Name, i, e.Name)
						}
					}
					if p.Instructions[i].Op == ebpf.OpCall && p.Instructions[i].Imm == ebpf.HelperProbeReadKernel && p.Instructions[i].Src == ebpf.CallHelper {
						helpers++
					}
				}
			}
			t.Logf("%s: %d probe_read_kernel calls, %d poisoned kfunc calls", tc.object, helpers, poisoned)
			if poisoned == 0 {
				t.Error("no weak kfunc call was poisoned")
			}
		})
	}
}

// TestDropCEL checks that the calls of cel_expr become r0 = 0 and that the
// functions are gone, only on the kernels that need it.
func TestDropCEL(t *testing.T) {
	old, mixed := bpf.KernelVersion{Major: 5, Minor: 4}, bpf.KernelVersion{Major: 5, Minor: 10}
	prog := []ebpf.Instruction{
		ebpf.LdImm64(ebpf.R1, 1), // two slots
		ebpf.CallRel(1),
		ebpf.Exit(),
		ebpf.CallRel(1), // cel_expr, at slot 4
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 0), // cel_expr_0, at slot 6
		ebpf.Exit(),
	}
	subs := []string{"cel_expr", "cel_expr_0"}
	want := []ebpf.Instruction{ebpf.LdImm64(ebpf.R1, 1), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}

	if got, err := DropCEL(old, subs, prog); err != nil || !slices.Equal(got, want) {
		t.Errorf("5.4: %v, %v, want %v", got, err, want)
	}
	for _, kv := range []bpf.KernelVersion{{}, mixed} {
		if got, err := DropCEL(kv, subs, prog); err != nil || !slices.Equal(got, prog) {
			t.Errorf("%v: the program changed: %v, %v", kv, got, err)
		}
	}
	if _, err := DropCEL(old, []string{"cel_expr", "other"}, prog); err == nil {
		t.Error("a program with another subprogram was cut")
	}
}
