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
			rw, err := LegacyRewrite(path, target, tc.kv)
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
