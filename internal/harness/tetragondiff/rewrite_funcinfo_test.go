package tetragondiff

// Offline guard (no kernel: the machine builds its programs through ebpf.New).
// A kernel before 5.10 makes the rewrite drop the CEL subprograms, which
// shortens the instructions; the machine has to drop the func_info of those
// subprograms too, or ebpf.New rejects the rewritten tail-call slot programs.
// This caught a regression where the new load-info check in ebpf.New refused
// a stale func_info record on 5.4. It uses no VM, so it runs wherever the
// objects and the kernel BTF are available.
//
//   BPF_TETRAGON_OBJECTS=1 BPF_FETCH_KERNELS=1 go test -run TestRewriteFuncInfo ./tetragondiff

import (
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

func TestRewriteFuncInfo(t *testing.T) {
	tetragonobj.Require(t)
	dir := tetragonobj.Dir(t)

	// 5.4 is below the release where DropCEL stops firing (5.10), so the
	// rewrite shortens the generic kprobe programs and the machine has to
	// drop the func_info of the dropped subprograms; 6.6 keeps them whole
	// and is the control.
	for _, tc := range []struct {
		series   string
		kv       bpf.KernelVersion
		object   string
		shortens bool
	}{
		{"5.4", bpf.KernelVersion{Major: 5, Minor: 4}, "bpf_generic_kprobe_v53.o", true},
		{"6.6", bpf.KernelVersion{Major: 6, Minor: 6}, "bpf_generic_kprobe_v61.o", false},
	} {
		t.Run(tc.series, func(t *testing.T) {
			target := kernelbtf.Spec(t, tc.series)
			entry := filepath.Join(dir, tc.object)

			// The func_info records before the rewrite, by program.
			pre, err := object.LoadFile(entry, object.WithTargetBTF(target), object.WithFuncs(stubs()))
			if err != nil {
				t.Fatalf("LoadFile: %v", err)
			}
			before := map[string]int{}
			for _, p := range pre.Programs {
				before[p.Name] = len(p.FuncInfo)
			}

			rw, err := LegacyRewrite(target, tc.kv, entry)
			if err != nil {
				t.Fatalf("LegacyRewrite: %v", err)
			}
			m, err := bpfpolicy.NewMachine(entry, target,
				bpfpolicy.WithKernel(tc.kv), bpfpolicy.WithInstructions(rw))
			if err != nil {
				t.Fatalf("NewMachine rejected the rewritten object: %v", err)
			}

			// A program with subprograms, to be sure the case is exercised.
			var withSubs int
			for _, p := range m.Collection.Programs {
				preN, postN := before[p.Name], len(p.FuncInfo)
				switch {
				case !tc.shortens:
					// The control: nothing is dropped, so every program
					// keeps its records.
					if postN != preN {
						t.Errorf("%s: func_info %d -> %d, want unchanged", p.Name, preN, postN)
					}
				case preN > 1:
					// A shortened program loses all its subprograms (the CEL
					// functions), so only the record of the main body is left.
					if postN != 1 {
						t.Errorf("%s: func_info %d -> %d, want 1 after the subprograms are dropped", p.Name, preN, postN)
					}
				default:
					if postN != preN {
						t.Errorf("%s: func_info %d -> %d, want unchanged (no subprograms to drop)", p.Name, preN, postN)
					}
				}
				if preN > 1 {
					withSubs++
				}
			}
			if withSubs == 0 {
				t.Fatalf("no program with subprograms in %s: the case is not exercised", tc.object)
			}
		})
	}
}
