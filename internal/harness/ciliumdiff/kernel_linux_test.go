//go:build linux

package ciliumdiff

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// needKernel skips unless the test may load programs: CILIUM_DIFF=1, an
// object, and a disposable kernel (the loadcheck runner sets
// LOADCHECK_DISPOSABLE_KERNEL=1 in its guests).
func needKernel(t *testing.T) string {
	t.Helper()
	path := ciliumPath(t)
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("loads programs and fills maps: run it in a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	return path
}

// TestCiliumDifferential runs the plan in the kernel and in the interpreter,
// step by step, and fails where they differ: in the return value, the
// packet, the ctx_out fields or the contents of any map. The report names
// every field. The interpreter models the running kernel.
func TestCiliumDifferential(t *testing.T) {
	path := needKernel(t)
	dir := filepath.Dir(path)
	k, _ := loadcheck.RunningKernel()
	p := ElevenSteps(ciliumSet())
	p.Log = t.Logf
	p.Kernel = k
	// The comparison of queue_mapping is only meaningful if the kernel's
	// test run reports the field: let the kernel decide.
	reported, got, err := KernelReportsQueueMapping()
	if err != nil {
		t.Fatalf("probing queue_mapping: %v", err)
	}
	t.Logf("kernel %v: a program stored 5 in queue_mapping, ctx_out says %d (reported: %v)", k, got, reported)
	if !reported {
		p.Masks.Ctx = append(p.Masks.Ctx, CtxMask{Field: "QueueMapping", Reason: "the kernel's test run does not copy queue_mapping back to ctx_out"})
	}
	kw, err := NewKernelWorld(dir, p)
	if err != nil {
		t.Fatalf("kernel %v: %v", k, err)
	}
	defer kw.Close()
	iw, err := NewInterpWorld(dir, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, st := range p.Steps {
		kr, err := kw.Run(i)
		if err != nil {
			t.Fatalf("kernel %v: %v", k, err)
		}
		if i == 0 {
			if kw.Pinned != nil {
				t.Fatalf("the test runs are not pinned to CPU 0: %v", kw.Pinned)
			}
			t.Logf("test runs are pinned to CPU 0 (the kernel has %d possible CPUs)", kw.ncpu)
		}
		ir, err := iw.Run(i)
		if err != nil {
			t.Fatal(err)
		}
		rep := Compare(kr, ir, iw.Types(st.Object), p.StepMasks(st))
		t.Logf("step %s, kernel %v, return value %d (interpreter %d, prandom calls %d):\n%s", st.Name, k, kr.Ret, ir.Ret, ir.Prandom, rep)
		if !rep.Equal() {
			t.Errorf("step %s: kernel %v and the interpreter disagree", st.Name, k)
		}
	}
}
