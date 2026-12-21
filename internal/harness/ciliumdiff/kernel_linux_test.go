//go:build linux

package ciliumdiff

import (
	"os"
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

// TestCiliumDifferential runs the scenarios in the kernel and in the
// interpreter and fails where they differ: in the return value, the packet,
// the ctx_out fields or the contents of any map. The report names every
// field. The interpreter models the running kernel.
func TestCiliumDifferential(t *testing.T) {
	path := needKernel(t)
	k, _ := loadcheck.RunningKernel()
	for _, sc := range []*Scenario{PodToPodSYN()} {
		t.Run(sc.Name, func(t *testing.T) {
			sc.Kernel = k
			// The comparison of queue_mapping is only meaningful if the
			// kernel's test run reports the field: let the kernel decide.
			reported, got, err := KernelReportsQueueMapping()
			if err != nil {
				t.Fatalf("probing queue_mapping: %v", err)
			}
			t.Logf("kernel %v: a program stored 5 in queue_mapping, ctx_out says %d (reported: %v)", k, got, reported)
			if !reported {
				sc.Masks.Ctx = append(sc.Masks.Ctx, CtxMask{Field: "QueueMapping", Reason: "the kernel's test run does not copy queue_mapping back to ctx_out"})
			}
			kr, err := RunKernel(path, sc)
			if err != nil {
				t.Fatalf("kernel %v: %v", k, err)
			}
			in, err := NewInterp(path, sc)
			if err != nil {
				t.Fatal(err)
			}
			ir, err := in.Run()
			if err != nil {
				t.Fatal(err)
			}
			rep := Compare(kr, ir, typesOf(in.Coll), sc.Masks)
			t.Logf("kernel %v, return value %d:\n%s", k, kr.Ret, rep)
			if !rep.Equal() {
				t.Errorf("kernel %v and the interpreter disagree", k)
			}
		})
	}
}
