package ebpf_test

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/conformance"
)

// TestConformance runs the vendored bpf_conformance suite
// (testdata/conformance, pinned in SOURCES.md) against the interpreter.
func TestConformance(t *testing.T) {
	cases, err := conformance.Load("testdata/conformance")
	if err != nil {
		t.Fatal(err)
	}
	var run []conformance.Case
	for _, c := range cases {
		if c.HelperCalls {
			// Needs upstream's "unwind" helper (id 5); enabled with helper
			// support in Phase 5.
			t.Logf("skip %s: helper calls not yet supported", c.Name)
			continue
		}
		run = append(run, c)
	}
	if len(run) < 300 {
		t.Fatalf("only %d runnable conformance cases; fixtures missing?", len(run))
	}
	conformance.Run(t, run, func(c conformance.Case) (uint64, error) {
		vm, err := ebpf.New(c.Program)
		if err != nil {
			return 0, err
		}
		return vm.Run(c.Mem)
	})
}

// TestCompute runs clang-compiled programs (cpu v1-v4) and compares them
// with the same C source compiled natively (testdata/compute).
func TestCompute(t *testing.T) {
	cases, err := conformance.LoadCompute("testdata/compute")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 24 {
		t.Fatalf("only %d compute cases; fixtures missing?", len(cases))
	}
	conformance.RunCompute(t, cases, func(c conformance.ComputeCase, mem []byte) (uint64, error) {
		vm, err := ebpf.New(c.Program)
		if err != nil {
			return 0, err
		}
		return vm.Run(mem)
	})
}
