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
	if len(cases) < 300 {
		t.Fatalf("only %d conformance cases; fixtures missing?", len(cases))
	}
	// Upstream's "unwind" helper (id 5, ubpf test plugin): it returns its
	// first argument, and a zero argument terminates the program with
	// r0 = 0 (ubpf_vm.c: unwind_stack_extension_index).
	helpers := ebpf.NewHelperSet()
	helpers.Register(5, func(c *ebpf.Call) (uint64, error) {
		if c.R1 == 0 {
			c.Exit(0)
		}
		return c.R1, nil
	})
	conformance.Run(t, cases, func(c conformance.Case) (uint64, error) {
		vm, err := ebpf.New(c.Program, ebpf.WithHelpers(helpers))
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
