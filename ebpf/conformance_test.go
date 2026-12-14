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
	// Upstream's "unwind" helper (id 5). Verified against iovisor/ubpf at
	// 59f74ef200ccb346a9d6e0b67bfc361f8afea12e:
	//
	//   - ubpf_plugin/test_helpers.h, unwind(a, b, c, d, e) returns a, so
	//     the helper's r0 is its r1;
	//   - the plugin calls ubpf_set_unwind_function_index(vm, 5)
	//     (ubpf_plugin/ubpf_plugin.cc); ubpf_vm.c, EBPF_OP_CALL: after the
	//     call, "if (inst.imm == vm->unwind_stack_extension_index &&
	//     reg[0] == 0)" the run ends at once with return value 0, whatever
	//     the call depth (ubpf.h: "unwind-on-success semantics"). A non-zero
	//     result continues with the next instruction, r0 = result.
	//
	// The check applies to a CALL by helper index only (src 0), which is
	// the only form this helper is reached by. tests/call_unwind_fail.data
	// (r1 = -1, so no unwind, r0 = 2) covers the continue case.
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
