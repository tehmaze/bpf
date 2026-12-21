package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// The offline tests check the recorder programs of the dynptr kfunc oracle on
// the developer's machine, where no kernel can load them: the interpreter
// runs each on its context and the verifier of package verifier judges it. A
// program that fails here would waste a sweep.

func TestDynptrKfuncProgramsInterpret(t *testing.T) {
	for _, c := range dkCases() {
		t.Run(c.name, func(t *testing.T) {
			b := c.built()
			out, err := b.model(bpf.KernelVersion{})
			if err != nil {
				t.Fatalf("interpreter: %v", err)
			}
			if len(out.value) != dkValue || len(out.aux) != dkAuxSize {
				t.Fatalf("maps of %d and %d bytes", len(out.value), len(out.aux))
			}
			if len(b.kinds) == 0 || len(b.kinds) > dkSlots {
				t.Errorf("%d result slots", len(b.kinds))
			}
		})
	}
}

// TestDynptrKfuncProgramsPerKernel runs each recorder on the releases that
// the oracle sweeps: a program whose kfuncs the release lacks must be refused
// with ErrUnsupportedByKernel, and one whose kfuncs it has must run.
func TestDynptrKfuncProgramsPerKernel(t *testing.T) {
	for _, kv := range []bpf.KernelVersion{{Major: 5, Minor: 10}, {Major: 6, Minor: 3}, {Major: 6, Minor: 4},
		{Major: 6, Minor: 5}, {Major: 6, Minor: 17}, {Major: 6, Minor: 18}, {Major: 7, Minor: 3}} {
		for _, c := range dkCases() {
			t.Run(kv.String()+"/"+c.name, func(t *testing.T) {
				b := c.built()
				_, err := b.model(kv)
				if since := b.since(); !since.IsZero() && kv.Compare(since) < 0 {
					if !errors.Is(err, ebpf.ErrUnsupportedByKernel) {
						t.Fatalf("on %v, which lacks a kfunc of the program (needs %v): %v", kv, b.since(), err)
					}
					return
				}
				if err != nil {
					t.Fatalf("interpreter on %v: %v", kv, err)
				}
			})
		}
	}
}

func TestDynptrKfuncProgramsVerify(t *testing.T) {
	for _, c := range dkCases() {
		t.Run(c.name, func(t *testing.T) {
			b := c.built()
			var ms []verifier.MapSpec
			for _, m := range b.mapSpecs() {
				ms = append(ms, verifier.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
			}
			_, err := verifier.Verify(&verifier.Program{
				Instructions: b.insns, Type: b.typ, Maps: ms, Externs: b.externs(), GPL: true,
			})
			if errors.Is(err, verifier.ErrNotImplemented) {
				t.Skipf("the verifier has no rules for the program yet: %v", err)
			}
			if err != nil {
				t.Errorf("verifier: %v", err)
			}
		})
	}
}

// TestDynptrKfuncRecordedValues checks results of the interpreter that the
// kernel's documented behaviour fixes, so that the offline run catches a
// recorder that records the wrong thing.
func TestDynptrKfuncRecordedValues(t *testing.T) {
	for _, c := range dkCases() {
		if c.name != "local/query" {
			continue
		}
		b := c.built()
		out, err := b.model(bpf.KernelVersion{})
		if err != nil {
			t.Fatal(err)
		}
		// size, is_null, is_rdonly, then the pointer and byte of each slice.
		wantSlots := []int64{64, 0, 0, 1, 0x10, 1, 0x18, 1, 0x4c, 0, -1, 1, 0x4f, 0, -1, 0, -1, 1, 0x10, 0, -1}
		for i, w := range wantSlots {
			if got := b.kinds[i].norm(dkSlot(out.value, i)); got != w {
				t.Errorf("slot %d = %#x, want %#x", i, got, w)
			}
		}
	}
}
