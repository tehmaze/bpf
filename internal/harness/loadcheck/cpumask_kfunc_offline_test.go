package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

func TestCpumaskKfuncProgramsInterpret(t *testing.T) {
	for _, c := range cpCases() {
		t.Run(c.name, func(t *testing.T) {
			b := c.built(4)
			v, err := b.model(bpf.KernelVersion{}, 4)
			if err != nil {
				t.Fatalf("interpreter: %v", err)
			}
			if b.slots == 0 || b.slots > cpSlots || len(v) != cpValue {
				t.Fatalf("%d result slots, map of %d bytes", b.slots, len(v))
			}
		})
	}
}

// TestCpumaskKfuncRecordedValues checks some results of the interpreter that
// the kernel's documented behaviour fixes.
func TestCpumaskKfuncRecordedValues(t *testing.T) {
	const n = 4
	want := map[string][]uint64{
		"empty":         {0, 0, 0, 0},
		"set then test": {1, 0, 1, 0},
		"other cpu":     {0, 1, 0, 0},
		"set twice":     {1, 0},
		"past 64":       {0, 0, 0, 0, 0},
		"several":       {1, 0, 0, 0, 1, 0, 1, 0, 1},
	}
	for _, c := range cpCases() {
		w, ok := want[c.name]
		if !ok {
			continue
		}
		b := c.built(n)
		v, err := b.model(bpf.KernelVersion{}, n)
		if err != nil {
			t.Fatal(err)
		}
		for i, x := range w {
			if got := cpBit(v, i) & 0xff; got != x {
				t.Errorf("%s: result %d (%s) = %d, want %d", c.name, i, b.labels[i], got, x)
			}
		}
	}
}

// TestCpumaskKfuncProgramsPerKernel runs each recorder on the releases that
// the oracle sweeps: before 6.3 the interpreter must refuse the program with
// ErrUnsupportedByKernel, from 6.3 on it must run it.
func TestCpumaskKfuncProgramsPerKernel(t *testing.T) {
	for _, kv := range []bpf.KernelVersion{{Major: 4, Minor: 19}, {Major: 5, Minor: 10}, {Major: 6, Minor: 1}, {Major: 6, Minor: 2},
		{Major: 6, Minor: 3}, {Major: 6, Minor: 6}, {Major: 6, Minor: 12}, {Major: 7, Minor: 3}} {
		for _, c := range cpCases() {
			t.Run(kv.String()+"/"+c.name, func(t *testing.T) {
				b := c.built(4)
				_, err := b.model(kv, 4)
				if !kv.AtLeast(b.since()) {
					if !errors.Is(err, ebpf.ErrUnsupportedByKernel) {
						t.Fatalf("on %v, which predates %v: %v", kv, b.since(), err)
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

func TestCpumaskKfuncProgramsVerify(t *testing.T) {
	spec := &btf.Spec{Types: []btf.Type{{}, {ID: 1, Kind: btf.KindStruct, Name: "bpf_cpumask", Size: 16}}}
	for _, c := range cpCases() {
		t.Run(c.name, func(t *testing.T) {
			b := c.built(4)
			var ms []verifier.MapSpec
			for _, m := range b.mapSpecs() {
				ms = append(ms, verifier.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
			}
			_, err := verifier.Verify(&verifier.Program{
				Instructions: b.insns, Type: progs.TypeSyscall, Maps: ms, Externs: b.externs(), GPL: true,
			}, verifier.WithKernelBTF(spec))
			if errors.Is(err, verifier.ErrNotImplemented) {
				t.Skipf("the verifier has no rules for the program yet: %v", err)
			}
			if err != nil {
				t.Errorf("verifier: %v", err)
			}
		})
	}
}
