package selftests

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

// objectFixtures holds the MIT fixtures of ebpf/object, which use the
// features that testelf lacks.
var objectFixtures = filepath.Join("..", "..", "..", "ebpf", "testdata", "object")

func TestLoadFileObjectExterns(t *testing.T) {
	path := filepath.Join(objectFixtures, "externs.bpfel.o")
	_, skips, _, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 5 {
		t.Fatalf("without WithObject: %d skips, want 5", len(skips))
	}
	for _, s := range skips {
		if s.Reason != SkipLoad || s.Kind != "kfunc" && s.Kind != "ksym" {
			t.Errorf("%s: skip %s/%s, want a kfunc or ksym load skip", s.Func, s.Reason, s.Kind)
		}
	}

	cases, skips, _, err := LoadFile(path, WithObject())
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 || len(cases) != 5 {
		t.Fatalf("with WithObject: %d cases, %d skips, want 5 and 0", len(cases), len(skips))
	}
	want := map[string][]string{
		"kfunc_prog":        {"bpf_rcu_read_lock", "bpf_fixture_add", "bpf_rcu_read_unlock"},
		"weak_kfunc_prog":   {"bpf_fixture_optional"},
		"shared_a":          {"bpf_fixture_add"},
		"shared_b":          {"bpf_prog_active", "bpf_fixture_add"},
		"untyped_ksym_prog": {"bpf_fixture_weak_var", "bpf_prog_active"},
	}
	for _, c := range cases {
		if !c.Object {
			t.Errorf("%s: Object is not set", c.Func)
		}
		var names []string
		for _, e := range c.Externs {
			names = append(names, e.Name)
		}
		if w := want[c.Func]; !slices.Equal(names, w) {
			t.Errorf("%s: externs %v, want %v", c.Func, names, w)
		}
		// Every site indexes the program's own externs.
		for i, in := range c.Insns {
			isRef := in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc ||
				in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoBTFID
			if isRef && (in.Imm < 0 || int(in.Imm) >= len(c.Externs)) {
				t.Errorf("%s: insn %d: extern index %d of %d", c.Func, i, in.Imm, len(c.Externs))
			}
		}
	}

	// The VM binds the externs: the strong kfuncs of kfunc_prog are not
	// default kfuncs, so it fails naming one.
	for _, c := range cases {
		if c.Func != "kfunc_prog" {
			continue
		}
		built, _ := BuildMaps(c.Maps)
		_, err := ebpf.New(c.Insns, caseOptions(c, built)...)
		if !errors.Is(err, ebpf.ErrUnknownKfunc) {
			t.Errorf("kfunc_prog: %v, want ErrUnknownKfunc", err)
		}
	}
}

func TestLoadFileObjectCORE(t *testing.T) {
	path := filepath.Join(objectFixtures, "core.bpfel.o")
	_, skips, _, err := LoadFile(path, WithObject())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range skips {
		if s.Reason != SkipLoad || s.Kind != "core" {
			t.Errorf("%s: skip %s/%s without target BTF, want a core load skip", s.Func, s.Reason, s.Kind)
		}
	}
	if len(skips) == 0 {
		t.Fatal("no CO-RE skips without target BTF")
	}

	spec, err := kernelbtf.Cached("6.12")
	if errors.Is(err, kernelbtf.ErrNotCached) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	cases, skips, _, err := LoadFile(path, WithTargetBTF(spec))
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 || len(cases) != 5 {
		t.Fatalf("with target BTF: %d cases, %d skips, want 5 and 0", len(cases), len(skips))
	}
	for _, c := range cases {
		if !c.Object || len(c.Insns) == 0 {
			t.Errorf("%s: Object %v, %d instructions", c.Func, c.Object, len(c.Insns))
		}
	}
}
