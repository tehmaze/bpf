package object

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// wantExtern is an extern of externs.c, in order of first reference.
type wantExtern struct {
	name  string
	kind  ExternKind
	typed bool
	weak  bool
}

// externFixtures are the objects with externs, with the externs they declare
// in order of first reference and the externs of each program.
var externFixtures = []struct {
	name     string
	externs  []wantExtern
	programs map[string][]string
}{
	{"externs", []wantExtern{
		{"bpf_rcu_read_lock", ExternKfunc, false, false},
		{"bpf_fixture_add", ExternKfunc, false, false},
		{"bpf_rcu_read_unlock", ExternKfunc, false, false},
		{"bpf_fixture_optional", ExternKfunc, false, true},
		{"bpf_prog_active", ExternKsym, false, false},
		{"bpf_fixture_weak_var", ExternKsym, false, true},
	}, map[string][]string{
		"kfunc_prog":        {"bpf_rcu_read_lock", "bpf_fixture_add", "bpf_rcu_read_unlock"},
		"weak_kfunc_prog":   {"bpf_fixture_optional"},
		"shared_a":          {"bpf_fixture_add"},
		"shared_b":          {"bpf_fixture_add", "bpf_prog_active"},
		"untyped_ksym_prog": {"bpf_prog_active", "bpf_fixture_weak_var"},
	}},
	{"externs_typed", []wantExtern{
		{"runqueues", ExternKsym, true, false},
		{"weak_runqueues", ExternKsym, true, true},
	}, map[string][]string{
		"typed_ksym_prog":      {"runqueues"},
		"weak_typed_ksym_prog": {"weak_runqueues"},
	}},
}

// slotsOfText counts the slots of the instructions of an objdump listing.
func slotsOfText(text []string) int {
	n := 0
	for _, s := range text {
		n++
		if strings.HasSuffix(s, " ll") {
			n++
		}
	}
	return n
}

// TestExterns checks the externs of externs.c: names, kinds, BTF types,
// weakness, the sites against the relocations that llvm-objdump prints, and
// the encoding of every site.
func TestExterns(t *testing.T) {
	for _, fx := range externFixtures {
		t.Run(fx.name, func(t *testing.T) {
			eachObjectEndian(t, func(t *testing.T, endian string) {
				checkExterns(t, fx.name, endian, fx.externs, fx.programs)
			})
		})
	}
}

func checkExterns(t *testing.T, name, endian string, externsC []wantExtern, wantProg map[string][]string) {
	{
		c := loadObject(t, name, endian)
		if len(c.Externs) != len(externsC) {
			t.Fatalf("%d externs, want %d", len(c.Externs), len(externsC))
		}
		for i, w := range externsC {
			x := c.Externs[i]
			if x.Name != w.name || x.Kind != w.kind || x.Weak != w.weak {
				t.Errorf("extern %d = %s %v weak=%v, want %s %v weak=%v", i, x.Name, x.Kind, x.Weak, w.name, w.kind, w.weak)
			}
			switch {
			case w.kind == ExternKfunc:
				f := c.BTF.Func(w.name)
				if f == nil || f.Linkage != btf.LinkageExtern || x.Type != f.ID {
					t.Errorf("%s: type %d, want the extern FUNC %+v", w.name, x.Type, f)
				}
			case w.typed:
				ts := c.BTF.TypesByName(w.name, btf.KindVar)
				if len(ts) != 1 || x.Type == 0 || x.Type != ts[0].Ref || c.BTF.Strip(x.Type).Kind != btf.KindStruct {
					t.Errorf("%s: type %d, want the struct of the VAR", w.name, x.Type)
				}
			default:
				if x.Type != 0 {
					t.Errorf("%s: untyped ksym has type %d", w.name, x.Type)
				}
			}
		}

		// The programs' externs, each program with no error.

		funcs := map[string]bool{"add_via_kfunc": true}
		for _, p := range c.Programs {
			funcs[p.Name] = true
		}
		od := readObjdump(t, readObjectGolden(t, name, endian, "objdump"), funcs)
		sites := map[string][]ExternSite{}
		for _, p := range c.Programs {
			if p.Err != nil || p.Instructions == nil {
				t.Errorf("%s: err %v", p.Name, p.Err)
				continue
			}
			var names []string
			for _, xi := range p.Externs {
				names = append(names, c.Externs[xi].Name)
			}
			slices.Sort(names)
			want := slices.Clone(wantProg[p.Name])
			slices.Sort(want)
			if !slices.Equal(names, want) || !slices.IsSorted(p.Externs) {
				t.Errorf("%s: externs %v (%v), want %v", p.Name, names, p.Externs, want)
			}

			// Expected sites: the program's own relocations, then those of
			// each subprogram at the slot where its copy starts.
			type place struct {
				fn   string
				base int
			}
			places := []place{{p.Name, 0}}
			base := slotsOf(p.Raw)
			for _, s := range p.Subprograms {
				places = append(places, place{s, base})
				base += slotsOfText(od[s].text)
			}
			if base != slotsOf(p.Instructions) {
				t.Errorf("%s: %d slots, subprograms end at %d", p.Name, slotsOf(p.Instructions), base)
			}
			for _, pl := range places {
				f := od[pl.fn]
				for k := range f.text {
					r, ok := f.relocs[k]
					if !ok || c.externNamed(r[1]) < 0 {
						continue
					}
					slot := pl.base + slotsOfText(f.text[:k])
					sites[r[1]] = append(sites[r[1]], ExternSite{Program: p.Name, Insn: slot})
					at := slotIndex(p.Instructions, slot)
					if at < 0 {
						t.Errorf("%s: no instruction at slot %d", p.Name, slot)
						continue
					}
					checkEncoding(t, c, p, at, r[1])
				}
			}
		}
		for _, x := range c.Externs {
			if !slices.Equal(x.Sites, sites[x.Name]) {
				t.Errorf("%s: sites %v, want %v", x.Name, x.Sites, sites[x.Name])
			}
		}
		// A subprogram's site appears once for each program it is linked into.
		if name == "externs" {
			var inShared int
			for _, s := range c.Externs[1].Sites {
				if s.Program == "shared_a" || s.Program == "shared_b" {
					inShared++
				}
			}
			if inShared != 2 {
				t.Errorf("bpf_fixture_add: %d sites in shared_a and shared_b, want 2", inShared)
			}
		}
	}
}

// externNamed returns the index of the extern called name, or -1.
func (c *Collection) externNamed(name string) int {
	for i, x := range c.Externs {
		if x.Name == name {
			return i
		}
	}
	return -1
}

func checkEncoding(t *testing.T, c *Collection, p *Program, at int, name string) {
	t.Helper()
	ins := p.Instructions[at]
	xi := c.externNamed(name)
	x := c.Externs[xi]
	if int(ins.Imm) != xi {
		t.Errorf("%s: %s at %d has Imm %d, want %d", p.Name, name, at, ins.Imm, xi)
	}
	switch {
	case x.Kind == ExternKfunc:
		if ins.Op != ebpf.OpCall || ins.Src != ebpf.CallKfunc {
			t.Errorf("%s: %s is %v, want a kfunc call", p.Name, name, ins)
		}
	case x.Type != 0:
		if ins.Op != ebpf.OpLdImm64 || ins.Src != ebpf.PseudoBTFID || ins.Imm64 != uint64(xi) {
			t.Errorf("%s: %s is %v, want a BTF ID load", p.Name, name, ins)
		}
	default:
		if ins.Op != ebpf.OpLdImm64 || ins.Src != 0 || ins.Imm64 != uint64(xi) {
			t.Errorf("%s: %s is %v, want an untyped load", p.Name, name, ins)
		}
	}
}

// TestExternsUnbound checks that a program with externs does not run until
// they can be bound, and that the error names them.
func TestExternsUnbound(t *testing.T) {
	c := loadObject(t, "externs", "bpfel")
	_, err := c.NewVM("shared_b")
	if !errors.Is(err, ErrUnboundExtern) || !strings.Contains(err.Error(), "kfunc bpf_fixture_add") || !strings.Contains(err.Error(), "ksym bpf_prog_active") {
		t.Errorf("err = %v", err)
	}
}

// readObjectGolden reads a golden of the fixtures in testdata/object.
func readObjectGolden(t testing.TB, name, endian, kind string) []string {
	t.Helper()
	b, err := os.ReadFile(objectDir + "/" + name + "." + endian + "." + kind + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}
