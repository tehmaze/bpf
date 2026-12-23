package object

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// double returns x*2 for a call ext_filter(ctx, x): the second argument is in
// r2.
var double = []ebpf.Instruction{
	ebpf.Mov64Reg(ebpf.R0, ebpf.R2),
	ebpf.Mul64Imm(ebpf.R0, 2),
	ebpf.Exit(),
}

// TestUndefinedFuncsAreNotKfuncs checks that a call to an undefined global
// function that is not a __ksym declaration is not an extern.
func TestUndefinedFuncsAreNotKfuncs(t *testing.T) {
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "funcs", endian)
		if len(c.Externs) != 0 {
			t.Errorf("externs %v, want none", c.Externs)
		}
		if f := c.BTF.Func("ext_filter"); f == nil || c.BTF.Datasec(".ksyms") != nil {
			t.Errorf("ext_filter FUNC %v, .ksyms %v", f, c.BTF.Datasec(".ksyms"))
		}
		for _, p := range c.Programs {
			if !errors.Is(p.Err, ErrUnresolvedFunc) || p.Instructions != nil || len(p.Externs) != 0 {
				t.Errorf("%s: err %v, insns %d", p.Name, p.Err, len(p.Instructions))
			}
		}
		for name, fn := range map[string]string{"calls_filter": "ext_filter", "calls_both": "ext_other"} {
			if err := c.Program(name).Err; !strings.Contains(err.Error(), `"`+fn+`"`) {
				t.Errorf("%s: %v does not name %s", name, err, fn)
			}
		}
		if err := c.Program("calls_both").Err; !strings.Contains(err.Error(), `"ext_filter"`) {
			t.Errorf("calls_both: %v does not name ext_filter", err)
		}
	})
}

func TestWithFuncs(t *testing.T) {
	// A body that reaches an instruction of its own with a pseudo call.
	internal := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R0, ebpf.R2),
		ebpf.CallRel(1),
		ebpf.Exit(),
		ebpf.Mul64Imm(ebpf.R0, 2),
		ebpf.Exit(),
	}

	eachObjectEndian(t, func(t *testing.T, endian string) {
		for _, body := range [][]ebpf.Instruction{double, internal} {
			funcs := map[string][]ebpf.Instruction{"ext_filter": body, "ext_other": {ebpf.Mov64Imm(ebpf.R0, 100), ebpf.Exit()}}
			c, err := LoadFile(objectDir+"/funcs."+endian+".o", WithFuncs(funcs))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				prog string
				subs []string
				want uint64
			}{
				{"calls_filter", []string{"ext_filter"}, 42},
				{"calls_both", []string{"ext_filter", "ext_other"}, 102},
				{"calls_filter_twice", []string{"ext_filter"}, 14},
			} {
				p := c.Program(tc.prog)
				if p.Err != nil || p.Instructions == nil {
					t.Fatalf("%s: err %v", tc.prog, p.Err)
				}
				if !slices.Equal(p.Subprograms, tc.subs) {
					t.Errorf("%s: subprograms %v, want %v", tc.prog, p.Subprograms, tc.subs)
				}
				checkSuppliedFuncInfo(t, c, p, tc.subs)
				vm, err := c.NewVM(tc.prog)
				if err != nil {
					t.Fatalf("%s: %v", tc.prog, err)
				}
				got, err := vm.Run(make([]byte, 64))
				if err != nil || got != tc.want {
					t.Errorf("%s: returned %d, %v; want %d", tc.prog, got, err, tc.want)
				}
			}
		}
	})
}

// checkSuppliedFuncInfo checks that p has the record of its own function and
// then one for each supplied body, in subs order and ascending, each naming
// the static FUNC of the body's name, and that the raw BTF keeps the
// object's extern linkage.
func checkSuppliedFuncInfo(t *testing.T, c *Collection, p *Program, subs []string) {
	t.Helper()
	if len(p.FuncInfo) != 1+len(subs) {
		t.Fatalf("%s: %d FuncInfo, want %d", p.Name, len(p.FuncInfo), 1+len(subs))
	}
	if p.FuncInfo[0].InsnOff != 0 {
		t.Errorf("%s: first record at %d", p.Name, p.FuncInfo[0].InsnOff)
	}
	raw, err := btf.Parse(c.BTF.Raw())
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range subs {
		fi := p.FuncInfo[i+1]
		if fi.InsnOff <= p.FuncInfo[i].InsnOff || int(fi.InsnOff) >= len(p.Instructions) {
			t.Errorf("%s: record %d at %d is out of order", p.Name, i+1, fi.InsnOff)
		}
		ft := c.BTF.Type(fi.TypeID)
		if ft == nil || ft.Kind != btf.KindFunc || ft.Name != name || ft.Linkage != btf.LinkageStatic {
			t.Errorf("%s: record %d names %v, want static FUNC %s", p.Name, i+1, ft, name)
		}
		if rt := raw.Type(fi.TypeID); rt == nil || rt.Linkage != btf.LinkageExtern {
			t.Errorf("%s: raw BTF has %v for %s, want the extern declaration", p.Name, rt, name)
		}
	}
}

// TestWithFuncsMissing checks that a supplied set that lacks a function fails
// only the programs that call it, naming it.
func TestWithFuncsMissing(t *testing.T) {
	c, err := LoadFile(objectDir+"/funcs.bpfel.o", WithFuncs(map[string][]ebpf.Instruction{"ext_filter": double}))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Program("calls_filter"); p.Err != nil {
		t.Errorf("calls_filter: %v", p.Err)
	}
	p := c.Program("calls_both")
	if !errors.Is(p.Err, ErrUnresolvedFunc) || !strings.Contains(p.Err.Error(), "ext_other") || strings.Contains(p.Err.Error(), "ext_filter") || p.Instructions != nil {
		t.Errorf("calls_both: err %v, insns %d", p.Err, len(p.Instructions))
	}
}

// TestWithFuncsCopies checks that the caller's slices are not shared.
func TestWithFuncsCopies(t *testing.T) {
	body := slices.Clone(double)
	c, err := LoadFile(objectDir+"/funcs.bpfel.o", WithFuncs(map[string][]ebpf.Instruction{"ext_filter": body}))
	if err != nil {
		t.Fatal(err)
	}
	body[1] = ebpf.Mul64Imm(ebpf.R0, 3)
	vm, err := c.NewVM("calls_filter")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vm.Run(make([]byte, 64)); err != nil || got != 42 {
		t.Errorf("returned %d, %v; want 42", got, err)
	}
}
