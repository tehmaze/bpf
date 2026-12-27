//go:build linux

package loadcheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// TestOracleFuncLinkage calls a function whose func_info record names a FUNC
// of each linkage. No kernel takes a BTF with an extern function, nor func_info
// that leaves a function out: the loader has to change either, and the verdict
// depends on whether it makes the function static or global.
func TestOracleFuncLinkage(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	type body struct {
		name string

		// caller sets up the arguments, fn is the function up to its EXIT.
		caller, fn []ebpf.Instruction
	}
	bodies := []body{
		{"returns zero", []ebpf.Instruction{ebpf.Mov64Imm(cR1, 0)}, []ebpf.Instruction{ebpf.Mov64Imm(cR0, 0)}},
		{"returns its argument", []ebpf.Instruction{ebpf.Mov64Imm(cR1, 1)}, []ebpf.Instruction{ebpf.Mov64Reg(cR0, cR1)}},
		{"reads an argument that is not set", []ebpf.Instruction{ebpf.CallImm(ebpf.HelperKtimeGetNS)}, []ebpf.Instruction{ebpf.Mov64Reg(cR0, cR1)}},
		{"reads the caller's stack", []ebpf.Instruction{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR1, cR10), ebpf.Add64Imm(cR1, -8)},
			[]ebpf.Instruction{ebpf.LdxDW(cR0, cR1, 0)}},
		{"reads the context", []ebpf.Instruction{ebpf.Mov64Reg(cR1, cR6)}, []ebpf.Instruction{ebpf.LdxW(cR0, cR1, 0)}},
		{"reads through a number", []ebpf.Instruction{ebpf.Mov64Imm(cR1, 0)}, []ebpf.Instruction{ebpf.LdxDW(cR0, cR1, 0)}},
		{"sets no result", []ebpf.Instruction{ebpf.Mov64Imm(cR1, 0)}, nil},
		{"returns a pointer", []ebpf.Instruction{ebpf.Mov64Imm(cR1, 0)}, []ebpf.Instruction{ebpf.Mov64Reg(cR0, cR10)}},
	}
	for _, link := range []struct {
		name    string
		linkage uint32

		// records is the number of func_info records of the two functions.
		records int
	}{
		{"static", btf.LinkageStatic, 2},
		{"global", btf.LinkageGlobal, 2},
		{"extern", btf.LinkageExtern, 2},
		{"static without a record", btf.LinkageStatic, 1},
	} {
		for _, pointer := range []bool{false, true} {
			for _, b := range bodies {
				blob := btfBase()
				param, pname := uint32(1), "int"
				if pointer {
					param, pname = blob.add("", kernel.BTFPtr, false, 0, 0), "void *"
				}
				mainProto := blob.add("", kernel.BTFFuncProto, false, 0, 1)
				proto := blob.add("", kernel.BTFFuncProto, false, 1, 1, blob.name("p"), param)
				mainID := blob.add("main", kernel.BTFFunc, false, 0, mainProto)
				fnID := blob.add("fn", kernel.BTFFunc, false, link.linkage, proto)

				insns := []ebpf.Instruction{ebpf.Mov64Reg(cR6, cR1)}
				insns = append(insns, b.caller...)
				insns = append(insns, ebpf.CallRel(2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
				start := len(insns)
				insns = append(append(insns, b.fn...), ebpf.Exit())

				records := []FuncInfo{{TypeID: mainID}, {InsnOff: uint32(start), TypeID: fnID}}[:link.records] //nolint:gosec // a handful of instructions
				spec := ProgramSpec{Type: progs.TypeSchedCLS, License: "GPL", Instructions: insns, BTF: blob.bytes(), FuncInfo: records}
				p, res, err := LoadProgram(spec, WithLogLevel(1))
				if err != nil {
					t.Fatal(err)
				}
				if p != nil {
					_ = p.Close()
				}
				// LoadProgram tries again without a BTF or func_info that the
				// kernel refuses, which says nothing about this program.
				taken := res.BTF == BTFUsed && !strings.Contains(res.Log, "func_info")
				want := link.linkage != btf.LinkageExtern && link.records == 2
				if since56 := k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 6}); !since56 && link.linkage == btf.LinkageGlobal {
					want = false
				}
				if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 0}) {
					want = false // no func_info
				}
				if taken != want {
					t.Errorf("%s, %s, %s: the kernel takes the BTF and func_info=%v, want %v (%v)", link.name, pname, b.name, taken, want, res.BTFErrno)
				}
				accepts, why := p != nil, ""
				if !accepts {
					why = res.Errno.Error() + " " + tailLog(res.Log, 2)
				}
				parsed, err := btf.Parse(blob.bytes())
				if err != nil {
					t.Fatal(err)
				}
				vp := &verifier.Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, BTF: parsed}
				for _, r := range records {
					vp.FuncInfo = append(vp.FuncInfo, btf.FuncInfo{InsnOff: r.InsnOff, TypeID: r.TypeID})
				}
				_, err = verifier.Verify(vp, verifier.WithKernel(k))
				verdict := "agreed"
				switch {
				case errors.Is(err, verifier.ErrNotImplemented):
					verdict = "not judged"
				case !taken && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 6}):
					// Every function is static there.
					verdict = "no BTF"
				case !taken:
					verdict = "DISAGREE"
					t.Errorf("%s, %s, %s: the kernel refuses the BTF or func_info, the verifier says %v", link.name, pname, b.name, errOrOK(err))
				case (err == nil) != accepts:
					verdict = "DISAGREE"
					t.Errorf("%s, %s, %s: the kernel accepts=%v, the verifier says %v; %s", link.name, pname, b.name, accepts, errOrOK(err), why)
				}
				t.Logf("CILH linkage %s [%s; %s; %s] accepts=%v, %s: verifier: %v; %s", rel, link.name, pname, b.name, accepts, verdict, errOrOK(err), why)
			}
		}
	}
}
