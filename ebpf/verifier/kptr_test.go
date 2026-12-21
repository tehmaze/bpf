package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// kptrMap is an array whose 32-byte value has kptr fields at 8 and 24.
func kptrMap() MapSpec {
	return MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 32, MaxEntries: 1, Kptrs: []uint32{8, 24}}
}

// TestKptrFieldAccess checks that an access to the value of a map that may
// touch a kptr field is not judged, as no cell shows what the releases say,
// and that one that stays clear of the fields is.
func TestKptrFieldAccess(t *testing.T) {
	// value runs body on the value pointer in R6, behind the lookup.
	value := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Reg(r6, r0))
			a.Emit(body...)
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	for _, tc := range []struct {
		name  string
		prog  func(a *ebpf.Assembler)
		judge bool
	}{
		{"load of the field", value(ebpf.LdxDW(r1, r6, 8)), false},
		{"store over the field", value(ebpf.StDW(r6, 8, 1)), false},
		{"store over the last field", value(ebpf.StDW(r6, 24, 1)), false},
		{"half word over the field", value(ebpf.StW(r6, 12, 1)), false},
		{"word before the field", value(ebpf.StW(r6, 4, 1)), true},
		{"word after the field", value(ebpf.StW(r6, 16, 1)), true},
		{"load between the fields", value(ebpf.LdxDW(r1, r6, 16)), true},
		{"atomic add on the field", value(ebpf.Mov64Imm(r1, 1), ebpf.AtomicAdd64(r6, r1, 8)), false},
		{"variable offset that may reach the field", value(ebpf.LdxW(r2, r6, 0), ebpf.JgtImm(r2, 8, 3),
			ebpf.Add64Reg(r6, r2), ebpf.LdxB(r1, r6, 0)), false},
		{"variable offset clear of the fields", value(ebpf.LdxW(r2, r6, 0), ebpf.JgtImm(r2, 3, 3),
			ebpf.Add64Reg(r6, r2), ebpf.LdxB(r1, r6, 16)), true},
		{"helper memory over the field", func(a *ebpf.Assembler) {
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.Add64Imm(r1, 4), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Reg(r3, r10),
				ebpf.Add64Imm(r3, -16), ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.CallImm(hProbeReadKernel))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeSocketFilter, GPL: true, Maps: []MapSpec{kptrMap()}}
			_, err := Verify(p, k73)
			if tc.judge {
				var ve *Error
				if err != nil && !errors.As(err, &ve) || errors.Is(err, ErrNotImplemented) {
					t.Fatalf("want a verdict, got %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNotImplemented) {
				t.Fatalf("want not implemented, got %v", err)
			}
		})
	}
}
