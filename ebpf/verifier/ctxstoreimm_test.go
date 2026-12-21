package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCtxStoreImmediate checks that the verifier and the context layouts
// agree on stores of an immediate, on every release: Linux takes none before
// 6.6, while a store of a register to the same field is older.
func TestCtxStoreImmediate(t *testing.T) {
	for _, tc := range []struct {
		typ progs.Type
		off int16
	}{
		{progs.TypeSocketFilter, 48}, {progs.TypeSchedCLS, 8}, {progs.TypeSchedACT, 8}, {progs.TypeCgroupSKB, 48},
		{progs.TypeLWTXmit, 8}, {progs.TypeSKSKB, 32}, {progs.TypeCgroupSock, 16},
	} {
		l, ok := ctx.Lookup(tc.typ, 0)
		if !ok {
			t.Fatalf("%v has no layout", tc.typ)
		}
		for _, kernel := range oracleKernels {
			v := kernelOf(t, kernel)
			verify := func(store ebpf.Instruction) error {
				_, err := Verify(&Program{
					Instructions: []ebpf.Instruction{ebpf.Mov64Imm(r2, 0), store, ebpf.Mov64Imm(r0, 1), ebpf.Exit()},
					Type:         tc.typ, GPL: true,
				}, WithKernel(v))
				return err
			}
			if err := verify(ebpf.StxW(r1, r2, tc.off)); err != nil {
				t.Errorf("%v on Linux %s: store of a register: %v", tc.typ, kernel, err)
			}
			_, layoutErr := l.AccessImm(uint32(tc.off), 4, v)
			err := verify(ebpf.StW(r1, tc.off, 1))
			if (err == nil) != (layoutErr == nil) {
				t.Errorf("%v on Linux %s: store of an immediate: verifier %v, layout %v", tc.typ, kernel, err, layoutErr)
			}
			var e *Error
			if err != nil && (!errors.As(err, &e) || e.Kind != KindContext || e.Msg != "BPF_ST stores into R1 ctx is not allowed") {
				t.Errorf("%v on Linux %s: store of an immediate: %v", tc.typ, kernel, err)
			}
		}
	}
}

// TestCtxStoreImmediateNotMeasured checks the stores that no oracle run
// covers: on the releases between 6.1 and 6.6, and in a syscall program.
func TestCtxStoreImmediateNotMeasured(t *testing.T) {
	for _, tc := range []struct {
		typ    progs.Type
		off    int16
		kernel string
		judged bool
	}{
		{progs.TypeSchedCLS, 8, "6.3", false},
		{progs.TypeSyscall, 0, "5.15", false},
		{progs.TypeSyscall, 0, "6.1", false},
		{progs.TypeSyscall, 0, "6.6", true},
	} {
		insns := []ebpf.Instruction{ebpf.StW(r1, tc.off, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
		_, err := Verify(&Program{Instructions: insns, Type: tc.typ, GPL: true}, WithKernel(kernelOf(t, tc.kernel)))
		if tc.judged && err != nil || !tc.judged && !errors.Is(err, ErrNotImplemented) {
			t.Errorf("%v on Linux %s: %v, want judged %v", tc.typ, tc.kernel, err, tc.judged)
		}
	}
}
