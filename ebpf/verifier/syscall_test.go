package verifier

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Helper IDs of the syscall programs.
const (
	hProbeReadKernel = 113
	hSysBpf          = 166
	hBtfFindByName   = 167
	hSysClose        = 168
	hKallsymsLookup  = 179
)

// syscallExterns are the externs of the syscall programs: those of every test
// program, then the test kfunc that takes memory and its length.
var syscallExterns = append(slices.Clone(testExterns), ebpf.Extern{Name: "bpf_kfunc_call_test_mem_len_pass1", Kind: ebpf.ExternKfunc})

// kMemLen is the index of the test kfunc in syscallExterns.
var kMemLen = int32(len(testExterns))

// syscallCase is a syscall program, the kernel it is judged for and the
// verdict wanted: empty for an accepted program, "not implemented" for one
// that is not judged, else a part of the message.
type syscallCase struct {
	name   string
	kernel string
	prog   func(a *ebpf.Assembler)
	want   string
	opts   []Option
}

func runSyscallCases(t *testing.T, cases []syscallCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{
				Instructions: build(t, tc.prog), Type: progs.TypeSyscall, GPL: true,
				Maps: testMaps(), Externs: syscallExterns,
			}
			opts := tc.opts
			if tc.kernel != "" {
				opts = append(opts, WithKernel(kernelOf(t, tc.kernel)))
			}
			_, err := Verify(p, opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil:
				t.Fatalf("accepted, want %q", tc.want)
			case tc.want == "not implemented":
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case errors.Is(err, ErrNotImplemented):
				t.Fatalf("not judged (%v), want %q", err, tc.want)
			case !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// ctxWord loads (or stores, when store is set) a word at insnOff through the
// unmodified context pointer.
func ctxWord(insnOff int16, store bool) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		if store {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.StxW(r1, r2, insnOff))
		} else {
			a.Emit(ebpf.LdxW(r2, r1, insnOff))
		}
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// ctxValue runs load, which loads R2, and reads a register that was never
// written unless the value shifted right by bits is zero.
func ctxValue(load ebpf.Instruction, bits int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(load, ebpf.Rsh64Imm(r2, bits), ebpf.JeqImm(r2, 0, 1), ebpf.Mov64Reg(r3, r9), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// ctxMoved loads a word through the context pointer moved by a constant.
func ctxMoved(by int32, insnOff int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Add64Imm(r1, by), ebpf.LdxW(r2, r1, insnOff), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// ctxVar loads a word through the context pointer moved by an unknown scalar
// that mask and or limit (or is, for mask -1, left unbounded by a shift),
// then by plus.
func ctxVar(mask, or, plus int32, insnOff int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime))
		if mask == -1 {
			a.Emit(ebpf.Mov32Reg(r0, r0), ebpf.Lsh64Imm(r0, 2))
		} else {
			a.Emit(ebpf.And64Imm(r0, mask))
		}
		if or != 0 {
			a.Emit(ebpf.Or64Imm(r0, or))
		}
		a.Emit(ebpf.Add64Reg(r6, r0))
		if plus != 0 {
			a.Emit(ebpf.Add64Imm(r6, plus))
		}
		a.Emit(ebpf.LdxW(r2, r6, insnOff), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

func TestSyscallContextDirect(t *testing.T) {
	const (
		unaligned = "invalid bpf_context access off=2 size=4"
		before71  = "5.15"
	)
	runSyscallCases(t, []syscallCase{
		{name: "read at 4 on 5.15", kernel: "5.15", prog: ctxWord(4, false)},
		{name: "read at 4 on 7.0", kernel: "7.0", prog: ctxWord(4, false)},
		{name: "read at 4 on 7.3", kernel: "7.3", prog: ctxWord(4, false)},
		{name: "write at 0 on 6.1", kernel: "6.1", prog: ctxWord(0, true)},
		{name: "write at 4 on 7.3", kernel: "7.3", prog: ctxWord(4, true)},
		{name: "unaligned read on 5.15", kernel: before71, prog: ctxWord(2, false), want: unaligned},
		{name: "unaligned read on 7.0", kernel: "7.0", prog: ctxWord(2, false), want: unaligned},
		{name: "unaligned read on 7.1", kernel: "7.1", prog: ctxWord(2, false)},
		{name: "unaligned write on 6.12", kernel: "6.12", prog: ctxWord(2, true), want: unaligned},
		{name: "unaligned write on 7.3", kernel: "7.3", prog: ctxWord(2, true)},
		{name: "unaligned read at 6 on 6.1", kernel: "6.1", prog: ctxWord(6, false), want: "invalid bpf_context access off=6 size=4"},

		{name: "read at 8 on 6.1", kernel: "6.1", prog: ctxWord(8, false)},
		{name: "read at 8 on 7.3", kernel: "7.3", prog: ctxWord(8, false)},
		{name: "read at 396 on 7.1", kernel: "7.1", prog: ctxWord(396, false)},
		{name: "read at 32764 on 7.1", kernel: "7.1", prog: ctxWord(32764, false)},
		{name: "read at 32764 on 5.15", kernel: "5.15", prog: ctxWord(32764, false)},
		{name: "negative offset on 6.1", kernel: "6.1", prog: ctxWord(-4, false), want: "invalid bpf_context access off=-4 size=4"},
		{name: "negative offset on 7.3", kernel: "7.3", prog: ctxWord(-4, false), want: "min value is outside of the allowed memory range"},
		{name: "byte is below 256 on 6.1", kernel: "6.1", prog: ctxValue(ebpf.LdxB(r2, r1, 9), 8)},
		{name: "byte is not below 128 on 6.1", kernel: "6.1", prog: ctxValue(ebpf.LdxB(r2, r1, 9), 7), want: "!read_ok"},
		{name: "half-word is below 1<<16 on 7.3", kernel: "7.3", prog: ctxValue(ebpf.LdxH(r2, r1, 1), 16)},
		{name: "double word is any number on 7.3", kernel: "7.3", prog: ctxValue(ebpf.LdxDW(r2, r1, 0), 32), want: "!read_ok"},
		{name: "sign-extended byte is any sign on 7.3", kernel: "7.3", prog: ctxValue(ebpf.LdxsB(r2, r1, 0), 32), want: "!read_ok"},
		{name: "unaligned double word on 6.12", kernel: "6.12", prog: ctxValue(ebpf.LdxDW(r2, r1, 4), 32), want: "invalid bpf_context access off=4 size=8"},
		{name: "pointer stored into the context", kernel: "5.15", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StxDW(r1, r10, 16), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "pointer loaded from the context is a number", kernel: "7.3", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -8, 0), ebpf.StxDW(r1, r10, 0), ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r0, r2, -8), ebpf.Exit())
		}, want: "invalid mem access 'scalar'"},
		{name: "read before 5.14", kernel: "5.10", prog: ctxWord(4, false), want: "not implemented"},
		{name: "read on the latest release", prog: ctxWord(4, false)},
	})
}

func TestSyscallContextMoved(t *testing.T) {
	const (
		modified = "dereference of modified ctx ptr R1 off=4 disallowed"
		variable = "variable ctx access var_off="
		beyond   = "invalid access to context, ctx_size=65535"
	)
	runSyscallCases(t, []syscallCase{
		{name: "moved by a constant on 5.15", kernel: "5.15", prog: ctxMoved(4, 0), want: modified},
		{name: "moved by a constant on 7.0", kernel: "7.0", prog: ctxMoved(4, 0), want: modified},
		{name: "moved by a constant on 7.1", kernel: "7.1", prog: ctxMoved(4, 0)},
		{name: "moved by a constant on 7.3", kernel: "7.3", prog: ctxMoved(2, 0)},
		{name: "moved to 65535 on 6.12", kernel: "6.12", prog: ctxMoved(0xffff, 0), want: "dereference of modified ctx ptr R1 off=65535"},
		{name: "moved to 65535 on 7.1", kernel: "7.1", prog: ctxMoved(0xffff, 0), want: beyond + " off=65535 size=4"},
		{name: "moved to 70000 on 7.3", kernel: "7.3", prog: ctxMoved(70000, 0), want: beyond},
		{name: "moved below zero on 7.3", kernel: "7.3", prog: ctxMoved(-4, 0), want: "min value is negative"},
		{name: "moved below zero and read inside on 7.3", kernel: "7.3", prog: ctxMoved(-4, 4), want: "min value is negative"},
		{name: "moved to 65531 on 7.3", kernel: "7.3", prog: ctxMoved(0xfffb, 0)},
		{name: "moved to 65532 on 7.3", kernel: "7.3", prog: ctxMoved(0xfffc, 0), want: "invalid access to context, ctx_size=65535 off=65532 size=4"},

		{name: "variable on 5.15", kernel: "5.15", prog: ctxVar(0xfc, 0, 0, 0), want: variable},
		{name: "variable on 7.0", kernel: "7.0", prog: ctxVar(0xfc, 0, 0, 0), want: variable},
		{name: "variable on 7.1", kernel: "7.1", prog: ctxVar(0xfc, 0, 0, 0)},
		{name: "variable on 7.3", kernel: "7.3", prog: ctxVar(0xfc, 0, 0, 0)},
		{name: "unaligned variable on 6.6", kernel: "6.6", prog: ctxVar(0xfc, 2, 0, 0), want: variable},
		{name: "unaligned variable on 7.2", kernel: "7.2", prog: ctxVar(0xfc, 2, 0, 0)},
		{name: "variable up to 396 on 7.1", kernel: "7.1", prog: ctxVar(0x18c, 0, 0, 0)},
		{name: "variable up to 400 on 7.1", kernel: "7.1", prog: ctxVar(0x190, 0, 0, 0)},
		{name: "variable to 65536 on 7.1", kernel: "7.1", prog: ctxVar(0xffff, 0, 1, 0), want: beyond + " off=65536 size=4"},
		{name: "variable to 65536 on 6.18", kernel: "6.18", prog: ctxVar(0xffff, 0, 1, 0), want: variable},
		{name: "variable to 65535 on 7.3", kernel: "7.3", prog: ctxVar(0xffff, 0, 0, 0), want: beyond + " off=65535"},
		{name: "unbounded variable on 7.1", kernel: "7.1", prog: ctxVar(-1, 0, 0, 0), want: "unbounded memory access"},
		{name: "unbounded variable on 7.0", kernel: "7.0", prog: ctxVar(-1, 0, 0, 0), want: variable},
		{name: "negative variable on 7.3", kernel: "7.3", want: "min value is negative", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 4), ebpf.Sub64Reg(r6, r0),
				ebpf.LdxW(r2, r6, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "negative variable on 7.0", kernel: "7.0", want: variable, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 4), ebpf.Sub64Reg(r6, r0),
				ebpf.LdxW(r2, r6, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
	})
}

// ctxArg calls helper id with the context moved by a constant as the memory
// argument, size bytes of it, and a zero third argument.
func ctxArg(id, by int32, size int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		if by != 0 {
			a.Emit(ebpf.Add64Imm(r1, by))
		}
		a.Emit(ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(id), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

func TestSyscallContextAsMemory(t *testing.T) {
	const mismatch = "R1 type=ctx expected="
	runSyscallCases(t, []syscallCase{
		{name: "buffer of the context on 5.15", kernel: "5.15", prog: ctxArg(hProbeReadKernel, 4, 4), want: mismatch},
		{name: "buffer of the context on 6.12", kernel: "6.12", prog: ctxArg(hProbeReadKernel, 4, 4), want: mismatch},
		{name: "buffer of the context on 7.0", kernel: "7.0", prog: ctxArg(hProbeReadKernel, 0, 4), want: mismatch},
		{name: "buffer of the context on 7.1", kernel: "7.1", prog: ctxArg(hProbeReadKernel, 4, 4)},
		{name: "unaligned buffer on 7.3", kernel: "7.3", prog: ctxArg(hProbeReadKernel, 2, 4)},
		{name: "unmoved buffer on 7.3", kernel: "7.3", prog: ctxArg(hProbeReadKernel, 0, 4)},
		{name: "empty buffer on 7.1", kernel: "7.1", prog: ctxArg(hProbeReadKernel, 0, 0)},
		{name: "empty buffer on 6.18", kernel: "6.18", prog: ctxArg(hProbeReadKernel, 0, 0), want: mismatch},
		{name: "buffer at 65535 on 7.1", kernel: "7.1", prog: ctxArg(hProbeReadKernel, 0xffff, 4), want: "invalid access to context, ctx_size=65535 off=65535"},
		{name: "buffer at 65535 on 6.12", kernel: "6.12", prog: ctxArg(hProbeReadKernel, 0xffff, 4), want: mismatch},
		{name: "buffer past offset 400 on 7.3", kernel: "7.3", prog: ctxArg(hProbeReadKernel, 4, 400)},
		{name: "variable buffer on 7.3", kernel: "7.3", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xfc), ebpf.Add64Reg(r6, r0),
				ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hProbeReadKernel),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "variable buffer on 7.0", kernel: "7.0", want: mismatch, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xfc), ebpf.Add64Reg(r6, r0),
				ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hProbeReadKernel),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
	})
}

// memLen calls bpf_kfunc_call_test_mem_len_pass1 with the context moved by by
// and a length of size.
func memLen(by, size int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		if by != 0 {
			a.Emit(ebpf.Add64Imm(r1, by))
		}
		a.Emit(ebpf.Mov32Imm(r2, size), kcall(kMemLen), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

func TestSyscallMemLenKfunc(t *testing.T) {
	const modified = "dereference of modified ctx ptr R1 off=4 disallowed"
	runSyscallCases(t, []syscallCase{
		{name: "moved on 6.1", kernel: "6.1", prog: memLen(4, 4), want: modified},
		{name: "moved on 7.0", kernel: "7.0", prog: memLen(4, 4), want: modified},
		{name: "moved on 7.1", kernel: "7.1", prog: memLen(4, 4)},
		{name: "unaligned on 7.3", kernel: "7.3", prog: memLen(2, 4)},
		{name: "empty on 6.1", kernel: "6.1", prog: memLen(0, 0)},
		{name: "empty on 7.3", kernel: "7.3", prog: memLen(0, 0)},
		{name: "unmoved on 6.1", kernel: "6.1", prog: memLen(0, 4), want: "not implemented"},
		{name: "unmoved on 7.1", kernel: "7.1", prog: memLen(0, 4)},
		{name: "at 65535 on 7.3", kernel: "7.3", prog: memLen(0xffff, 4), want: "invalid access to context, ctx_size=65535 off=65535 size=4"},
		{name: "before 6.1", kernel: "5.15", prog: memLen(0, 0), want: "not implemented"},
		{name: "variable on 7.0", kernel: "7.0", want: "variable ctx access var_off=", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xfc), ebpf.Add64Reg(r6, r0),
				ebpf.Mov64Reg(r1, r6), ebpf.Mov32Imm(r2, 4), kcall(kMemLen), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "variable on 7.1", kernel: "7.1", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xfc), ebpf.Add64Reg(r6, r0),
				ebpf.Mov64Reg(r1, r6), ebpf.Mov32Imm(r2, 4), kcall(kMemLen), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "stack memory on 6.1", kernel: "6.1", want: "not implemented", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov32Imm(r2, 4), kcall(kMemLen), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "stack memory", kernel: "7.3", want: "not implemented", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov32Imm(r2, 4), kcall(kMemLen), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
	})
}

func TestSyscallHelpers(t *testing.T) {
	sysBpf := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 22), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
			ebpf.Mov64Imm(r3, 8), ebpf.CallImm(hSysBpf), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	btfFind := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -8, 0x746375), ebpf.StDW(r10, -16, 0x6b736174), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16),
			ebpf.Mov64Imm(r2, 12), ebpf.Mov64Imm(r3, 4), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hBtfFindByName),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	sysClose := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.CallImm(hSysClose), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	sysBpfNoSize := func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r1, 22), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
			ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hSysBpf), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runSyscallCases(t, []syscallCase{
		{name: "bpf on 5.15", kernel: "5.15", prog: sysBpf},
		{name: "bpf on 7.3", kernel: "7.3", prog: sysBpf},
		{name: "bpf with an empty size", kernel: "6.6", prog: sysBpfNoSize, want: "zero-sized read"},
		{name: "find a type on 5.15", kernel: "5.15", prog: btfFind},
		{name: "find a type on 6.12", kernel: "6.12", prog: btfFind},
		{name: "close on 5.15", kernel: "5.15", prog: sysClose},
		{name: "close on 7.3", kernel: "7.3", prog: sysClose},
		{name: "helper of another type", kernel: "6.12", want: "cannot use helper", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hSkbLoadBytes), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "tail call needs a sleepable map before 7.0", kernel: "6.12", want: "Sleepable programs can only use", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "tail call with the context on 7.3", kernel: "7.3", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "tail call with a moved context on 7.3", kernel: "7.3", want: "dereference of modified ctx ptr R1 off=8 disallowed", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Add64Imm(r1, 8), ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "copy a string from user space is not judged", kernel: "7.3", want: "not implemented", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
				kcall(kCopyFromUserStr), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}},
		{name: "any return value", kernel: "7.3", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r0, -1234), ebpf.Exit())
		}},
	})
}

func TestSyscallArenaIsNotJudged(t *testing.T) {
	p := &Program{
		Instructions: build(t, func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }),
		Type:         progs.TypeSyscall, GPL: true, Maps: []MapSpec{{Name: "arena", Type: maps.TypeArena, MaxEntries: 1}},
	}
	if _, err := Verify(p); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("got %v, want ErrNotImplemented", err)
	}
}

// TestSyscallContextRuns runs syscall programs that the verifier accepts on a
// raw buffer, which is how the interpreter models the context of the type,
// and checks that none touches memory outside it. The interpreter has no
// syscall helpers, so the programs here call none.
func TestSyscallContextRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)
	}{
		{"read at 0", ctxWord(0, false)},
		{"write at 396", ctxWord(396, true)},
		{"unaligned write", ctxWord(2, true)},
		{"moved", ctxMoved(4, 8)},
		{"variable", ctxVar(0x18c, 0, 0, 0)},
		{"unaligned variable", ctxVar(0xfc, 2, 0, 4)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := build(t, tc.prog)
			p := &Program{Instructions: insns, Type: progs.TypeSyscall, GPL: true}
			res, err := Verify(p, WithKernel(kernelOf(t, "7.3")))
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if res.CtxSize == 0 {
				t.Fatal("CtxSize is zero for a program that reads its context")
			}
			vm, err := ebpf.New(insns)
			if err != nil {
				t.Fatal(err)
			}
			// The smallest buffer the kernel would run the program with.
			buf := make([]byte, res.CtxSize)
			for i := range 8 {
				for j := range buf {
					buf[j] = byte(i * j)
				}
				if _, err := vm.RunRaw(buf, nil); errors.Is(err, bpf.ErrOutOfBounds) {
					t.Fatalf("accepted program faulted: %v", err)
				} else if err != nil {
					t.Fatalf("run: %v", err)
				}
			}
		})
	}
}

func TestSyscallMemLenKfuncOtherTypes(t *testing.T) {
	p := &Program{
		Instructions: build(t, memLen(0, 0)), Type: progs.TypeSocketFilter, GPL: true, Externs: syscallExterns,
	}
	if _, err := Verify(p, WithKernel(kernelOf(t, "7.3"))); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("got %v, want ErrNotImplemented", err)
	}
}

// TestSyscallCtxSize checks that the result names the end of the furthest
// context access, the shortest buffer the program may run with.
func TestSyscallCtxSize(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kernel string
		insns  []ebpf.Instruction
		want   int
	}{
		{"no access", "6.1", []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, 0},
		{"word at 4 on 6.1", "6.1", []ebpf.Instruction{
			ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r2, r1, 4), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, 8},
		{"moved pointer on 7.3", "7.3", []ebpf.Instruction{
			ebpf.Add64Imm(r1, 12), ebpf.LdxW(r2, r1, 4), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, 20},
		{"furthest of two paths", "7.3", []ebpf.Instruction{
			ebpf.JeqImm(r1, 0, 2), ebpf.LdxW(r2, r1, 32), ebpf.JA(1), ebpf.LdxW(r2, r1, 8),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, 36},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: tc.insns, Type: progs.TypeSyscall, GPL: true}
			res, err := Verify(p, WithKernel(kernelOf(t, tc.kernel)))
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if res.CtxSize != tc.want {
				t.Errorf("CtxSize = %d, want %d", res.CtxSize, tc.want)
			}
		})
	}
}
