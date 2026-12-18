//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// tinyBTF builds a BTF blob by hand: int (type 1), the prototype
// "int (void)" (type 2), the function "main" (type 3) and the static
// function "sub" (type 4).
func tinyBTF() []byte {
	le := binary.LittleEndian
	strs := []byte("\x00int\x00main\x00sub\x00")
	var types []byte
	u32 := func(v ...uint32) {
		for _, x := range v {
			types = le.AppendUint32(types, x)
		}
	}
	u32(1, 1<<24, 4, 0x01000020) // INT "int", 4 bytes, signed, 32 bits
	u32(0, 13<<24, 1)            // FUNC_PROTO returning type 1
	u32(5, 12<<24|1, 2)          // FUNC "main", global
	u32(10, 12<<24, 2)           // FUNC "sub", static
	hdr := le.AppendUint16(nil, 0xeb9f)
	hdr = append(hdr, 1, 0) // version, flags
	for _, v := range []uint32{24, 0, uint32(len(types)), uint32(len(types)), uint32(len(strs))} {
		hdr = le.AppendUint32(hdr, v)
	}
	return append(append(hdr, types...), strs...)
}

// ldAbsInSubprog is a program with LD_ABS in a static subprogram, which the
// kernel refuses unless the program has BTF.
func ldAbsInSubprog() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.CallRel(1),
		ebpf.Exit(),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1), // slot 2: sub
		ebpf.LdAbsB(0),
		ebpf.Exit(),
	}
}

func TestLoadProgramBTF(t *testing.T) {
	needEBPF(t)
	spec := loadcheck.ProgramSpec{Type: loadcheck.ProgSchedCLS, Instructions: ldAbsInSubprog()}
	plain, err := loadcheck.LoadEBPF(spec)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Loaded {
		t.Skip("this kernel accepts LD_ABS in a subprogram without BTF")
	}
	if !strings.Contains(plain.Log, "without BTF") {
		t.Skipf("the kernel refuses the control for another reason:\n%s", plain.Log)
	}
	if plain.BTF != "" {
		t.Errorf("Result.BTF = %q without BTF", plain.BTF)
	}

	spec.BTF = tinyBTF()
	spec.FuncInfo = []loadcheck.FuncInfo{{InsnOff: 0, TypeID: 3}, {InsnOff: 2, TypeID: 4}}
	res, err := loadcheck.LoadEBPF(spec)
	if err != nil {
		t.Fatal(err)
	}
	if res.BTF == loadcheck.BTFDropped {
		t.Skipf("the kernel refuses the BTF here (%v), and the program was judged without it", res.BTFErrno)
	}
	if res.BTF != loadcheck.BTFUsed || !res.Loaded {
		t.Errorf("BTF %q, loaded %v\n%s", res.BTF, res.Loaded, res.Log)
	}
}

// A blob that is not BTF is dropped, and the program judged without it.
func TestLoadProgramBTFDropped(t *testing.T) {
	needEBPF(t)
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSocketFilter, BTF: []byte("not btf at all, not at all"),
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Loaded || res.BTF != loadcheck.BTFDropped || res.BTFErrno == 0 {
		t.Errorf("loaded %v, BTF %q (%v)", res.Loaded, res.BTF, res.BTFErrno)
	}
}

// Func info that the kernel refuses (a type that is no function) either
// fails the load or drops the BTF; the verdict must not turn into an error.
func TestLoadProgramBadFuncInfo(t *testing.T) {
	needEBPF(t)
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSchedCLS, BTF: tinyBTF(),
		FuncInfo:     []loadcheck.FuncInfo{{InsnOff: 0, TypeID: 1}},
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.BTF == loadcheck.BTFUsed && res.Loaded {
		t.Error("a func_info that names an int type was accepted")
	}
}

func TestTestRunWithCtx(t *testing.T) {
	needEBPF(t)
	// r0 = skb->data_end - skb->data, the length of the linear area, which
	// a context can shorten (Linux 7.x).
	prog, res, err := loadcheck.LoadProgram(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSchedCLS,
		Instructions: []ebpf.Instruction{
			ebpf.LdxW(ebpf.R2, ebpf.R1, 76), ebpf.LdxW(ebpf.R0, ebpf.R1, 80),
			ebpf.Sub64Reg(ebpf.R0, ebpf.R2), ebpf.Exit(),
		},
	})
	if err != nil || !res.Loaded {
		t.Fatalf("loaded %v: %v\n%s", res.Loaded, err, res.Log)
	}
	defer func() { _ = prog.Close() }()
	ctx := make([]byte, 192)
	binary.NativeEndian.PutUint32(ctx[80:], 14)
	got, err := prog.TestRunWith(loadcheck.TestRunOptions{
		Data: make([]byte, 64), DataOutSize: 256, Ctx: ctx, Repeat: 1,
	})
	skipUnlessTestRun(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if got != 64 && got != 14 {
		t.Errorf("linear length = %d, want 14 (or 64 on a kernel that ignores data_end)", got)
	}
	if got == 64 {
		t.Skip("this kernel ignores data_end of the context (before Linux 7.x)")
	}
}
