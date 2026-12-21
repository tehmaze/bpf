package ebpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

func kcall(idx int32) Instruction { return Instruction{Op: OpCall, Src: CallKfunc, Imm: idx} }

func ksymLd(dst Register, idx int32) Instruction {
	return Instruction{Op: OpLdImm64, Dst: dst, Src: PseudoBTFID, Imm: idx, Imm64: uint64(uint32(idx))}
}

// runEnv runs a program on an XDP context with env.
func runEnv(t testing.TB, insns []Instruction, env *ctx.Env, opts ...Option) (uint64, error) {
	t.Helper()
	vm, err := New(insns, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return vm.RunContext(ctx.NewXDP(make([]byte, 64)), env)
}

// putStack stores s, with a NUL, at fp+off.
func putStack(off int16, s string) []Instruction {
	var out []Instruction
	for i := 0; i < len(s); i++ {
		out = append(out, st(SizeB, R10, off+int16(i), int32(s[i])))
	}
	return append(out, st(SizeB, R10, off+int16(len(s)), 0))
}

// stackArg points reg at fp+off.
func stackArg(reg Register, off int32) []Instruction {
	return []Instruction{movX(reg, R10), Add64Imm(reg, off)}
}

func TestExternResolution(t *testing.T) {
	kf := NewKfuncSet()
	kf.Register("bpf_seven", func(*Call) (uint64, error) { return 7, nil })
	callProg := prog(kcall(0), exit())
	ksymProg := prog(ksymLd(R0, 0), exit())
	two := []Extern{{Name: "bpf_seven", Kind: ExternKfunc}, {Name: "sym", Kind: ExternKsym}}
	tests := []struct {
		name    string
		insns   []Instruction
		externs []Extern
		ksyms   map[string]uint64
		newErr  error // error of New
		runErr  error // error of the run
		want    uint64
	}{
		{name: "kfunc", insns: callProg, externs: two, want: 7},
		{name: "kfunc strong missing", insns: callProg, externs: []Extern{{Name: "nope", Kind: ExternKfunc}}, newErr: ErrUnknownKfunc},
		{name: "kfunc missing is an unknown helper", insns: callProg, externs: []Extern{{Name: "nope", Kind: ExternKfunc}}, newErr: bpf.ErrUnknownHelper},
		{name: "kfunc weak missing", insns: callProg, externs: []Extern{{Name: "nope", Kind: ExternKfunc, Weak: true}}, runErr: ErrUnknownKfunc},
		{name: "kfunc weak present", insns: callProg, externs: []Extern{{Name: "bpf_seven", Kind: ExternKfunc, Weak: true}}, want: 7},
		{name: "kfunc wrong kind", insns: prog(kcall(1), exit()), externs: two, newErr: bpf.ErrInvalidProgram},
		{name: "kfunc index out of range", insns: prog(kcall(2), exit()), externs: two, newErr: bpf.ErrInvalidProgram},
		{name: "kfunc negative index", insns: prog(kcall(-1), exit()), externs: two, newErr: bpf.ErrInvalidProgram},
		{name: "kfunc without externs", insns: callProg, newErr: bpf.ErrInvalidInstruction},
		{name: "kfunc with offset", insns: prog(Instruction{Op: OpCall, Src: CallKfunc, Off: 1}, exit()), externs: two, newErr: bpf.ErrInvalidInstruction},
		{name: "ksym", insns: ksymProg, externs: []Extern{{Name: "sym", Kind: ExternKsym}}, ksyms: map[string]uint64{"sym": 0xdead_beef_00}, want: 0xdead_beef_00},
		{name: "ksym strong unresolved", insns: ksymProg, externs: []Extern{{Name: "sym", Kind: ExternKsym}}, newErr: ErrUnresolvedKsym},
		{name: "ksym weak unresolved", insns: ksymProg, externs: []Extern{{Name: "sym", Kind: ExternKsym, Weak: true}}, want: 0},
		{name: "ksym wrong kind", insns: ksymProg, externs: []Extern{{Name: "bpf_seven", Kind: ExternKfunc}}, newErr: bpf.ErrInvalidProgram},
		{name: "ksym index out of range", insns: prog(ksymLd(R0, 3), exit()), externs: two, newErr: bpf.ErrInvalidProgram},
		{name: "ksym without externs", insns: ksymProg, newErr: bpf.ErrInvalidInstruction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := []Option{WithKfuncs(kf), WithKsyms(tt.ksyms)}
			if tt.externs != nil {
				opts = append(opts, WithExterns(tt.externs))
			}
			vm, err := New(tt.insns, opts...)
			if tt.newErr != nil {
				if !errors.Is(err, tt.newErr) {
					t.Fatalf("New error = %v, want %v", err, tt.newErr)
				}
				if verr := Validate(tt.insns, opts...); !errors.Is(verr, tt.newErr) {
					t.Fatalf("Verify error = %v, want %v", verr, tt.newErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			got, err := vm.Run(nil)
			if tt.runErr != nil {
				if !errors.Is(err, tt.runErr) {
					t.Fatalf("run error = %v, want %v", err, tt.runErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("run = %#x, %v, want %#x", got, err, tt.want)
			}
		})
	}
}

func TestKfuncGatedByKernel(t *testing.T) {
	insns := prog(movK(R0, 0), kcall(0), exit())
	ex := WithExterns([]Extern{{Name: "bpf_strnstr", Kind: ExternKfunc}})
	_, err := New(insns, ex, WithKernel(bpf.KernelVersion{Major: 5, Minor: 4}))
	if !errors.Is(err, ErrUnsupportedByKernel) {
		t.Fatalf("5.4: %v, want ErrUnsupportedByKernel", err)
	}
	if _, err := New(insns, ex, WithKernel(bpf.KernelVersion{Major: 6, Minor: 12})); err != nil {
		t.Fatalf("6.12: %v", err)
	}
}

func TestDefaultKfuncsHavePrototypes(t *testing.T) {
	for _, name := range []string{
		"bpf_strnstr", "bpf_strncasestr", "bpf_copy_from_user_str",
		"bpf_iter_num_new", "bpf_iter_num_next", "bpf_iter_num_destroy",
		"bpf_iter_task_vma_new", "bpf_iter_task_vma_next", "bpf_iter_task_vma_destroy",
	} {
		if !DefaultKfuncs().Has(name) {
			t.Errorf("%s is not in DefaultKfuncs", name)
		}
		if p, ok := KfuncPrototype(name); !ok || p.Name != name {
			t.Errorf("%s has no prototype", name)
		}
	}
	if p, _ := KfuncPrototype("bpf_iter_num_next"); p.Flags&KfuncRetNull == 0 {
		t.Error("bpf_iter_num_next is not marked KfuncRetNull")
	}
	if _, ok := KfuncPrototype("bpf_nonexistent"); ok {
		t.Error("prototype for an unknown kfunc")
	}
}

func TestKfuncStrSearch(t *testing.T) {
	tests := []struct {
		name, kfunc, hay, needle string
		size                     int32
		want                     int64
	}{
		{"found", "bpf_strnstr", "hello world", "wor", 32, 6},
		{"at start", "bpf_strnstr", "hello", "he", 32, 0},
		{"empty needle", "bpf_strnstr", "hello", "", 32, 0},
		{"missing", "bpf_strnstr", "hello world", "xyz", 32, -2},
		{"case matters", "bpf_strnstr", "Hello", "hello", 32, -2},
		{"size cuts the haystack", "bpf_strnstr", "hello world", "wor", 8, -2},
		{"size just fits", "bpf_strnstr", "hello world", "wor", 9, 6},
		{"nul ends the haystack", "bpf_strnstr", "abc", "c", 32, 2},
		{"casefold", "bpf_strncasestr", "Hello World", "wORld", 32, 6},
		{"casefold missing", "bpf_strncasestr", "Hello", "xyz", 32, -2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insns := prog(putStack(-64, tt.hay), putStack(-32, tt.needle), stackArg(R1, -64), stackArg(R2, -32), movK(R3, tt.size), kcall(0), exit())
			got, err := runEnv(t, insns, nil, WithExterns([]Extern{{Name: tt.kfunc, Kind: ExternKfunc}}))
			if err != nil || int64(got) != tt.want {
				t.Fatalf("got %d, %v, want %d", int64(got), err, tt.want)
			}
		})
	}
}

func TestKfuncStrSearchFault(t *testing.T) {
	insns := prog(movK(R1, 0), stackArg(R2, -32), movK(R3, 8), kcall(0), exit())
	got, err := runEnv(t, insns, nil, WithExterns([]Extern{{Name: "bpf_strnstr", Kind: ExternKfunc}}))
	if err != nil || int64(got) != -14 {
		t.Fatalf("got %d, %v, want -EFAULT", int64(got), err)
	}
}

// iterSum runs a loop over bpf_iter_num with the given bounds and returns the
// sum of the values, or the error of bpf_iter_num_new.
func iterSum(t *testing.T, start, end int32) int64 {
	t.Helper()
	insns := prog(
		movK(R6, 0),
		stackArg(R1, -8),
		movK(R2, start),
		movK(R3, end),
		kcall(0),
		jmpK(JumpNE, R0, 0, 11), // to exit with the error
		// loop:
		stackArg(R1, -8),
		kcall(1),
		jmpK(JumpEQ, R0, 0, 3),
		ldxsx(SizeW, R1, R0, 0),
		alu64X(ALUAdd, R6, R1),
		ja(-7),
		// done:
		stackArg(R1, -8),
		kcall(2),
		movX(R0, R6),
		exit(),
	)
	ex := []Extern{
		{Name: "bpf_iter_num_new", Kind: ExternKfunc},
		{Name: "bpf_iter_num_next", Kind: ExternKfunc},
		{Name: "bpf_iter_num_destroy", Kind: ExternKfunc},
	}
	got, err := runEnv(t, insns, nil, WithExterns(ex), WithInstructionLimit(0))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return int64(got)
}

func TestKfuncIterNum(t *testing.T) {
	tests := []struct {
		name       string
		start, end int32
		want       int64
	}{
		{"range", 2, 6, 14},
		{"empty", 5, 5, 0},
		{"single", 7, 8, 7},
		{"negative", -3, 2, -5},
		{"start above end", 6, 2, -22},
		{"longest range", 0, 1 << 23, 0},
		{"range too long", 0, 1<<23 + 1, -7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.want
			if tt.name == "longest range" {
				want = int64(1<<23) * (1<<23 - 1) / 2
			}
			if got := iterSum(t, tt.start, tt.end); got != want {
				t.Fatalf("sum = %d, want %d", got, want)
			}
		})
	}
}

func TestKfuncIterTaskVMA(t *testing.T) {
	insns := prog(
		stackArg(R1, -8), movK(R2, 0), movK(R3, 0), kcall(0), movX(R6, R0),
		stackArg(R1, -8), kcall(1), alu64X(ALUAdd, R6, R0),
		stackArg(R1, -8), kcall(2),
		movX(R0, R6), exit(),
	)
	ex := []Extern{
		{Name: "bpf_iter_task_vma_new", Kind: ExternKfunc, Weak: true},
		{Name: "bpf_iter_task_vma_next", Kind: ExternKfunc, Weak: true},
		{Name: "bpf_iter_task_vma_destroy", Kind: ExternKfunc, Weak: true},
	}
	got, err := runEnv(t, insns, nil, WithExterns(ex))
	if err != nil || got != 0 {
		t.Fatalf("got %d, %v, want an empty iteration", got, err)
	}
}

func TestKfuncCopyFromUserStr(t *testing.T) {
	user := &ctx.Memory{}
	if err := user.Map(0x7000, []byte("abc\x00xyz\x00")); err != nil {
		t.Fatal(err)
	}
	ex := WithExterns([]Extern{{Name: "bpf_copy_from_user_str", Kind: ExternKfunc}})
	// The program copies to fp-16, prefilled with 0x55, and returns the
	// result of the call, or for probe >= 0 the byte at fp-16+probe.
	build := func(size int32, addr uint64, flags int32, probe int16) []Instruction {
		return prog(
			st(SizeW, R10, -16, 0x55555555), st(SizeW, R10, -12, 0x55555555),
			stackArg(R1, -16), movK(R2, size), ld64(R3, addr), movK(R4, flags),
			kcall(0),
			func() Instruction {
				if probe < 0 {
					return movX(R0, R0)
				}
				return ldx(SizeB, R0, R10, -16+probe)
			}(),
			exit(),
		)
	}
	tests := []struct {
		name  string
		insns []Instruction
		want  int64
	}{
		{"length with NUL", build(16, 0x7000, 0, -1), 4},
		{"cut to size", build(3, 0x7000, 0, -1), 3},
		{"cut string is terminated", build(3, 0x7000, 0, 2), 0},
		{"no padding by default", build(16, 0x7000, 0, 5), 0x55},
		{"padding", build(8, 0x7000, 1, 5), 0},
		{"bad flags", build(16, 0x7000, 2, -1), -22},
		{"size zero", build(0, 0x7000, 0, -1), 0},
		{"unmapped", build(16, 0x9000, 0, -1), -14},
		{"unmapped zeroes dst", build(16, 0x9000, 0, 5), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runEnv(t, tt.insns, &ctx.Env{User: user}, ex)
			if err != nil || int64(got) != tt.want {
				t.Fatalf("got %d, %v, want %d", int64(got), err, tt.want)
			}
		})
	}
}

func TestKernelPointerLoads(t *testing.T) {
	const base = 0xffff_8880_0000_1000
	mem := &ctx.Memory{}
	if err := mem.Map(base, []byte{0xfe, 0xff, 3, 4, 5, 6, 7, 8}); err != nil {
		t.Fatal(err)
	}
	ldAt := func(addr uint64, load Instruction) []Instruction {
		return prog(ld64(R1, addr), load, exit())
	}
	tests := []struct {
		name  string
		insns []Instruction
		env   *ctx.Env
		want  uint64
		err   error
	}{
		{"mapped dword", ldAt(base, ldx(SizeDW, R0, R1, 0)), &ctx.Env{Kernel: mem}, 0x0807_0605_0403_fffe, nil},
		{"mapped byte at offset", ldAt(base, ldx(SizeB, R0, R1, 5)), &ctx.Env{Kernel: mem}, 6, nil},
		{"sign extended", ldAt(base, ldxsx(SizeH, R0, R1, 0)), &ctx.Env{Kernel: mem}, 0xffff_ffff_ffff_fffe, nil},
		{"unmapped yields 0", ldAt(base+0x100, ldx(SizeDW, R0, R1, 0)), &ctx.Env{Kernel: mem}, 0, nil},
		{"straddling the end yields 0", ldAt(base, ldx(SizeDW, R0, R1, 4)), &ctx.Env{Kernel: mem}, 0, nil},
		{"NULL still faults", prog(movK(R1, 0), ldx(SizeDW, R0, R1, 0), exit()), &ctx.Env{Kernel: mem}, 0, bpf.ErrOutOfBounds},
		{"NULL page still faults", prog(movK(R1, 0), ldx(SizeDW, R0, R1, 8), exit()), &ctx.Env{Kernel: mem}, 0, bpf.ErrOutOfBounds},
		{"no kernel memory faults", ldAt(base, ldx(SizeDW, R0, R1, 0)), &ctx.Env{}, 0, bpf.ErrOutOfBounds},
		{"store faults", prog(ld64(R1, base), movK(R2, 1), stx(SizeB, R1, R2, 0), movK(R0, 0), exit()), &ctx.Env{Kernel: mem}, 0, bpf.ErrOutOfBounds},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runEnv(t, tt.insns, tt.env)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("error = %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %#x, %v, want %#x", got, err, tt.want)
			}
		})
	}
}

func TestPerCPUPtr(t *testing.T) {
	const (
		area0 = 0xffff_8880_1000_0000
		area1 = 0xffff_8880_2000_0000
		pcpu  = 0x40 // offset of the variable in an area
	)
	mem := &ctx.Memory{}
	for cpu, base := range []uint64{area0, area1} {
		b := make([]byte, 0x100)
		binary.LittleEndian.PutUint64(b[pcpu:], 100+uint64(cpu))
		if err := mem.Map(base, b); err != nil {
			t.Fatal(err)
		}
	}
	base := func(cpu uint32) uint64 { return []uint64{area0, area1, area1}[cpu] }
	ex := WithExterns([]Extern{{Name: "pcpu_hot", Kind: ExternKsym, Weak: true, Typed: false}})
	ks := WithKsyms(map[string]uint64{"pcpu_hot": pcpu})
	deref := prog(jmpK(JumpEQ, R0, 0, 1), ldx(SizeDW, R0, R0, 0), exit())
	perCPU := func(cpu int32) []Instruction {
		return prog(ksymLd(R1, 0), movK(R2, cpu), callH(HelperPerCPUPtr), deref)
	}
	thisCPU := prog(ksymLd(R1, 0), callH(HelperThisCPUPtr), deref)
	tests := []struct {
		name  string
		insns []Instruction
		env   *ctx.Env
		want  uint64
	}{
		{"cpu 0", perCPU(0), &ctx.Env{Kernel: mem, PerCPUBase: base}, 100},
		{"cpu 1", perCPU(1), &ctx.Env{Kernel: mem, PerCPUBase: base}, 101},
		{"cpu at CPUs is NULL", perCPU(2), &ctx.Env{Kernel: mem, PerCPUBase: base, CPUs: 2}, 0},
		{"cpu below CPUs", perCPU(1), &ctx.Env{Kernel: mem, PerCPUBase: base, CPUs: 2}, 101},
		{"no PerCPUBase is NULL", perCPU(0), &ctx.Env{Kernel: mem}, 0},
		{"this cpu", thisCPU, &ctx.Env{Kernel: mem, PerCPUBase: base, CPU: 1}, 101},
		{"this cpu without PerCPUBase", thisCPU, &ctx.Env{Kernel: mem}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runEnv(t, tt.insns, tt.env, ex, ks)
			if err != nil || got != tt.want {
				t.Fatalf("got %d, %v, want %d", got, err, tt.want)
			}
		})
	}
	t.Run("pointer value", func(t *testing.T) {
		insns := prog(ksymLd(R1, 0), movK(R2, 1), callH(HelperPerCPUPtr), exit())
		got, err := runEnv(t, insns, &ctx.Env{PerCPUBase: base}, ex, ks)
		if err != nil || got != area1+pcpu {
			t.Fatalf("got %#x, %v, want %#x", got, err, uint64(area1+pcpu))
		}
	})
	for _, id := range []int32{HelperPerCPUPtr, HelperThisCPUPtr} {
		if _, ok := HelperPrototype(id); !ok {
			t.Errorf("helper %d has no prototype", id)
		}
	}
}
