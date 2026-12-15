package seccomp

import (
	"encoding/json"
	"errors"
	"testing"
)

// agree evaluates d under arch with Evaluate, and runs the compiled filter in
// both byte orders, and fails the test when they disagree. It returns the
// verdict.
func agree(t testing.TB, p *Policy, opts CompileOptions, arch Arch, d Data) Action {
	t.Helper()
	d.Arch = arch.AuditArch()
	want, err := p.EvaluateWith(arch, &d, opts)
	if err != nil {
		t.Fatalf("EvaluateWith: %v", err)
	}
	for _, order := range orders {
		o := opts
		o.ByteOrder = order
		prog, err := p.CompileWith(o)
		if err != nil {
			t.Fatalf("CompileWith: %v", err)
		}
		if got := runProg(t, prog, order, &d); got != want {
			t.Fatalf("%v nr=%d args=%#x order=%v: filter %v, EvaluateWith %v", arch, d.NR, d.Args, order, got, want)
		}
	}
	return want
}

// socketDeny is the reproducer of the argument-width bypass: deny
// socket(AF_UNIX) with EACCES, allow everything else.
func socketDeny(arch Arch, width uint8) *Policy {
	return &Policy{DefaultAction: ActAllow, Arches: []Arch{arch}, Rules: []Rule{{
		Syscall: "socket", Action: ActErrno(13),
		Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1, Width: width}},
	}}}
}

func TestWidthReproducer(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchAARCH64, ArchRISCV64} {
		nr, _ := arch.Syscall("socket")
		call := func(family uint64) Data { return Data{NR: nr, Args: [6]uint64{family, 1}} }
		for _, tc := range []struct {
			name   string
			width  uint8
			family uint64
			want   Action
		}{
			{"default denies AF_UNIX", 0, 0x1, ActErrno(13)},
			{"default is bypassed by a high bit", 0, 0x1_0000_0001, ActAllow},
			{"64 is the default", 64, 0x1_0000_0001, ActAllow},
			{"32 denies AF_UNIX", 32, 0x1, ActErrno(13)},
			{"32 ignores the high word", 32, 0x1_0000_0001, ActErrno(13)},
			{"32 ignores a high word of ones", 32, 0xffff_ffff_0000_0001, ActErrno(13)},
			{"32 allows AF_INET", 32, 0x1_0000_0002, ActAllow},
		} {
			t.Run(arch.String()+"/"+tc.name, func(t *testing.T) {
				if got := agree(t, socketDeny(arch, tc.width), CompileOptions{}, arch, call(tc.family)); got != tc.want {
					t.Errorf("verdict %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// widthHolds is the independent oracle of a condition: the Go comparison on
// the arguments cut to the width.
func widthHolds(c Cond, arg uint64) bool {
	v, v2 := c.Value, c.ValueTwo
	if c.Width == 32 {
		arg, v, v2 = uint64(uint32(arg)), uint64(uint32(v)), uint64(uint32(v2))
	}
	switch c.Op {
	case OpNotEqual:
		return arg != v
	case OpLessThan:
		return arg < v
	case OpLessEqual:
		return arg <= v
	case OpEqual:
		return arg == v
	case OpGreaterEqual:
		return arg >= v
	case OpGreaterThan:
		return arg > v
	}
	return arg&v == v2&v
}

func TestWidthOperators(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchAARCH64} {
		for op := OpNotEqual; op <= OpMaskedEqual; op++ {
			for _, width := range []uint8{0, 32, 64} {
				for _, v := range edgeValues {
					cd := Cond{Arg: 2, Op: op, Value: v, ValueTwo: v ^ 0x1_0000_0001, Width: width}
					p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{arch},
						Rules: []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{cd}}}}
					nr, _ := arch.Syscall("read")
					for _, arg := range edgeValues {
						d := Data{NR: nr}
						d.Args[2] = arg
						want := ActErrno(1)
						if widthHolds(cd, arg) {
							want = ActAllow
						}
						if got := agree(t, p, CompileOptions{}, arch, d); got != want {
							t.Fatalf("%v op %d width %d value %#x arg %#x: %v, want %v", arch, op, width, v, arg, got, want)
						}
					}
				}
			}
		}
	}
}

// FuzzCondWidth checks one condition of any operator and width: Evaluate and
// the compiled filter in both byte orders must give the verdict of the Go
// comparison, on 64-bit ABIs.
func FuzzCondWidth(f *testing.F) {
	f.Add(uint8(4), uint8(1), uint8(0), uint64(1), uint64(0), uint64(0x1_0000_0001))
	f.Add(uint8(7), uint8(2), uint8(3), uint64(0xff), uint64(0xf), uint64(0xffff_ffff_0000_000f))
	f.Add(uint8(2), uint8(2), uint8(0), uint64(1<<32), uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, op, widthSel, argIdx uint8, value, value2, arg uint64) {
		arches := []Arch{ArchX86_64, ArchAARCH64, ArchRISCV64}
		arch := arches[int(op)/8%len(arches)]
		cd := Cond{Arg: argIdx % 6, Op: Op(1 + op%7), Value: value, ValueTwo: value2, Width: []uint8{0, 32, 64}[widthSel%3]}
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{arch},
			Rules: []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{cd}}}}
		nr, _ := arch.Syscall("read")
		d := Data{NR: nr}
		d.Args[cd.Arg] = arg
		want := ActErrno(1)
		if widthHolds(cd, arg) {
			want = ActAllow
		}
		if got := agree(t, p, CompileOptions{}, arch, d); got != want {
			t.Fatalf("%+v arg %#x: %v, want %v", cd, arg, got, want)
		}
	})
}

func TestWidthValidate(t *testing.T) {
	for _, w := range []uint8{0, 32, 64} {
		if err := socketDeny(ArchX86_64, w).Validate(); err != nil {
			t.Errorf("width %d: %v", w, err)
		}
	}
	for _, w := range []uint8{1, 8, 16, 31, 33, 128, 255} {
		if err := socketDeny(ArchX86_64, w).Validate(); err == nil {
			t.Errorf("width %d accepted", w)
		}
		if _, err := socketDeny(ArchX86_64, w).Compile(); err == nil {
			t.Errorf("width %d compiled", w)
		}
	}
}

// TestWidthNarrowABIs checks that width 32 changes nothing where every
// condition is 32 bits wide already.
func TestWidthNarrowABIs(t *testing.T) {
	for _, arch := range []Arch{ArchARM, ArchX32} {
		nr, _ := arch.Syscall("socket")
		for _, w := range []uint8{0, 32} {
			d := Data{NR: nr, Args: [6]uint64{0x1_0000_0001}}
			if got := agree(t, socketDeny(arch, w), CompileOptions{}, arch, d); got != ActErrno(13) {
				t.Errorf("%v width %d: %v", arch, w, got)
			}
		}
	}
}

func ociArgsOf(t *testing.T, p *Policy) []ociArg {
	t.Helper()
	out, err := p.MarshalOCI()
	if err != nil {
		t.Fatal(err)
	}
	var s ociSeccomp
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Syscalls) != 1 {
		t.Fatalf("syscalls = %+v", s.Syscalls)
	}
	return s.Syscalls[0].Args
}

func TestWidthMarshalOCI(t *testing.T) {
	// Equality becomes masked equality, which keeps the policy's meaning.
	p := socketDeny(ArchX86_64, 32)
	args := ociArgsOf(t, p)
	if len(args) != 1 || args[0].Op != "SCMP_CMP_MASKED_EQ" || args[0].Value != 0xffffffff || args[0].ValueTwo != 1 {
		t.Errorf("args = %+v", args)
	}
	out, _ := p.MarshalOCI()
	back, err := ParseOCI(out)
	if err != nil {
		t.Fatal(err)
	}
	nr, _ := ArchX86_64.Syscall("socket")
	for _, family := range []uint64{1, 0x1_0000_0001, 2, 0x1_0000_0002} {
		d := Data{NR: nr, Args: [6]uint64{family}}
		if a, b := p.Evaluate(ArchX86_64, &d), back.Evaluate(ArchX86_64, &d); a != b {
			t.Errorf("family %#x: %v before, %v after the round trip", family, a, b)
		}
	}

	// The mask is cut to 32 bits.
	q := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, Rules: []Rule{{
		Syscall: "openat", Action: ActErrno(1),
		Conds: []Cond{{Arg: 2, Op: OpMaskedEqual, Value: 0xffff_ffff_0001_0000, ValueTwo: 0x1_0001_0000, Width: 32}},
	}}}
	if args := ociArgsOf(t, q); args[0].Op != "SCMP_CMP_MASKED_EQ" || args[0].Value != 0x10000 || args[0].ValueTwo != 0x10000 {
		t.Errorf("masked args = %+v", args)
	}

	// Width 64 is the default and needs nothing.
	if args := ociArgsOf(t, socketDeny(ArchX86_64, 64)); args[0].Op != "SCMP_CMP_EQ" {
		t.Errorf("width 64 args = %+v", args)
	}

	// The other operators have no 32-bit form.
	for _, op := range []Op{OpNotEqual, OpLessThan, OpLessEqual, OpGreaterEqual, OpGreaterThan} {
		r := socketDeny(ArchX86_64, 32)
		r.Rules[0].Conds[0].Op = op
		if _, err := r.MarshalOCI(); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("op %d: error %v, want ErrNotRepresentable", op, err)
		}
	}
}
