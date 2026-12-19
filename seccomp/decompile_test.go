package seccomp

import (
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

type ins = cbpf.RawInstruction

func ldAbs(off uint32) ins            { return ins{Op: 0x20, K: off} }
func jeq(k uint32, jt, jf uint8) ins  { return ins{Op: 0x15, Jt: jt, Jf: jf, K: k} }
func jgt(k uint32, jt, jf uint8) ins  { return ins{Op: 0x25, Jt: jt, Jf: jf, K: k} }
func jset(k uint32, jt, jf uint8) ins { return ins{Op: 0x45, Jt: jt, Jf: jf, K: k} }
func ret(k uint32) ins                { return ins{Op: 0x06, K: k} }

const (
	offNR   = 0
	offArch = 4
	offIP   = 8
	offArg0 = 16
)

func TestDecompileSimple(t *testing.T) {
	read, _ := ArchAARCH64.Syscall("read")
	prog := []ins{
		ldAbs(offArch), jeq(uint32(ArchAARCH64), 1, 0), ret(uint32(ActKillProcess)),
		ldAbs(offNR), jeq(uint32(read), 0, 1), ret(uint32(ActAllow)),
		ret(uint32(ActErrno(1))),
	}
	p, err := Decompile(prog)
	if err != nil {
		t.Fatal(err)
	}
	want := &Policy{
		DefaultAction: ActErrno(1), BadArchAction: ActKillProcess,
		Arches: []Arch{ArchAARCH64},
		Rules:  []Rule{{Syscall: "read", Action: ActAllow}},
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("got %+v, want %+v", p, want)
	}
}

func TestDecompileNotRepresentable(t *testing.T) {
	tests := []struct {
		name string
		prog []ins
		pc   string
	}{
		{"alu on argument", []ins{ldAbs(offArg0), {Op: 0x04, K: 1}, jeq(5, 0, 1), ret(0), ret(1)}, "pc 2"},
		{"instruction pointer", []ins{ldAbs(offIP), jeq(5, 0, 1), ret(0), ret(1)}, "pc 1"},
		{"return value from input", []ins{ldAbs(offArg0), {Op: 0x16}}, "pc 1"},
		{"bit test on nr", []ins{ldAbs(offNR), jset(0x40000000, 0, 1), ret(0), ret(1)}, "pc 1"},
		{"two input words", []ins{ldAbs(offArg0), {Op: 0x07}, ldAbs(offArg0 + 8), {Op: 0x1d, Jt: 0, Jf: 1}, ret(0), ret(1)}, "pc 3"},
		{"masked ordering", []ins{ldAbs(offArg0), {Op: 0x54, K: 0xf0}, jgt(0x20, 0, 1), ret(0), ret(1)}, "pc 2"},
		{"unknown arch depends on nr", []ins{ldAbs(offNR), jeq(5, 0, 1), ret(0), ret(1)}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Decompile(tt.prog)
			if !errors.Is(err, ErrNotRepresentable) {
				t.Fatalf("got %v, want ErrNotRepresentable", err)
			}
			if !strings.Contains(err.Error(), tt.pc) {
				t.Errorf("error %q does not mention %q", err, tt.pc)
			}
		})
	}
	if _, err := Decompile([]ins{{Op: 0x28, K: 0}, ret(0)}); err == nil || errors.Is(err, ErrNotRepresentable) {
		t.Errorf("a program the kernel rejects: got %v", err)
	}
	if _, err := Decompile(nil); err == nil {
		t.Error("empty program accepted")
	}
}

func TestDecompileBudget(t *testing.T) {
	// 12 tests, one per argument word, whose outcome does not matter: 2^12 paths.
	var prog []ins
	for i := range 12 {
		prog = append(prog, ldAbs(uint32(offArg0+4*i)), jeq(uint32(i), 0, 1), ldAbs(uint32(offArg0+4*i)))
	}
	prog = append(prog, ret(uint32(ActAllow)))
	_, err := Decompile(prog, DecompileBudget(1000))
	if !errors.Is(err, ErrDecompileBudget) {
		t.Fatalf("got %v, want ErrDecompileBudget", err)
	}
}

func TestDecompileScratchAndX(t *testing.T) {
	// The architecture goes through scratch memory and X, and a constant
	// comparison is decided statically.
	read, _ := ArchAARCH64.Syscall("read")
	prog := []ins{
		ldAbs(offArch), {Op: 0x02, K: 3}, // st M[3]
		ldAbs(offNR), {Op: 0x61, K: 3}, // ldx M[3]
		{Op: 0x87}, // txa
		jeq(uint32(ArchAARCH64), 1, 0), ret(uint32(ActKillThread)),
		{Op: 0x00, K: 4}, jeq(4, 0, 1), // ld #4; jeq 4: always taken
		ldAbs(offNR), // reload
		jeq(uint32(read), 0, 1), ret(uint32(ActAllow)),
		ret(uint32(ActLog)),
	}
	p, err := Decompile(prog)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].Syscall != "read" || p.DefaultAction != ActLog {
		t.Errorf("got %+v", p)
	}
}

func TestDecompileLossy(t *testing.T) {
	prog := []ins{
		ldAbs(offArch), jeq(uint32(ArchAARCH64), 1, 0), ret(uint32(ActKillThread)),
		ldAbs(offNR), jeq(99999, 0, 1), ret(uint32(ActAllow)),
		ret(uint32(ActErrno(1))),
	}
	if _, err := Decompile(prog); !errors.Is(err, ErrNotRepresentable) || !strings.Contains(err.Error(), "99999") {
		t.Fatalf("strict: got %v", err)
	}
	p, err := Decompile(prog, DecompileLossy())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].Syscall != "__nr_99999" {
		t.Errorf("lossy: got %+v", p.Rules)
	}
}

func TestDecompileBigEndian(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(13), Arches: []Arch{ArchAARCH64},
		Rules: []Rule{
			{Syscall: "write", Action: ActAllow, Conds: []Cond{{Arg: 2, Op: OpLessThan, Value: 0x100000000}}},
			{Syscall: "lseek", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 0x100000002}}},
		},
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		prog, err := p.CompileWith(CompileOptions{ByteOrder: order})
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decompile(prog, DecompileByteOrder(order))
		if err != nil {
			t.Fatal(err)
		}
		vm, err := NewFilter(prog, order)
		if err != nil {
			t.Fatal(err)
		}
		for _, nr := range []string{"write", "lseek", "read"} {
			n, _ := ArchAARCH64.Syscall(nr)
			for _, v := range []uint64{0, 2, 0x100000000, 0x100000002, 0xffffffff, 0x200000002} {
				for arg := 0; arg < 3; arg++ {
					d := Data{NR: n, Arch: uint32(ArchAARCH64)}
					d.Args[arg] = v
					want, _ := vm.Run(&d)
					if g := got.Evaluate(ArchAARCH64, &d); g != want {
						t.Errorf("%v %s arg%d=%#x: got %v want %v", order, nr, arg, v, g, want)
					}
				}
			}
		}
	}
}

func TestDecompileMultiplexerFold(t *testing.T) {
	p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchI386}, Rules: []Rule{
		{Syscall: "socket", Action: ActAllow}, {Syscall: "shmat", Action: ActLog},
		{Syscall: "bind", Action: ActErrno(7)},
	}}
	prog, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decompile(prog)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range got.Rules {
		names = append(names, r.Syscall)
	}
	if !reflect.DeepEqual(names, []string{"bind", "shmat", "socket"}) {
		t.Errorf("rules %v, want the three named calls and no socketcall/ipc rules", names)
	}
}

func TestDecompileErrorType(t *testing.T) {
	// Tied to one instruction.
	_, err := Decompile([]ins{ldAbs(offArg0), {Op: 0x04, K: 1}, jeq(5, 0, 1), ret(0), ret(1)})
	var de *DecompileError
	if !errors.As(err, &de) || de.PC != 2 || de.Reason == "" || !errors.Is(err, ErrNotRepresentable) {
		t.Fatalf("got %#v (%v), want a DecompileError at pc 2", de, err)
	}
	if want := "seccomp: program is not representable as a policy: pc 2: " + de.Reason; err.Error() != want {
		t.Errorf("text %q, want %q", err, want)
	}

	// A policy-level reason: a 32-bit architecture's program testing the
	// high word of an argument.
	prog := []ins{
		ldAbs(offArch), jeq(uint32(ArchI386), 0, 4),
		ldAbs(offArg0 + 4), jeq(1, 0, 1), ret(uint32(ActAllow)),
		ret(uint32(ActKillThread)), ret(uint32(ActKillThread)),
	}
	_, err = Decompile(prog)
	if !errors.As(err, &de) || de.PC != -1 || !errors.Is(err, ErrNotRepresentable) {
		t.Fatalf("got %#v (%v), want a DecompileError without pc", de, err)
	}
	if want := "seccomp: program is not representable as a policy: " + de.Reason; err.Error() != want {
		t.Errorf("text %q, want %q", err, want)
	}
}

func TestDecompileSocketcallRuleStricterThanSubcall(t *testing.T) {
	p := &Policy{
		DefaultAction: ActKillProcess, BadArchAction: ActKillProcess,
		Arches: []Arch{ArchI386},
		Rules: []Rule{
			{Syscall: "socketcall", Action: ActKillProcess},
			{Syscall: "socket", Action: ActAllow},
		},
	}
	prog, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := ArchI386.Syscall("socketcall")
	d := &Data{NR: int32(sc), Arch: uint32(ArchI386)}
	d.Args[0] = 1
	want := runProg(t, prog, binary.LittleEndian, d)
	got, err := Decompile(prog)
	if err != nil {
		if !errors.Is(err, ErrNotRepresentable) {
			t.Fatal(err)
		}
		return
	}
	re, err := got.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if have := runProg(t, re, binary.LittleEndian, d); have != want {
		t.Errorf("socketcall(SYS_SOCKET): original %v, decompiled and recompiled %v", want, have)
	}
}

func TestVerifyDecompiled(t *testing.T) {
	read, _ := ArchAARCH64.Syscall("read")
	prog := []ins{
		ldAbs(offArch), jeq(uint32(ArchAARCH64), 1, 0), ret(uint32(ActKillProcess)),
		ldAbs(offNR), jeq(uint32(read), 0, 1), ret(uint32(ActAllow)),
		ret(uint32(ActErrno(1))),
	}
	cfg := newDecompileConfig(nil)
	good := &Policy{DefaultAction: ActErrno(1), BadArchAction: ActKillProcess, Arches: []Arch{ArchAARCH64},
		Rules: []Rule{{Syscall: "read", Action: ActAllow}}}
	if _, err := verifyDecompiled(prog, good, cfg, 0); err != nil {
		t.Fatalf("equivalent policy: %v", err)
	}
	bad := &Policy{DefaultAction: ActErrno(1), BadArchAction: ActKillProcess, Arches: []Arch{ArchAARCH64},
		Rules: []Rule{{Syscall: "read", Action: ActKillProcess}}}
	_, err := verifyDecompiled(prog, bad, cfg, 0)
	var de *DecompileError
	if !errors.As(err, &de) || !errors.Is(err, ErrNotRepresentable) || !strings.HasPrefix(de.Reason, notEquivalent) {
		t.Fatalf("different policy: got %v", err)
	}
	cfg.budget = 1
	if _, err := verifyDecompiled(prog, good, cfg, 0); !errors.Is(err, ErrDecompileBudget) {
		t.Errorf("tiny budget: got %v, want ErrDecompileBudget", err)
	}
}

// TestDecompileDockerDefault: Docker's profile has conditional rules on socket,
// which only libseccomp's multiplexer mode compiles; the equivalence check
// falls back to it.
func TestDecompileDockerDefault(t *testing.T) {
	p, err := ParseDocker(loadDocker(t), DockerOptions{Arch: ArchX86_64, Caps: DockerDefaultCapabilities()})
	if err != nil {
		t.Fatal(err)
	}
	prog, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decompile(prog); err != nil {
		t.Fatal(err)
	}
}

// TestDecompileCheckSharesLimits: the equivalence check inside Decompile
// counts against the same step budget as the decompilation, and has the
// caller's path and memory limits.
func TestDecompileCheckSharesLimits(t *testing.T) {
	p, err := ParseDocker(loadDocker(t), DockerOptions{Arch: ArchX86_64, Caps: DockerDefaultCapabilities()})
	if err != nil {
		t.Fatal(err)
	}
	prog, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
	if err != nil {
		t.Fatal(err)
	}
	lossy := newDecompileConfig([]DecompileOption{DecompileLossy()})
	pol, half, err := decompile(prog, lossy)
	if err != nil {
		t.Fatal(err)
	}
	cfg := newDecompileConfig(nil)
	chk, err := verifyDecompiled(prog, pol, cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, all, err := decompile(prog, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if all.steps != half.steps+chk.steps {
		t.Fatalf("steps of the whole %d, of the decompilation %d and of the check %d", all.steps, half.steps, chk.steps)
	}
	if chk.steps <= half.steps || chk.paths <= half.paths {
		t.Fatalf("the check (%d steps, %d paths) must cost more than the decompilation (%d, %d) for this test", chk.steps, chk.paths, half.steps, half.paths)
	}

	// The decompilation fits the budget and the check alone fits it too, but
	// not the two together.
	for _, tt := range []struct {
		name string
		opt  DecompileOption
		want string
		ok   bool
	}{
		{"steps, all", DecompileBudget(all.steps), "", true},
		{"steps, one short", DecompileBudget(all.steps - 1), "steps", false},
		{"steps, none left", DecompileBudget(half.steps), "steps", false},
		{"paths, the check's", DecompilePaths(chk.paths), "", true},
		{"paths, one short", DecompilePaths(chk.paths - 1), "paths", false},
		// The decompilation holds more state than the check, so a low
		// memory limit stops the decompilation first; the limit reaching
		// the check is tested on verifyDecompiled below.
		{"memory, the decompilation's", DecompileMemory(half.peak), "", true},
		{"memory, one short", DecompileMemory(half.peak - 1), "bytes", false},
	} {
		_, err := Decompile(prog, tt.opt)
		switch {
		case tt.ok && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case !tt.ok && (!errors.Is(err, ErrDecompileBudget) || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: got %v", tt.name, err)
		}
	}
	if chk.steps >= all.steps-1 {
		t.Fatal("a budget of all-1 steps would not have passed the check alone")
	}

	// A check with no room fails on each of its limits.
	for name, set := range map[string]func(*decompileConfig){
		"steps": func(c *decompileConfig) { c.budget = half.steps },
		"paths": func(c *decompileConfig) { c.maxPaths = chk.paths - 1 },
		"bytes": func(c *decompileConfig) { c.maxBytes = chk.peak - 1 },
	} {
		c := newDecompileConfig(nil)
		set(&c)
		_, err := verifyDecompiled(prog, pol, c, half.steps)
		if !errors.Is(err, ErrDecompileBudget) || !strings.Contains(err.Error(), name) {
			t.Errorf("check, %s: got %v", name, err)
		}
	}
}

// A socketcall rule with the default action stays in the decompiled policy
// when a sub-call has a rule of its own: the socket rule also covers
// socketcall(SYS_SOCKET), so dropping the socketcall rule would change what
// that call returns. Found by FuzzDecompileRoundTrip.
func TestDecompileSocketcallRuleEqualToDefault(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(0), BadArchAction: ActErrno(1),
		Arches: []Arch{ArchI386},
		Rules: []Rule{
			{Syscall: "socketcall", Action: ActErrno(0)},
			{Syscall: "socket", Action: ActErrno(1)},
		},
	}
	sc, _ := ArchI386.Syscall("socketcall")
	d := &Data{NR: int32(sc), Arch: uint32(ArchI386)}
	d.Args[0] = 1 // SYS_SOCKET
	for _, mux := range []MultiplexMode{MultiplexReject, MultiplexLibseccomp} {
		opts := CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: mux}
		prog, err := p.CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		want := runProg(t, prog, binary.LittleEndian, d)
		got, err := Decompile(prog)
		if err != nil {
			t.Fatal(err)
		}
		re, err := got.CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		if have := runProg(t, re, binary.LittleEndian, d); have != want {
			t.Errorf("multiplexer mode %v: socketcall(SYS_SOCKET): original %v, decompiled and recompiled %v\ndecompiled: %+v", mux, want, have, got)
		}
	}
}
