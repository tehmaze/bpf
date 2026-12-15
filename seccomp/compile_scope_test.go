package seccomp

import (
	"errors"
	"strings"
	"testing"
)

var libseccomp = CompileOptions{Multiplexed: MultiplexLibseccomp}

// i386Policy returns a policy for i386 with the given default and rules.
func i386Policy(def Action, rules ...Rule) *Policy {
	return &Policy{DefaultAction: def, Arches: []Arch{ArchI386}, Rules: rules}
}

func TestMultiplexReject(t *testing.T) {
	unixOnly := Rule{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}}
	noPacket := Rule{Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17}}}
	streamOnly := Rule{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 1}}}
	shmgetKey := Rule{Syscall: "shmget", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 7}}}
	for _, tc := range []struct {
		name string
		p    *Policy
		want string // names in the error
	}{
		{"allow AF_UNIX only", i386Policy(ActErrno(1), unixOnly), "rule 0 (socket)"},
		{"deny AF_PACKET", i386Policy(ActAllow, noPacket), "rule 0 (socket)"},
		{"socket type", i386Policy(ActErrno(1), streamOnly), "rule 0 (socket)"},
		{"ipc", i386Policy(ActAllow, Rule{Syscall: "read", Action: ActAllow}, shmgetKey), "rule 1 (shmget)"},
		{"among several arches", &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386}, Rules: []Rule{noPacket}}, "rule 0 (socket)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.p.Compile()
			if !errors.Is(err, ErrMultiplexedConds) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Compile error %v, want ErrMultiplexedConds naming %q", err, tc.want)
			}
			if _, err := tc.p.CompileWith(CompileOptions{Multiplexed: MultiplexReject}); !errors.Is(err, ErrMultiplexedConds) {
				t.Errorf("CompileWith error %v", err)
			}
			if _, err := tc.p.EvaluateWith(ArchI386, &Data{}, CompileOptions{}); !errors.Is(err, ErrMultiplexedConds) {
				t.Errorf("EvaluateWith error %v", err)
			}
			// The old behaviour is still there, on request.
			if _, err := tc.p.CompileWith(libseccomp); err != nil {
				t.Errorf("MultiplexLibseccomp: %v", err)
			}
			if _, err := tc.p.EvaluateWith(ArchI386, &Data{}, libseccomp); err != nil {
				t.Errorf("EvaluateWith MultiplexLibseccomp: %v", err)
			}
		})
	}
}

// TestMultiplexLibseccompRisk pins down what the libseccomp mode does, so
// that the documented risk is true: the conditions of the reproducers are
// not enforced.
func TestMultiplexLibseccompRisk(t *testing.T) {
	socketcall := func(args ...uint64) Data {
		d := Data{NR: i386Socketcall}
		copy(d.Args[:], args)
		return d
	}
	const pointer = 0xffd00000
	allowUnix := i386Policy(ActErrno(1), Rule{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}})
	if got := agree(t, allowUnix, libseccomp, ArchI386, socketcall(1, pointer)); got != ActAllow {
		t.Errorf("AF_UNIX-only allow rule, socketcall(SYS_SOCKET): %v, want ALLOW for every family", got)
	}
	denyPacket := i386Policy(ActAllow, Rule{Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17}}})
	if got := agree(t, denyPacket, libseccomp, ArchI386, socketcall(1, pointer)); got != ActErrno(1) {
		t.Errorf("AF_PACKET deny rule, socketcall(SYS_SOCKET): %v, want ERRNO for every family", got)
	}
	streamOnly := i386Policy(ActErrno(1), Rule{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 1}}})
	if got := agree(t, streamOnly, libseccomp, ArchI386, socketcall(1, pointer)); got != ActErrno(1) {
		t.Errorf("type condition: %v, want it never to hold", got)
	}
	// Policy.Evaluate has no error result and gives the libseccomp verdict.
	d := socketcall(1, pointer)
	d.Arch = ArchI386.AuditArch()
	if got := allowUnix.Evaluate(ArchI386, &d); got != ActAllow {
		t.Errorf("Evaluate: %v", got)
	}
}

func TestMultiplexUnconditionalKeepsWorking(t *testing.T) {
	p := i386Policy(ActAllow,
		Rule{Syscall: "socket", Action: ActErrno(97)},
		Rule{Syscall: "shmget", Action: ActKillProcess},
		Rule{Syscall: "read", Action: ActErrno(5), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 3}}},
	)
	direct, _ := ArchI386.Syscall("socket")
	read, _ := ArchI386.Syscall("read")
	for _, tc := range []struct {
		d    Data
		want Action
	}{
		{Data{NR: direct}, ActErrno(97)},
		{Data{NR: i386Socketcall, Args: [6]uint64{1}}, ActErrno(97)},
		{Data{NR: i386Socketcall, Args: [6]uint64{2}}, ActAllow},
		{Data{NR: i386IPC, Args: [6]uint64{23}}, ActKillProcess},
		{Data{NR: read, Args: [6]uint64{3}}, ActErrno(5)},
	} {
		if got := agree(t, p, CompileOptions{}, ArchI386, tc.d); got != tc.want {
			t.Errorf("nr %d args %v: %v, want %v", tc.d.NR, tc.d.Args[0], got, tc.want)
		}
	}
}

func TestMultiplexOtherArchesUnaffected(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchAARCH64, ArchARM, ArchX32, ArchRISCV64} {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{arch}, Rules: []Rule{{
			Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17}}}}}
		if _, err := p.Compile(); err != nil {
			t.Errorf("%v: %v", arch, err)
		}
	}
}

func TestMultiplexUnknownMode(t *testing.T) {
	p := i386Policy(ActAllow)
	if _, err := p.CompileWith(CompileOptions{Multiplexed: 9}); err == nil {
		t.Error("unknown mode compiled")
	}
	if _, err := p.EvaluateWith(ArchI386, &Data{}, CompileOptions{Multiplexed: 9}); err == nil {
		t.Error("unknown mode evaluated")
	}
}

// TestRuleArchesScopesAwayFromI386 is the combination the two fixes were
// made for: a conditional socket rule limited to x86_64 compiles for a
// policy with i386 and does nothing there.
func TestRuleArchesScopesAwayFromI386(t *testing.T) {
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386}, Rules: []Rule{{
		Syscall: "socket", Action: ActErrno(13), Arches: []Arch{ArchX86_64},
		Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17, Width: 32}},
	}}}
	unscoped := *p
	unscoped.Rules = []Rule{{Syscall: "socket", Action: ActErrno(13), Conds: p.Rules[0].Conds}}
	if _, err := unscoped.Compile(); !errors.Is(err, ErrMultiplexedConds) {
		t.Fatalf("unscoped rule: %v", err)
	}
	x64, _ := ArchX86_64.Syscall("socket")
	i386, _ := ArchI386.Syscall("socket")
	for _, tc := range []struct {
		arch Arch
		d    Data
		want Action
	}{
		{ArchX86_64, Data{NR: x64, Args: [6]uint64{17}}, ActErrno(13)},
		{ArchX86_64, Data{NR: x64, Args: [6]uint64{0x1_0000_0011}}, ActErrno(13)},
		{ArchX86_64, Data{NR: x64, Args: [6]uint64{1}}, ActAllow},
		{ArchI386, Data{NR: i386, Args: [6]uint64{17}}, ActAllow},
		{ArchI386, Data{NR: i386Socketcall, Args: [6]uint64{1, 0xffd00000}}, ActAllow},
		{ArchI386, Data{NR: i386Socketcall, Args: [6]uint64{17, 17}}, ActAllow},
	} {
		if got := agree(t, p, CompileOptions{}, tc.arch, tc.d); got != tc.want {
			t.Errorf("%v nr %d args %v: %v, want %v", tc.arch, tc.d.NR, tc.d.Args[:2], got, tc.want)
		}
	}
}

func TestRuleArchesValidate(t *testing.T) {
	mk := func(rule []Arch, policy ...Arch) *Policy {
		return &Policy{DefaultAction: ActAllow, Arches: policy, Rules: []Rule{{Syscall: "read", Action: ActAllow, Arches: rule}}}
	}
	for _, p := range []*Policy{
		mk(nil, ArchX86_64), mk([]Arch{}, ArchX86_64), mk([]Arch{ArchX86_64}, ArchX86_64, ArchAARCH64),
		mk([]Arch{ArchAARCH64, ArchX86_64}, ArchX86_64, ArchAARCH64),
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%v: %v", p.Rules[0].Arches, err)
		}
	}
	p := mk([]Arch{ArchI386}, ArchX86_64)
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "rule 0 (read)") {
		t.Errorf("Validate = %v", err)
	}
	if _, err := p.Compile(); err == nil {
		t.Error("compiled")
	}
	if _, err := p.EvaluateWith(ArchX86_64, &Data{}, CompileOptions{}); err == nil {
		t.Error("evaluated")
	}
}

// TestRuleArchesPerArchFlag is the example of a flag that has another value
// on another ABI: O_DIRECTORY is 0x10000 on x86_64 and 0x4000 on aarch64,
// where 0x10000 is O_DIRECT.
func TestRuleArchesPerArchFlag(t *testing.T) {
	deny := func(arch Arch, flag uint64) Rule {
		return Rule{Syscall: "openat", Action: ActErrno(1), Arches: []Arch{arch},
			Conds: []Cond{{Arg: 2, Op: OpMaskedEqual, Value: flag, ValueTwo: flag, Width: 32}}}
	}
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchAARCH64},
		Rules: []Rule{deny(ArchX86_64, 0x10000), deny(ArchAARCH64, 0x4000)}}
	for _, tc := range []struct {
		arch  Arch
		flags uint64
		want  Action
	}{
		{ArchX86_64, 0x10000, ActErrno(1)}, {ArchX86_64, 0x4000, ActAllow}, {ArchX86_64, 0x10002, ActErrno(1)},
		{ArchAARCH64, 0x4000, ActErrno(1)}, {ArchAARCH64, 0x10000, ActAllow}, {ArchAARCH64, 0x4002, ActErrno(1)},
	} {
		nr, _ := tc.arch.Syscall("openat")
		d := Data{NR: nr, Args: [6]uint64{0xffffff9c, 0, tc.flags}}
		if got := agree(t, p, CompileOptions{}, tc.arch, d); got != tc.want {
			t.Errorf("%v flags %#x: %v, want %v", tc.arch, tc.flags, got, tc.want)
		}
	}
}

func TestRuleArchesMarshalOCI(t *testing.T) {
	rule := func(arches ...Arch) Rule { return Rule{Syscall: "read", Action: ActErrno(1), Arches: arches} }
	two := func(r Rule) *Policy {
		return &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchAARCH64}, Rules: []Rule{r}}
	}
	if _, err := two(rule(ArchX86_64)).MarshalOCI(); !errors.Is(err, ErrNotRepresentable) {
		t.Errorf("partial coverage: %v", err)
	}
	for _, r := range []Rule{rule(), rule(ArchAARCH64, ArchX86_64)} {
		if _, err := two(r).MarshalOCI(); err != nil {
			t.Errorf("full coverage %v: %v", r.Arches, err)
		}
	}
	one := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, Rules: []Rule{rule(ArchX86_64)}}
	if _, err := one.MarshalOCI(); err != nil {
		t.Errorf("single arch: %v", err)
	}
}
