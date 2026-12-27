package policy

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// marshalFixture is a small policy with each shape Marshal writes.
func marshalFixture() *seccomp.Policy {
	eperm := seccomp.ActErrno(1)
	socket := func(family uint64) seccomp.Rule {
		return seccomp.Rule{
			Syscall: "socket", Action: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
			Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: family, Width: 32}},
		}
	}

	return &seccomp.Policy{
		DefaultAction: eperm,
		BadArchAction: seccomp.ActKillProcess,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "@epoll", Action: seccomp.ActAllow},
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "arch_prctl", Action: seccomp.ActAllow},
			{Syscall: "ptrace", Action: seccomp.ActKillProcess},
			socket(1),
			socket(2),
			{
				Syscall: "mprotect", Action: seccomp.ActLog,
				Conds: []seccomp.Cond{{Arg: 2, Op: seccomp.OpMaskedEqual, Value: 4, ValueTwo: 4}},
			},
			{
				Syscall: "openat", Action: seccomp.ActErrno(13), Arches: []seccomp.Arch{seccomp.ArchX86_64},
				Conds: []seccomp.Cond{{Arg: 2, Op: seccomp.OpNotEqual, Value: 0}, {Arg: 2, Op: seccomp.OpNotEqual, Value: 1}},
			},
		},
	}
}

func TestMarshalGolden(t *testing.T) {
	const path = "testdata/marshal/small.yaml"

	got, err := Marshal(marshalFixture(), MarshalOptions{Name: "small", Description: "A small allow list."})
	if err != nil {
		t.Fatal(err)
	}

	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (go test -update rewrites it):\n%s", path, got)
	}

	roundTrip(t, marshalFixture(), false)
}

func TestMarshalDeterministic(t *testing.T) {
	p := marshalFixture()

	want, err := Marshal(p, MarshalOptions{Name: "small"})
	if err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewPCG(1, 1))

	for range 50 {
		q := *p
		q.Rules = slices.Clone(p.Rules)
		rng.Shuffle(len(q.Rules), func(i, j int) { q.Rules[i], q.Rules[j] = q.Rules[j], q.Rules[i] })

		got, err := Marshal(&q, MarshalOptions{Name: "small"})
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, want) {
			t.Fatalf("the order of the rules changed the output:\n%s\n%s", want, got)
		}
	}
}

// TestMarshalRoundTripMultiplexed has the shapes of i386's multiplexers that
// Compile can only keep when they are written a certain way.
func TestMarshalRoundTripMultiplexed(t *testing.T) {
	x64, i386, arm := seccomp.ArchX86_64, seccomp.ArchI386, seccomp.ArchARM
	eperm, allow := seccomp.ActErrno(1), seccomp.ActAllow

	tests := []struct {
		name   string
		arches []seccomp.Arch
		def    seccomp.Action
		rules  []seccomp.Rule
		ok     bool
	}{
		{"send on every architecture", []seccomp.Arch{x64, arm, i386}, eperm,
			[]seccomp.Rule{{Syscall: "send", Action: allow}}, true},
		{"send scoped off i386 with another architecture left", []seccomp.Arch{x64, seccomp.ArchAARCH64, i386}, eperm,
			[]seccomp.Rule{{Syscall: "accept", Action: allow, Arches: []seccomp.Arch{x64}}}, true},
		{"accept on all but i386", []seccomp.Arch{x64, i386}, eperm,
			[]seccomp.Rule{{Syscall: "accept", Action: allow, Arches: []seccomp.Arch{x64}}}, false},
		{"send only through socketcall", []seccomp.Arch{x64, i386}, eperm,
			[]seccomp.Rule{{Syscall: "send", Action: allow}}, false},
		{"a default rule that beats socketcall", []seccomp.Arch{x64, i386}, eperm,
			[]seccomp.Rule{{Syscall: "socket", Action: eperm}, {Syscall: "socketcall", Action: allow}}, false},
		{"a stricter scoped rule", []seccomp.Arch{x64, seccomp.ArchAARCH64, i386}, allow,
			[]seccomp.Rule{
				{Syscall: "semop", Action: seccomp.ActLog},
				{Syscall: "semop", Action: eperm, Arches: []seccomp.Arch{x64}},
			}, false},
		{"a condition on socket for i386", []seccomp.Arch{x64, i386}, eperm,
			[]seccomp.Rule{{Syscall: "socket", Action: allow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1}}}}, false},
		{"socketcall with conditions", []seccomp.Arch{i386}, eperm,
			[]seccomp.Rule{{Syscall: "socketcall", Action: allow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1}}}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &seccomp.Policy{DefaultAction: tt.def, Arches: tt.arches, Rules: tt.rules}
			if got := roundTrip(t, p, false) != nil; got != tt.ok {
				_, err := Marshal(p, MarshalOptions{Name: "x"})
				t.Fatalf("representable %v, want %v: %v", got, tt.ok, err)
			}
		})
	}
}

func TestMarshalNotRepresentable(t *testing.T) {
	x64 := []seccomp.Arch{seccomp.ArchX86_64}

	tests := []struct {
		name string
		p    seccomp.Policy
		want string
	}{
		{"errno above 4095", seccomp.Policy{Arches: x64, Rules: []seccomp.Rule{{Syscall: "read", Action: seccomp.ActErrno(5000)}}}, "rule 0 (read)"},
		{"errno 0 by default", seccomp.Policy{Arches: x64, DefaultAction: seccomp.ActErrno(0)}, "default action"},
		{"badArchAction Trace", seccomp.Policy{Arches: x64, BadArchAction: seccomp.ActTrace(1)}, "badArchAction"},
		{"missing argument", seccomp.Policy{Arches: x64, Rules: []seccomp.Rule{
			{Syscall: "close", Action: seccomp.ActLog, Conds: []seccomp.Cond{{Arg: 3, Op: seccomp.OpEqual}}},
		}}, "rule 0 (close)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Marshal(&tt.p, MarshalOptions{Name: "x"})
			if !errors.Is(err, seccomp.ErrNotRepresentable) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Marshal: %v", err)
			}
		})
	}

	if _, err := Marshal(&seccomp.Policy{Arches: x64}, MarshalOptions{Name: "Not A Label"}); err == nil {
		t.Fatal("a name that is not a DNS label")
	}
}
