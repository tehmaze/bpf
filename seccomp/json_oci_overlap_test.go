package seccomp

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// overlapPolicy has overlapping rules with different actions on socket,
// setns and personality. It is also a profile of the runtime oracle.
func overlapPolicy() *Policy {
	return &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchAARCH64, ArchX86_64, ArchARM}, Rules: []Rule{
		{Syscall: "socket", Action: ActAllow},
		{Syscall: "socket", Action: ActErrno(22), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 16}, {Arg: 2, Op: OpEqual, Value: 9}}},
		{Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 40}}},
		{Syscall: "setns", Action: ActErrno(1)},
		{Syscall: "setns", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 0x40000000}}},
		{Syscall: "personality", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpLessThan, Value: 16}}},
		{Syscall: "personality", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 8}}},
		{Syscall: "getpid", Action: ActAllow},
	}}
}

// TestMarshalOCIOverlap checks that MarshalOCI writes overlapping rules so
// that no two entries with different actions match one call (libseccomp
// would not pick the more restrictive one), with the same filter.
func TestMarshalOCIOverlap(t *testing.T) {
	p := overlapPolicy()
	data, err := p.MarshalOCI()
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseOCI(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOCIOverlap(q.Arches, q.Rules); err != nil {
		t.Errorf("rules still overlap: %v\n%s", err, data)
	}
	opts := CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp}
	a, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := q.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	if eq, w, err := Equivalent(a, b); err != nil || !eq {
		t.Fatalf("written profile differs (%v) at %+v:\n%s", err, w, data)
	}
	count := map[string]int{}
	for _, r := range q.Rules {
		count[r.Syscall+" "+r.Action.String()]++
		for i, c := range r.Conds {
			for _, d := range r.Conds[i+1:] {
				if c.Arg == d.Arg {
					t.Errorf("%s has two conditions on argument %d, which libseccomp refuses", r.Syscall, c.Arg)
				}
			}
		}
	}
	// The unconditional ERRNO of setns leaves nothing of its ALLOW.
	if count["setns ALLOW"] != 0 || count["setns ERRNO(1)"] != 1 {
		t.Errorf("setns entries: %v", count)
	}
	if n := count["socket ALLOW"]; n == 0 || n > 10 {
		t.Errorf("socket ALLOW written as %d entries:\n%s", n, data)
	}
	if count["getpid ALLOW"] != 1 {
		t.Errorf("getpid entries: %v", count)
	}
	again, err := q.MarshalOCI()
	if err != nil || string(again) != string(data) {
		t.Errorf("rewritten profile does not marshal to itself: %v\n%s\n%s", err, data, again)
	}
}

func TestMarshalOCIOverlapRefused(t *testing.T) {
	podman, err := os.ReadFile("testdata/containers/containers-common-seccomp.arm64.nocaps.oci.json")
	if err != nil {
		t.Fatal(err)
	}
	podmanPolicy, err := ParseOCI(podman)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		p    *Policy
	}{
		{
			// On i386 libseccomp folds both into socketcall(SYS_SOCKET)
			// and drops the conditions on argument 0.
			name: "i386 socketcall",
			p: &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64, ArchI386}, Rules: []Rule{
				{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}},
				{Syscall: "socket", Action: ActErrno(13), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 2}}},
			}},
		},
		{
			// Disjoint in 64 bits, the same value in the 32 bits arm compares.
			name: "32-bit ABI",
			p: &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchAARCH64, ArchARM}, Rules: []Rule{
				{Syscall: "personality", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1 << 32}}},
				{Syscall: "personality", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 0}}},
			}},
		},
		{
			// A 64-bit "!= 16" against 32-bit "== 40": exact only in
			// hundreds of entries.
			name: "containers-common",
			p:    podmanPolicy,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if data, err := tc.p.MarshalOCI(); !errors.Is(err, ErrNotRepresentable) {
				t.Errorf("err = %v, want ErrNotRepresentable\n%s", err, data)
			} else {
				t.Log(err)
			}
		})
	}
}

func TestCondsOf(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  cubes
		want int
	}{
		{"all", fullSet, 1},
		{"not 7", condSet(Cond{Op: OpNotEqual, Value: 7}), 1},
		{"below 16", condSet(Cond{Op: OpLessThan, Value: 16}), 1},
		{"from 41", condSet(Cond{Op: OpGreaterEqual, Value: 41}), 1},
		{"not 16 or 40", fullSet.mustMinus(cubes{{^uint64(0), 16}, {^uint64(0), 40}}), 7}, // <=15, 17, 18-19, 20-23, 24-31, 32-39, >=41
	} {
		got := condsOf(0, tc.set)
		if len(got) != tc.want {
			t.Errorf("%s: %d condition lists, want %d: %v", tc.name, len(got), tc.want, got)
		}
		var back cubes
		for _, l := range got {
			b, ok := boxOf(l, condSet)
			if !ok {
				t.Fatal("too big")
			}
			back = append(back, b.get(0)...)
		}
		if !back.equal(tc.set) {
			t.Errorf("%s: conditions %v do not give the set back", tc.name, got)
		}
	}
}
