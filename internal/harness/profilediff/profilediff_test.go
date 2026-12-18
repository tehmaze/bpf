package profilediff_test

import (
	"reflect"
	"testing"

	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/harness/profilediff"
)

func TestGroupMergesScopes(t *testing.T) {
	ds := []features.Difference{
		{Key: "isa:may_goto", A: features.Absent, B: features.Present},
		{Key: "helper:loop", A: features.Absent, B: features.Present},
		{Key: "helper:xdp:loop", A: features.Absent, B: features.Present},
		{Key: "helper:sched_cls:loop", A: features.Absent, B: features.Present},
		{Key: "helper:xdp:redirect", A: features.Present, B: features.Absent},
		{Key: "syscall:x86_64:clone3", A: features.Absent, B: features.Present},
		{Key: "syscall:i386:clone3", A: features.Absent, B: features.Present},
		{Key: "limit:tail_calls", A: features.Present, B: features.Present, AValue: 32, BValue: 33},
	}
	got := profilediff.Group(ds)
	var lines []string
	for _, c := range got {
		lines = append(lines, c.String())
	}
	want := []string{
		"isa may_goto: absent -> present",
		"helper loop: absent -> present (sched_cls, xdp)",
		"helper redirect: present -> absent (xdp)",
		"syscall clone3: absent -> present (i386, x86_64)",
		"limit tail_calls: 32 -> 33",
	}
	if !reflect.DeepEqual(lines, want) {
		t.Errorf("got\n  %q\nwant\n  %q", lines, want)
	}
}

func TestFormatCutsLongScopes(t *testing.T) {
	c := profilediff.Change{Category: "helper", Name: "loop", From: features.Absent, To: features.Present, Scope: []string{"a", "b", "c", "d"}}
	if got, want := c.Format(2), "helper loop: absent -> present (a, b, and 2 more)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := c.Format(4), "helper loop: absent -> present (a, b, c, d)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := c.Key(); got != "helper:loop" {
		t.Errorf("Key = %q", got)
	}
}

func TestChangeKinds(t *testing.T) {
	for _, tc := range []struct {
		from, to                         features.State
		backported, removed, decidedOnly bool
	}{
		{features.Absent, features.Present, true, false, true},
		{features.Present, features.Absent, false, true, true},
		{features.Unknown, features.Present, false, false, false},
		{features.Present, features.Unknown, false, false, false},
		{features.Present, features.Present, false, false, true},
	} {
		c := profilediff.Change{From: tc.from, To: tc.to}
		if c.Backported() != tc.backported || c.Removed() != tc.removed || c.Decided() != tc.decidedOnly {
			t.Errorf("%v -> %v: backported %v removed %v decided %v", tc.from, tc.to, c.Backported(), c.Removed(), c.Decided())
		}
	}
}
