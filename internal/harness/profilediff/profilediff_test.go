package profilediff_test

import (
	"reflect"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/profilediff"
	"github.com/tehmaze/bpf/support/kernel"
)

func TestGroupMergesScopes(t *testing.T) {
	ds := []kernel.Difference{
		{Key: "isa:may_goto", A: kernel.Absent, B: kernel.Present},
		{Key: "helper:loop", A: kernel.Absent, B: kernel.Present},
		{Key: "helper:xdp:loop", A: kernel.Absent, B: kernel.Present},
		{Key: "helper:sched_cls:loop", A: kernel.Absent, B: kernel.Present},
		{Key: "helper:xdp:redirect", A: kernel.Present, B: kernel.Absent},
		{Key: "syscall:x86_64:clone3", A: kernel.Absent, B: kernel.Present},
		{Key: "syscall:i386:clone3", A: kernel.Absent, B: kernel.Present},
		{Key: "limit:tail_calls", A: kernel.Present, B: kernel.Present, AValue: 32, BValue: 33},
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
	c := profilediff.Change{Category: "helper", Name: "loop", From: kernel.Absent, To: kernel.Present, Scope: []string{"a", "b", "c", "d"}}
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
		from, to                         kernel.State
		backported, removed, decidedOnly bool
	}{
		{kernel.Absent, kernel.Present, true, false, true},
		{kernel.Present, kernel.Absent, false, true, true},
		{kernel.Unknown, kernel.Present, false, false, false},
		{kernel.Present, kernel.Unknown, false, false, false},
		{kernel.Present, kernel.Present, false, false, true},
	} {
		c := profilediff.Change{From: tc.from, To: tc.to}
		if c.Backported() != tc.backported || c.Removed() != tc.removed || c.Decided() != tc.decidedOnly {
			t.Errorf("%v -> %v: backported %v removed %v decided %v", tc.from, tc.to, c.Backported(), c.Removed(), c.Decided())
		}
	}
}
