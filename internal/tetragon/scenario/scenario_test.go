package scenario

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	t.Run("defaults and fields", func(t *testing.T) {
		s, err := Parse([]byte(`
name: demo
agent_args: [--disable-kprobe-multi]
settle: 2s
steps:
  - name: a
    args: [open, /x]
  - name: b
    bin: /opt/tvm/other/tvw
    args: [unlink, /x]
    uid: 1000
    after: 1s
    timeout: 3s
`))
		if err != nil {
			t.Fatal(err)
		}
		if s.Settle.Std() != 2*time.Second || s.Drain.Std() != DefaultDrain {
			t.Errorf("settle %v drain %v", s.Settle.Std(), s.Drain.Std())
		}
		if len(s.AgentArgs) != 1 || s.AgentArgs[0] != "--disable-kprobe-multi" {
			t.Errorf("agent_args = %v", s.AgentArgs)
		}
		a, b := s.Steps[0], s.Steps[1]
		if a.Bin != HelperPaths[0] || a.After.Std() != DefaultAfter || a.Timeout.Std() != DefaultTimeout {
			t.Errorf("step a defaults: %+v", a)
		}
		if b.Bin != "/opt/tvm/other/tvw" || b.UID == nil || *b.UID != 1000 || b.After.Std() != time.Second || b.Timeout.Std() != 3*time.Second {
			t.Errorf("step b: %+v", b)
		}
	})

	for _, tc := range []struct {
		name, doc, want string
	}{
		{"empty", "", "empty document"},
		{"unknown key", "name: x\nsteps: [{name: a, args: [noop]}]\nbogus: 1\n", "bogus"},
		{"unknown step key", "name: x\nsteps: [{name: a, args: [noop], bogus: 1}]\n", "bogus"},
		{"no name", "steps: [{name: a, args: [noop]}]\n", "name is empty"},
		{"no steps", "name: x\n", "no steps"},
		{"duplicate step", "name: x\nsteps: [{name: a, args: [noop]}, {name: a, args: [noop]}]\n", "duplicate step"},
		{"foreign binary", "name: x\nsteps: [{name: a, bin: /bin/sh, args: [noop]}]\n", "not one of"},
		{"no args", "name: x\nsteps: [{name: a}]\n", "no args"},
		{"bad duration", "name: x\nsettle: soon\nsteps: [{name: a, args: [noop]}]\n", "duration"},
		{"negative duration", "name: x\nsettle: -1s\nsteps: [{name: a, args: [noop]}]\n", "negative"},
		{"parent without a name", "name: x\nparents: [{}]\nsteps: [{name: a, args: [noop]}]\n", "parent 1 has no name"},
		{"duplicate parent", "name: x\nparents: [{name: p}, {name: p}]\nsteps: [{name: a, args: [noop]}]\n", "duplicate parent"},
		{"foreign parent binary", "name: x\nparents: [{name: p, bin: /bin/sh}]\nsteps: [{name: a, args: [noop]}]\n", "not one of"},
		{"unknown parent", "name: x\nsteps: [{name: a, parent: p, args: [noop]}]\n", "no parent"},
		{"early without a parent", "name: x\nsteps: [{name: a, early: true, args: [noop]}]\n", "early needs a parent"},
		{"two documents", "name: x\nsteps: [{name: a, args: [noop]}]\n---\nname: y\n", "more than one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestJSONRoundTrip(t *testing.T) {
	s, err := Parse([]byte("name: x\nsteps:\n  - {name: a, args: [open, /x], uid: 5}\n"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Steps[0].Timeout != s.Steps[0].Timeout || *back.Steps[0].UID != 5 || back.Steps[0].Bin != s.Steps[0].Bin {
		t.Errorf("round trip changed the step: %+v vs %+v", back.Steps[0], s.Steps[0])
	}
}
