package tracingpolicy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// coverIt evaluates events against p and returns the coverage report.
func coverIt(t *testing.T, p *Policy, events ...*Event) *CoverageReport {
	t.Helper()

	r, err := CoverageOf(p, nil, events)
	if err != nil {
		t.Fatalf("CoverageOf: %v", err)
	}

	return r
}

// hitsOf returns the hits of the item with the given kind and path, and
// fails when there is none. A path can carry several items (the members of a
// list); what narrows the choice when it is not empty.
func hitsOf(t *testing.T, r *CoverageReport, kind, path, what string) int {
	t.Helper()

	for _, it := range r.Items {
		if (kind == "" || it.Kind == kind) && it.Path == path && (what == "" || it.What == what) {
			return it.Hits
		}
	}

	t.Fatalf("no %s item at %s (%q); items: %+v", kind, path, what, r.Items)

	return 0
}

func coverageGolden(t *testing.T, name string, write func(*bytes.Buffer) error) {
	t.Helper()

	var buf bytes.Buffer
	if err := write(&buf); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join("testdata", "coverage", name)

	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}

	if string(want) != buf.String() {
		t.Errorf("output differs from %s:\n--- got\n%s--- want\n%s", path, buf.String(), want)
	}
}

// coverPolicy is a policy of a file hook with two selectors, a return probe
// and a tracepoint, with source positions.
func coverPolicy() *Policy {
	at := func(l int) Pos { return Pos{File: "p.yaml", Line: l, Column: 3} }

	h := kprobe("security_file_permission", []Arg{arg(0, "file")},
		&Selector{
			Label:           "secrets",
			MatchBinaries:   []BinaryFilter{{Operator: OpIn, Values: []string{"/usr/bin/cat", "/usr/bin/less"}, Pos: at(10)}},
			MatchArgs:       []ArgFilter{{Operator: OpEqual, Values: []string{"/etc/shadow", "/etc/passwd"}, Pos: at(12)}},
			MatchReturnArgs: []ArgFilter{{Operator: OpLessThan, Values: []string{"0"}, Pos: at(14)}},
			MatchActions:    []Action{{Name: ActionPost, Written: "Post", Pos: at(16)}},
			MatchReturnActions: []Action{
				{Name: ActionSigkill, Written: "Sigkill", Pos: at(18)},
			},
			Pos: at(9),
		},
		&Selector{
			MatchBinaries: []BinaryFilter{{Operator: OpNotIn, Values: []string{"/usr/bin/vim"}, Pos: at(22)}},
			MatchArgs:     []ArgFilter{{Operator: OpNotPrefix, Values: []string{"/tmp/", "/run/"}, Pos: at(24)}},
			MatchActions:  []Action{{Name: ActionNoPost, Written: "NoPost", Pos: at(26)}},
			Pos:           at(21),
		})
	h.Return = true
	h.ReturnArg = &Arg{Index: 0, Type: "int"}
	h.Pos = at(5)

	tp := tracepoint("sched", "sched_process_exit", nil)
	tp.Pos = at(30)

	return policyOf("watch", h, tp)
}
