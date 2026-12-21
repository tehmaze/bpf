package tetragon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadDiffPolicy(t *testing.T, name string) *Policy {
	t.Helper()

	path := filepath.Join("testdata", "diff", name)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	ps, err := Parse(data, ParseOptions{File: path})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	if len(ps) != 1 {
		t.Fatalf("%s: %d policies", name, len(ps))
	}

	return ps[0]
}

func diffOf(t *testing.T, a, b string, opts DiffOptions) *DiffReport {
	t.Helper()

	r, err := Diff(loadDiffPolicy(t, a), loadDiffPolicy(t, b), opts)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

func TestDiff(t *testing.T) {
	tests := []struct {
		name  string
		a, b  string
		same  bool
		diffs []string // dimensions every listed one of which some counterexample has
	}{
		{"identical", "openat.yaml", "openat.yaml", true, nil},
		{"extra value", "openat.yaml", "openat-two-values.yaml", false, []string{DiffPosted, DiffAction, DiffKilled}},
		{"equal flipped to not equal", "openat.yaml", "openat-not-equal.yaml", false, []string{DiffPosted, DiffKilled}},
		{"sigkill added", "openat-post.yaml", "openat.yaml", false, []string{DiffAction, DiffKilled, DiffSignal}},
		{"prefix against equal", "openat.yaml", "openat-prefix.yaml", false, []string{DiffKilled}},
		{"values against range", "size-equal.yaml", "size-range.yaml", true, nil},
		{"range widened", "size-range.yaml", "size-range-wide.yaml", false, []string{DiffKilled}},
		{"greater than boundary", "size-gt.yaml", "size-gt-eq.yaml", false, []string{DiffKilled}},
		{"hook missing", "two-hooks.yaml", "one-hook.yaml", false, []string{DiffPosted}},
		{"hook added", "one-hook.yaml", "two-hooks.yaml", false, []string{DiffPosted}},
		{"binary and argument together", "openat-binary.yaml", "openat-binary-passwd.yaml", false, []string{DiffKilled}},
		{"pid", "openat-pid.yaml", "openat-pid-other.yaml", false, []string{DiffKilled}},
		{"capability", "openat-caps.yaml", "openat-caps-net.yaml", false, []string{DiffKilled}},
		{"namespace", "openat-ns.yaml", "openat-ns-other.yaml", false, []string{DiffKilled}},
		{"selector order irrelevant when exclusive", "openat-reordered.yaml", "openat-reordered-b.yaml", true, nil},
		{"unsynthesizable filter, process filter differs", "sock-curl.yaml", "sock-wget.yaml", false, []string{DiffKilled}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := loadDiffPolicy(t, tt.a), loadDiffPolicy(t, tt.b)

			r, err := Diff(a, b, DiffOptions{})
			if err != nil {
				t.Fatal(err)
			}

			if r.Generated == 0 {
				t.Fatal("no events generated")
			}

			if r.Same != tt.same {
				t.Fatalf("Same = %v, want %v; counterexamples: %v", r.Same, tt.same, describe(r))
			}

			if tt.same != (len(r.Counterexamples) == 0) {
				t.Fatalf("Same disagrees with the counterexamples")
			}

			var got []string

			for _, c := range r.Counterexamples {
				got = append(got, c.Diffs...)
			}

			for _, want := range tt.diffs[:min(1, len(tt.diffs))] {
				if !slices.Contains(got, want) {
					t.Errorf("no counterexample differs in %q; got %v", want, describe(r))
				}
			}

			// Every counterexample must reproduce when its event is
			// evaluated again with each policy.
			ea, _ := NewEvaluator(a)
			eb, _ := NewEvaluator(b)

			for _, c := range r.Counterexamples {
				va, err := ea.Evaluate(c.Event)
				if err != nil {
					t.Fatal(err)
				}

				vb, err := eb.Evaluate(c.Event)
				if err != nil {
					t.Fatal(err)
				}

				oa, ob := outcomeOf(va), outcomeOf(vb)
				if oa != c.A || ob != c.B {
					t.Errorf("counterexample does not reproduce: A %v vs %v, B %v vs %v", oa, c.A, ob, c.B)
				}

				if d := oa.Compare(ob); !slices.Equal(d, c.Diffs) || len(d) == 0 {
					t.Errorf("Diffs = %v, evaluation differs in %v", c.Diffs, d)
				}
			}
		})
	}
}

func describe(r *DiffReport) []string {
	var out []string

	for _, c := range r.Counterexamples {
		out = append(out, strings.Join(c.Diffs, "+")+" on "+strings.Join(c.Changes, "; "))
	}

	return out
}

func TestDiffSigkillCounterexample(t *testing.T) {
	r := diffOf(t, "openat-post.yaml", "openat.yaml", DiffOptions{})

	for _, c := range r.Counterexamples {
		if c.B.Killed && !c.A.Killed && c.B.Action == ActionSigkill && c.A.Action == ActionPost {
			return
		}
	}

	t.Fatalf("no counterexample where only B kills: %v", describe(r))
}

func TestDiffSkipsSock(t *testing.T) {
	r := diffOf(t, "sock-curl.yaml", "sock-wget.yaml", DiffOptions{})

	if len(r.SkippedDims) == 0 || !strings.Contains(r.SkippedDims[0], "sock") {
		t.Fatalf("SkippedDims = %v, want the sock filter", r.SkippedDims)
	}

	if r.Same {
		t.Fatal("the binaries differ and must still be found")
	}
}

func TestDiffCap(t *testing.T) {
	r := diffOf(t, "size-equal.yaml", "size-range.yaml", DiffOptions{MaxPerIdentity: 3})

	if r.Generated != 3 {
		t.Fatalf("Generated = %d, want 3", r.Generated)
	}

	if !r.Capped {
		t.Fatal("Capped must be set when the cap cuts the search short")
	}

	if len(r.Notes) == 0 {
		t.Fatal("a capped search must say so")
	}
}

func TestDiffNil(t *testing.T) {
	if _, err := Diff(nil, nil, DiffOptions{}); err == nil {
		t.Fatal("want an error")
	}
}
