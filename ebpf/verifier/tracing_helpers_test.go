package verifier

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// traceHelperKinds are the attach kinds of helpers.tsv whose programs
// Verify judges, all offered the helpers of traceHelpers, tp_btf ones
// without those of rawTPDeniedHelpers.
var traceHelperKinds = []string{"fentry", "fexit", "lsm", "tp_btf"}

// TestTraceHelpersCallable checks traceHelpers against the helper probes of
// testdata/oracle/helpers.tsv: on every release that judges tracing and LSM
// programs, a helper the verifier offers must be one the kernel lets
// fentry, fexit, lsm and tp_btf programs call.
func TestTraceHelpersCallable(t *testing.T) {
	f, err := os.Open("testdata/oracle/helpers.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var releases []bpf.KernelVersion
	rows := map[string][]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if cols[0] == "#kind" {
			for _, r := range cols[2:] {
				var v bpf.KernelVersion
				if _, err := fmt.Sscanf(r, "%d.%d", &v.Major, &v.Minor); err != nil {
					t.Fatalf("release %q: %v", r, err)
				}
				releases = append(releases, v)
			}
			continue
		}
		rows[cols[0]+":"+cols[1]] = cols[2:]
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	first := bpf.KernelVersion{Major: 5, Minor: 10}
	for name, since := range traceHelpers {
		for _, kind := range traceHelperKinds {
			if kind == "tp_btf" && rawTPDeniedHelpers[name] {
				continue
			}
			cells, ok := rows[kind+":"+name]
			if !ok {
				t.Errorf("%s: no probe of %s programs", name, kind)
				continue
			}
			for i, v := range releases {
				if !v.AtLeast(first) || !since.IsZero() && !v.AtLeast(since) {
					continue
				}
				if cells[i] != "y" {
					t.Errorf("%s offered to %s programs on %d.%d, which the probe records as %q",
						name, kind, v.Major, v.Minor, cells[i])
				}
			}
		}
	}
}
