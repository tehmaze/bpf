//go:build linux

package loadcheck_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/support/kernel"
)

// probeHelper finds out whether the kernel has the helper with the given ID
// with the code of loadcheck.Probe: it calls the helper, with garbage
// arguments, from every program type until one lets the verifier reach the
// call and look at the arguments. A verifier that says "invalid func" has
// never heard of the ID.
func probeHelper(t testing.TB, id int32) helperProbe {
	t.Helper()
	out, err := loadcheck.ProbeHelperGlobal(id)
	if err != nil {
		t.Skipf("harness: %v", err)
	}
	switch out.State {
	case kernel.Present:
		return helperProbe{verdict: loadcheck.VerdictPresent, detail: out.Why}
	case kernel.Absent:
		return helperProbe{verdict: loadcheck.VerdictAbsent, detail: out.Why}
	}
	return helperProbe{verdict: loadcheck.VerdictInconclusive, detail: out.Why}
}

type helperProbe struct {
	verdict string
	detail  string
}

// reAbsent is the verifier's answer to a helper ID it has no entry for,
// whatever the program type.
var reAbsent = regexp.MustCompile(`invalid func`)

// TestOracleHelpers is the Phase 8c oracle for the helper table: each
// helper of ebpf.HelperSince must exist on the running kernel iff the
// kernel is at least as new as the table says.
func TestOracleHelpers(t *testing.T) {
	needEBPF(t)
	k := runningKernel()
	var counts = map[string]int{}
	for id := int32(1); id < 1000; id++ {
		name, ok := ebpf.HelperName(id)
		if !ok {
			continue
		}
		since, _ := ebpf.HelperSince(id)
		p := probeHelper(t, id)
		counts[p.verdict]++
		rec := loadcheck.Record{
			Suite: "helper", Feature: "helper:" + name,
			Since: since.String(), Expected: expectation(since, k),
			Verdict: p.verdict, Detail: fmt.Sprintf("id %d: %s", id, p.detail),
		}
		if record(t, rec) {
			t.Errorf("helper %s (%d): library says since %v, kernel %v says %s: %s", name, id, since, k, p.verdict, p.detail)
		}
	}
	t.Logf("helpers on kernel %v: %v", k, counts)
	if counts[loadcheck.VerdictInconclusive] > counts[loadcheck.VerdictPresent]/4+counts[loadcheck.VerdictAbsent] {
		t.Errorf("too many helpers are inconclusive: %v", counts)
	}
}

// TestOracleHelperUnknownID checks the classification itself: an ID no
// kernel has must come out absent, and its log is the signature of absence.
func TestOracleHelperUnknownID(t *testing.T) {
	needEBPF(t)
	prog := []ebpf.Instruction{ebpf.CallImm(99999), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	res, err := load(t, "", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: prog})
	if err != nil {
		t.Fatal(err)
	}
	if res.Loaded || !reAbsent.MatchString(res.Log) {
		t.Errorf("helper 99999: loaded=%v, log:\n%s", res.Loaded, res.Log)
	}
	// And a helper every kernel has, for the other side.
	prog = []ebpf.Instruction{ebpf.CallImm(7), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	res, err = load(t, "known", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: prog})
	if err != nil || !res.Loaded {
		t.Errorf("get_prandom_u32: %v loaded=%v\n%s", err, res.Loaded, res.Log)
	}
}
