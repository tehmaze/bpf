//go:build linux

package loadcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/kernel"
)

// This file gives the tests of package loadcheck_test (the oracles) access to
// the shared probe code.

// ISACheck is one of the instruction set checks of the Phase 8c oracle.
type ISACheck struct {
	Name    string
	Prog    []ebpf.Instruction
	Control []ebpf.Instruction
	Maps    []MapSpec
}

// ISAChecks returns the checks that the library's verifier predicts a
// release for: the ones of the first oracle.
func ISAChecks() []ISACheck {
	var out []ISACheck
	for _, c := range isaChecks() {
		if c.legacy {
			out = append(out, ISACheck{Name: c.name, Prog: c.prog, Control: c.control, Maps: c.maps})
		}
	}
	return out
}

// ISAOutcome is what the shared probe made of a check.
type ISAOutcome struct {
	State kernel.State

	// Why is the classifier's reason for the state.
	Why string

	// Detail is the last error of the verifier, or the errno.
	Detail string

	// Result and ControlResult are the kernel's answers to the program and
	// to the control (zero when the program loaded).
	Result        Result
	ControlResult Result
}

// RunISACheck runs the check of that name with the code of [Probe].
func RunISACheck(name string) (ISAOutcome, error) {
	for _, c := range isaChecks() {
		if c.name != name {
			continue
		}
		p := newProber(context.Background(), ProbeOptions{})
		out, err := p.runISA(c)
		if err != nil {
			return ISAOutcome{}, err
		}
		v := classify(out.Record)
		return ISAOutcome{
			State: v.State, Why: v.Why, Detail: lastError(out.Result),
			Result: out.Result, ControlResult: out.ControlResult,
		}, nil
	}
	return ISAOutcome{}, fmt.Errorf("no instruction set check %q", name)
}

// lastError is the last error of a verifier log, or the errno.
func lastError(res Result) string {
	if n := len(res.Errors); n > 0 {
		return res.Errors[n-1].String()
	}
	return res.Errno.Error()
}

// HelperOutcome is what the shared probe made of a helper ID.
type HelperOutcome struct {
	State kernel.State
	Why   string
}

// ProbeHelperGlobal finds out whether the kernel has a helper ID, as [Probe]
// does: from every program type in turn, until one decides.
func ProbeHelperGlobal(id int32) (HelperOutcome, error) {
	p := newProber(context.Background(), ProbeOptions{})
	rec, _, err := p.helperGlobal(helperKey(0, id), id, helperTypes())
	if err != nil {
		return HelperOutcome{}, err
	}
	v := classify(rec)
	return HelperOutcome{State: v.State, Why: v.Why}, nil
}

// ProbeRecorded runs [Probe] and returns, with its results, the recordings of
// every probe by file name: the fixtures of testdata/probe.
func ProbeRecorded(ctx context.Context, opts ProbeOptions) (*kernel.Set, *ProbeReport, map[string][]byte, error) {
	if err := availableEBPF(); err != nil {
		return nil, nil, nil, err
	}
	p := newProber(ctx, opts)
	rc := &recorder{seen: map[string]*probeRecord{}}
	p.record = rc.add
	set, report, err := p.run()
	if err != nil {
		return nil, nil, nil, err
	}
	files, err := rc.files(report)
	return set, report, files, err
}

// recorder collects the probe records and merges the ones with the same
// evidence: thousands of helper probes say the same few things.
type recorder struct {
	order []string
	seen  map[string]*probeRecord
}

var (
	reHelperName = regexp.MustCompile(`bpf_\w+#\d+`)
	reUnknownID  = regexp.MustCompile(`unknown#\d+`)
)

// normalize makes the log of a helper probe independent of the helper: the
// classifier looks at the shape of the log, the name only for being a name
// and the ID for being a number.
func normalize(s string) string {
	return reUnknownID.ReplaceAllString(reHelperName.ReplaceAllString(s, "bpf_X#1"), "unknown#1")
}

// merges says which kinds are merged by their evidence.
func merges(kind string) bool { return kind == kindHelper || kind == kindHelperTyp }

func (rc *recorder) add(r probeRecord) {
	if !merges(r.Kind) {
		key := r.Kind + "|" + r.Key
		rc.order = append(rc.order, key)
		rc.seen[key] = &r
		return
	}
	norm := r
	norm.Obs = make([]namedObs, len(r.Obs))
	for i, n := range r.Obs {
		n.Obs.Log = normalize(n.Obs.Log)
		norm.Obs[i] = n
	}
	norm.Key, norm.Why = "", ""
	raw, _ := json.Marshal(norm)
	// Canaries are never merged.
	id := string(raw)
	if r.Key == "helper:99999" {
		id += "|canary"
	}
	if have, ok := rc.seen[id]; ok {
		have.Count++
		if len(have.Keys) < 3 {
			have.Keys = append(have.Keys, r.Key)
		}
		return
	}
	norm.Key, norm.Why = r.Key, r.Why
	norm.Count, norm.Keys = 1, []string{r.Key}
	rc.order = append(rc.order, id)
	rc.seen[id] = &norm
}

// fileOf names the fixture file a kind of record goes to.
func fileOf(kind string) string {
	switch kind {
	case kindObjGet:
		return "mapflag"
	case kindLimit:
		return "limit"
	}
	return kind
}

func (rc *recorder) files(report *ProbeReport) (map[string][]byte, error) {
	by := map[string]*fixture{}
	for _, id := range rc.order {
		r := rc.seen[id]
		name := fileOf(r.Kind)
		f := by[name]
		if f == nil {
			f = &fixture{Kernel: report.Kernel.String(), Release: report.Release}
			by[name] = f
		}
		f.Records = append(f.Records, *r)
	}
	out := map[string][]byte{}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		raw, err := json.MarshalIndent(by[n], "", "  ")
		if err != nil {
			return nil, err
		}
		out[n+".json"] = append(raw, '\n')
	}
	return out, nil
}

// NeverExecute reports whether the execution method of the system call probe
// leaves the call name alone.
func NeverExecute(name string) bool { return neverExecute[name] }
