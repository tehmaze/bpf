package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/tetragon"
)

func runTest(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		c           common
		allPolicies bool
		verbose     bool
		explain     bool
	)

	fs := flag.NewFlagSet("bpf-tracing test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, true)
	fs.BoolVar(&allPolicies, "all-policies", false, "check exported events against every policy")
	fs.BoolVar(&verbose, "v", false, "print every event")
	fs.BoolVar(&explain, "explain", false, "print the explanation of each failure")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	policies, evs, code := prepare(&c, fs, stdin, stderr)
	if code != exitOK {
		return code
	}

	t := tester{
		policies: policies,
		evs:      evs.evals,
		all:      allPolicies,
		verbose:  verbose,
		explain:  explain,
		out:      stdout,
	}

	for _, l := range evs.events {
		if err := t.check(l); err != nil {
			say(stderr, "bpf-tracing: %s: %v\n", l.where(), err)

			return exitUsage
		}
	}

	say(stdout, "%d events, %d passed, %d failed, ", len(evs.events), t.passed, t.failed)

	if t.unknown > 0 {
		say(stdout, "%d unknown, ", t.unknown)
	}

	say(stdout, "%d skipped\n", t.skipped)

	if t.failed+t.unknown > 0 {
		return exitError
	}

	return exitOK
}

// prepared is what test, explain and coverage start from.
type prepared struct {
	events []loaded
	evals  []*tetragon.Evaluator
}

// prepare checks the flags and loads the policies and events.
func prepare(c *common, fs *flag.FlagSet, stdin io.Reader, stderr io.Writer) ([]*tetragon.Policy, *prepared, int) {
	if err := c.check(true); err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return nil, nil, exitUsage
	}

	if fs.NArg() == 0 {
		say(stderr, "bpf-tracing: no events files\n")

		return nil, nil, exitUsage
	}

	policies, ok := loadPolicies(c, stderr)
	if !ok {
		return nil, nil, exitUsage
	}

	events, ok := loadEvents(c, fs.Args(), stdin, stderr)
	if !ok {
		return nil, nil, exitUsage
	}

	evals, ok := evaluators(policies, tetragon.EvalOptions{NoKprobeMulti: c.noKprobeMulti, NoUprobeMulti: c.noUprobeMulti}, stderr)
	if !ok {
		return nil, nil, exitUsage
	}

	return policies, &prepared{events: events, evals: evals}, exitOK
}

type tester struct {
	policies []*tetragon.Policy
	evs      []*tetragon.Evaluator

	// sessions has one session per input file: the changes filters depend
	// on the events of the same process before.
	sessions sessions
	all      bool
	verbose  bool
	explain  bool
	out      io.Writer

	passed, failed, unknown, skipped int
}

// check evaluates one event and compares it with what it expects.
//
// The event belongs to the policies that its expectation names, or to all of
// them. Tetragon attaches every hook on its own, so the event passes when the
// verdict of any hook of those policies agrees with it.
func (t *tester) check(l loaded) error {
	obs := l.ev.Observed
	if obs == nil {
		t.skip(l, "no expectation")

		return nil
	}

	var verdicts []*tetragon.Verdict

	for i, e := range t.evs {
		if obs.PolicyName != "" && !t.all && t.policies[i].Name != obs.PolicyName {
			continue
		}

		vs, err := e.EvaluateAllIn(t.sessions.of(l.ev), l.ev)
		if err != nil {
			return err
		}

		verdicts = append(verdicts, vs...)
	}

	if len(verdicts) == 0 {
		t.skip(l, "policy "+obs.PolicyName+" is not under test")

		return nil
	}

	// A hook that does not match the event is only an answer when no hook
	// does.
	if hooked := slices.DeleteFunc(slices.Clone(verdicts), func(v *tetragon.Verdict) bool { return v.Hook == nil }); len(hooked) > 0 {
		verdicts = hooked
	} else if t.all && !t.named(obs.PolicyName) {
		t.skip(l, "no hook of any policy matches")

		return nil
	}

	var (
		first []string
		why   []string
	)

	best := verdicts[0]

	for i, v := range verdicts {
		if len(v.Unknown) > 0 {
			why, best = append(why, v.Unknown...), v

			continue
		}

		d := differences(l, v)
		if len(d) == 0 {
			t.passed++

			if t.verbose {
				say(t.out, "ok   %s\n", l.label())
			}

			return nil
		}

		if len(why) == 0 && (i == 0 || (v.Posted && !best.Posted)) {
			first, best = d, v
		}
	}

	if len(why) > 0 {
		// A hook whose verdict is not known may be the one that agrees.
		t.unknown++

		say(t.out, "UNKNOWN %s: %s\n", l.label(), strings.Join(why, "; "))
	} else {
		t.failed++

		say(t.out, "FAIL %s: %s\n", l.label(), strings.Join(first, "; "))
	}

	if t.explain {
		for _, line := range explainLines(best) {
			say(t.out, "    %s\n", line)
		}
	}

	return nil
}

func (t *tester) named(name string) bool {
	return slices.ContainsFunc(t.policies, func(p *tetragon.Policy) bool { return p.Name == name })
}

func (t *tester) skip(l loaded, why string) {
	t.skipped++

	if t.verbose {
		say(t.out, "skip %s: %s\n", l.label(), why)
	}
}

func explainLines(v *tetragon.Verdict) []string {
	var sb strings.Builder

	_ = v.Explain(&sb)

	return strings.Split(strings.TrimRight(sb.String(), "\n"), "\n")
}

// differences lists where the verdict departs from the expectation of the
// event, as "name: want X, got Y".
func differences(l loaded, v *tetragon.Verdict) []string {
	if l.fixture {
		return fixtureDifferences(l.ev.Observed, v)
	}

	return exportDifferences(l.ev.Observed, v)
}

func fixtureDifferences(o *tetragon.Observed, v *tetragon.Verdict) []string {
	var d []string

	if o.PolicyName != "" && o.PolicyName != v.Policy {
		d = append(d, fmt.Sprintf("policy: want %s, got %s", o.PolicyName, v.Policy))
	}

	if o.Selector != nil && *o.Selector != v.Selector {
		d = append(d, fmt.Sprintf("selector: want %s, got %s", selectorName(*o.Selector), selectorName(v.Selector)))
	}

	if len(o.Actions) > 0 {
		if !slices.Equal(withoutPost(o.Actions), withoutPost(actionNames(v.Actions))) {
			d = append(d, fmt.Sprintf("actions: want %v, got %v", o.Actions, actionNames(v.Actions)))
		}
	}

	if o.Posted != v.Posted {
		d = append(d, fmt.Sprintf("posted: want %t, got %t", o.Posted, v.Posted))
	}

	if o.Killed && !v.Killed {
		d = append(d, "killed: want true, got false")
	}

	if o.Errno != 0 {
		got := int32(0)
		if v.Override {
			got = max(v.Errno, -v.Errno)
		}

		if got != o.Errno {
			d = append(d, fmt.Sprintf("errno: want %d, got %d", o.Errno, got))
		}
	}

	return d
}

func exportDifferences(o *tetragon.Observed, v *tetragon.Verdict) []string {
	var d []string

	if want, ok := tetragon.ExportAction(o.Action); ok {
		got := v.Action
		if got == "" && v.Posted {
			got = tetragon.ActionPost
		}

		if want != got {
			d = append(d, fmt.Sprintf("action: want %s, got %s", want, nameOrNone(got)))
		}
	}

	if o.Posted && !v.Posted {
		d = append(d, "posted: want true, got false")
	}

	return d
}

func selectorName(i int) string {
	if i < 0 {
		return "none"
	}

	return fmt.Sprint(i)
}

func nameOrNone(a tetragon.ActionName) string {
	if a == "" {
		return "none"
	}

	return string(a)
}

// withoutPost drops Post: a posted event runs it whether or not the policy
// lists it, and the posted check covers it.
func withoutPost(as []tetragon.ActionName) []tetragon.ActionName {
	return slices.DeleteFunc(slices.Clone(as), func(a tetragon.ActionName) bool { return a == tetragon.ActionPost })
}

func actionNames(as []tetragon.Action) []tetragon.ActionName {
	var out []tetragon.ActionName

	for _, a := range as {
		out = append(out, a.Name)
	}

	return out
}
