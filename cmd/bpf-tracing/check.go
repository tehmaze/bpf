package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/tracingpolicy"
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

	say(stdout, "%d events, %d passed, %d failed, %d skipped\n", len(evs.events), t.passed, t.failed, t.skipped)

	if t.failed > 0 {
		return exitError
	}

	return exitOK
}

// prepared is what test, explain and coverage start from.
type prepared struct {
	events []loaded
	evals  []*tracingpolicy.Evaluator
}

// prepare checks the flags and loads the policies and events.
func prepare(c *common, fs *flag.FlagSet, stdin io.Reader, stderr io.Writer) ([]*tracingpolicy.Policy, *prepared, int) {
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

	evals, ok := evaluators(policies, stderr)
	if !ok {
		return nil, nil, exitUsage
	}

	return policies, &prepared{events: events, evals: evals}, exitOK
}

type tester struct {
	policies []*tracingpolicy.Policy
	evs      []*tracingpolicy.Evaluator
	all      bool
	verbose  bool
	explain  bool
	out      io.Writer

	passed, failed, skipped int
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

	var verdicts []*tracingpolicy.Verdict

	for i, e := range t.evs {
		if obs.PolicyName != "" && !t.all && t.policies[i].Name != obs.PolicyName {
			continue
		}

		vs, err := e.EvaluateAll(l.ev)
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
	if hooked := slices.DeleteFunc(slices.Clone(verdicts), func(v *tracingpolicy.Verdict) bool { return v.Hook == nil }); len(hooked) > 0 {
		verdicts = hooked
	} else if t.all && !t.named(obs.PolicyName) {
		t.skip(l, "no hook of any policy matches")

		return nil
	}

	var first []string

	best := verdicts[0]

	for i, v := range verdicts {
		d := differences(l, v)
		if len(d) == 0 {
			t.passed++

			if t.verbose {
				say(t.out, "ok   %s\n", l.label())
			}

			return nil
		}

		if i == 0 || (v.Posted && !best.Posted) {
			first, best = d, v
		}
	}

	t.failed++

	say(t.out, "FAIL %s: %s\n", l.label(), strings.Join(first, "; "))

	if t.explain {
		for _, line := range explainLines(best) {
			say(t.out, "    %s\n", line)
		}
	}

	return nil
}

func (t *tester) named(name string) bool {
	return slices.ContainsFunc(t.policies, func(p *tracingpolicy.Policy) bool { return p.Name == name })
}

func (t *tester) skip(l loaded, why string) {
	t.skipped++

	if t.verbose {
		say(t.out, "skip %s: %s\n", l.label(), why)
	}
}

func explainLines(v *tracingpolicy.Verdict) []string {
	var sb strings.Builder

	_ = v.Explain(&sb)

	return strings.Split(strings.TrimRight(sb.String(), "\n"), "\n")
}

// differences lists where the verdict departs from the expectation of the
// event, as "name: want X, got Y".
func differences(l loaded, v *tracingpolicy.Verdict) []string {
	if l.fixture {
		return fixtureDifferences(l.ev.Observed, v)
	}

	return exportDifferences(l.ev.Observed, v)
}

func fixtureDifferences(o *tracingpolicy.Observed, v *tracingpolicy.Verdict) []string {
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

func exportDifferences(o *tracingpolicy.Observed, v *tracingpolicy.Verdict) []string {
	var d []string

	if want, ok := exportAction(o.Action); ok {
		got := v.Action
		if got == "" && v.Posted {
			got = tracingpolicy.ActionPost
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

func nameOrNone(a tracingpolicy.ActionName) string {
	if a == "" {
		return "none"
	}

	return string(a)
}

// withoutPost drops Post: a posted event runs it whether or not the policy
// lists it, and the posted check covers it.
func withoutPost(as []tracingpolicy.ActionName) []tracingpolicy.ActionName {
	return slices.DeleteFunc(slices.Clone(as), func(a tracingpolicy.ActionName) bool { return a == tracingpolicy.ActionPost })
}

func actionNames(as []tracingpolicy.Action) []tracingpolicy.ActionName {
	var out []tracingpolicy.ActionName

	for _, a := range as {
		out = append(out, a.Name)
	}

	return out
}

var knownActions = []tracingpolicy.ActionName{
	tracingpolicy.ActionPost, tracingpolicy.ActionNoPost, tracingpolicy.ActionSigkill,
	tracingpolicy.ActionSignal, tracingpolicy.ActionOverride, tracingpolicy.ActionGetURL,
	tracingpolicy.ActionDNSLookup, tracingpolicy.ActionTrackSock, tracingpolicy.ActionUntrackSock,
	tracingpolicy.ActionNotifyEnforcer, tracingpolicy.ActionCleanupEnforcerNotification,
	tracingpolicy.ActionSet, tracingpolicy.ActionUpdateState, tracingpolicy.ActionFollowFd,
	tracingpolicy.ActionUnfollowFd, tracingpolicy.ActionCopyFd,
}

// exportAction maps an exported enum name, such as KPROBE_ACTION_SIGKILL or
// TRACEPOINT_ACTION_POST, to the action. It reports false for a name that no
// action has, such as KPROBE_ACTION_UNKNOWN or no name at all.
func exportAction(s string) (tracingpolicy.ActionName, bool) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "KPROBE_ACTION_"), "TRACEPOINT_ACTION_")
	s = strings.ReplaceAll(strings.ToUpper(s), "_", "")

	for _, a := range knownActions {
		if strings.ToUpper(string(a)) == s {
			return a, true
		}
	}

	return "", false
}
