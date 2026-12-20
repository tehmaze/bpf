package main

import (
	"flag"
	"io"

	"github.com/tehmaze/bpf/tracingpolicy"
)

func runExplain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		c     common
		event int
		name  string
	)

	fs := flag.NewFlagSet("bpf-tracing explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, true)
	fs.IntVar(&event, "event", 0, "only the `N`th event, counted from 1")
	fs.StringVar(&name, "name", "", "only the events with this `NAME`")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	_, p, code := prepare(&c, fs, stdin, stderr)
	if code != exitOK {
		return code
	}

	picked := 0

	var ss sessions

	for i, l := range p.events {
		if (event > 0 && i+1 != event) || (name != "" && l.ev.Name != name) {
			// Not shown, but evaluated: it may change the baseline of
			// the events that follow.
			if err := explainEvent(io.Discard, p.evals, ss.of(l.ev), l.ev); err != nil {
				say(stderr, "bpf-tracing: %s: %v\n", l.where(), err)

				return exitUsage
			}

			continue
		}

		picked++

		sayln(stdout, "==", l.label())

		if err := explainEvent(stdout, p.evals, ss.of(l.ev), l.ev); err != nil {
			say(stderr, "bpf-tracing: %s: %v\n", l.where(), err)

			return exitUsage
		}
	}

	if picked == 0 {
		say(stderr, "bpf-tracing: no event matches the selection\n")

		return exitUsage
	}

	return exitOK
}

// explainEvent prints the verdict of every hook of every policy the event
// belongs to; an event that no hook matches gets one line from the first
// policy.
func explainEvent(w io.Writer, evals []*tracingpolicy.Evaluator, s *tracingpolicy.Session, ev *tracingpolicy.Event) error {
	var (
		hooked []*tracingpolicy.Verdict
		none   *tracingpolicy.Verdict
	)

	for _, e := range evals {
		vs, err := e.EvaluateAllIn(s, ev)
		if err != nil {
			return err
		}

		for _, v := range vs {
			if v.Hook == nil {
				if none == nil {
					none = v
				}

				continue
			}

			hooked = append(hooked, v)
		}
	}

	if len(hooked) == 0 && none != nil {
		hooked = append(hooked, none)
	}

	for i, v := range hooked {
		if len(hooked) > 1 {
			say(w, "-- verdict %d of %d\n", i+1, len(hooked))
		}

		if err := v.Explain(w); err != nil {
			return err
		}
	}

	return nil
}
