package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// The events file formats.
const (
	formatExport   = "export"
	formatFixtures = "fixtures"
)

// loaded is an event with where it came from.
type loaded struct {
	ev *tracingpolicy.Event

	// fixture reports that the event, and its expectation, are from a
	// fixture file and not from Tetragon's export.
	fixture bool
}

// where returns "file:line", or the file alone when the line is unknown.
func (l loaded) where() string {
	p := l.ev.Pos
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d", p.File, p.Line)
	}

	return p.File
}

// label is where plus the name of the event and its hook.
func (l loaded) label() string {
	var sb strings.Builder

	sb.WriteString(l.where())

	if l.ev.Name != "" {
		sb.WriteString(": " + l.ev.Name)
	}

	if fn := hookOf(l.ev); fn != "" {
		sb.WriteString(" (" + fn + ")")
	}

	return sb.String()
}

func hookOf(ev *tracingpolicy.Event) string {
	if ev.Kind == tracingpolicy.EventTracepoint {
		return ev.Subsystem + "/" + ev.Event
	}

	return ev.Function
}

// loadPolicies parses the -policy files. Parse errors are printed to stderr.
func loadPolicies(c *common, stderr io.Writer) ([]*tracingpolicy.Policy, bool) {
	var out []*tracingpolicy.Policy

	ok := true

	for _, f := range c.policies {
		ps, err := tracingpolicy.ParseFile(f, c.options(f))
		if err != nil {
			var ds tracingpolicy.Diagnostics
			if errors.As(err, &ds) {
				for _, d := range ds {
					if d.Severity == tracingpolicy.SeverityError {
						sayln(stderr, d.String())
					}
				}
			} else {
				say(stderr, "bpf-tracing: %v\n", err)
			}

			ok = false

			continue
		}

		out = append(out, ps...)
	}

	return out, ok
}

// loadEvents reads the events files. Problems are printed to stderr.
func loadEvents(c *common, files []string, stdin io.Reader, stderr io.Writer) ([]loaded, bool) {
	var out []loaded

	ok := true

	for _, f := range files {
		format, err := formatOf(c.format, f)
		if err != nil {
			say(stderr, "bpf-tracing: %v\n", err)

			ok = false

			continue
		}

		var data []byte

		if f == "-" {
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(f)
		}

		if err != nil {
			say(stderr, "bpf-tracing: %v\n", err)

			ok = false

			continue
		}

		var set *tracingpolicy.EventSet

		if format == formatFixtures {
			set, err = tracingpolicy.ReadFixtures(data, f)
		} else {
			set, err = tracingpolicy.ReadExport(bytes.NewReader(data), f)
		}

		if err != nil {
			var ds tracingpolicy.Diagnostics
			if errors.As(err, &ds) {
				for _, d := range ds {
					sayln(stderr, d.String())
				}
			} else {
				say(stderr, "bpf-tracing: %v\n", err)
			}

			ok = false

			continue
		}

		for _, ev := range set.Events {
			out = append(out, loaded{ev: ev, fixture: format == formatFixtures})
		}
	}

	return out, ok
}

func formatOf(forced, file string) (string, error) {
	if forced != "" {
		return forced, nil
	}

	if file == "-" {
		return formatExport, nil
	}

	switch ext := strings.ToLower(filepath.Ext(file)); ext {
	case ".json", ".jsonl":
		return formatExport, nil
	case ".yaml", ".yml":
		return formatFixtures, nil
	default:
		return "", fmt.Errorf("%s: cannot tell the format from the extension; use -format export or -format fixtures", file)
	}
}

// evaluators prepares one evaluator per policy.
func evaluators(ps []*tracingpolicy.Policy, opts tracingpolicy.EvalOptions, stderr io.Writer) ([]*tracingpolicy.Evaluator, bool) {
	var out []*tracingpolicy.Evaluator

	for _, p := range ps {
		ev, err := tracingpolicy.NewEvaluatorOptions(p, opts)
		if err != nil {
			say(stderr, "bpf-tracing: policy %s: %v\n", p.Name, err)

			return nil, false
		}

		out = append(out, ev)
	}

	return out, true
}
