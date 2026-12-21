package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tehmaze/bpf/tetragon"
)

// The events file formats.
const (
	formatExport   = "export"
	formatFixtures = "fixtures"
)

// loaded is an event with where it came from.
type loaded struct {
	ev *tetragon.Event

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

func hookOf(ev *tetragon.Event) string {
	if ev.Kind == tetragon.EventTracepoint {
		return ev.Subsystem + "/" + ev.Event
	}

	return ev.Function
}

// loadPolicies parses the -policy files. Parse errors are printed to stderr.
func loadPolicies(c *common, stderr io.Writer) ([]*tetragon.Policy, bool) {
	var out []*tetragon.Policy

	ok := true

	for _, f := range c.policies {
		ps, err := tetragon.ParseFile(f, c.options(f))
		if err != nil {
			var ds tetragon.Diagnostics
			if errors.As(err, &ds) {
				for _, d := range ds {
					if d.Severity == tetragon.SeverityError {
						sayln(stderr, d.String())
					}
				}
			} else {
				say(stderr, "bpf-tracing: %v\n", err)
			}

			ok = false

			continue
		}

		for _, p := range ps {
			for _, d := range p.Diagnostics {
				if shown(d, false) {
					sayln(stderr, d.String())
				}
			}
		}

		out = append(out, ps...)
	}

	return out, ok
}

// shown reports whether a diagnostic is printed. A warning about a part of the
// policy that is not evaluated always is, since a verdict can be wrong for it;
// the other warnings are only with warnings set.
func shown(d tetragon.Diagnostic, warnings bool) bool {
	switch d.Severity {
	case tetragon.SeverityError:
		return true
	case tetragon.SeverityWarning:
		return warnings || d.Code == tetragon.CodeUnsupported
	}

	return false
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

		var set *tetragon.EventSet

		if format == formatFixtures {
			set, err = tetragon.ReadFixtures(data, f)
		} else {
			set, err = tetragon.ReadExport(bytes.NewReader(data), f)
		}

		if err != nil {
			var ds tetragon.Diagnostics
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
func evaluators(ps []*tetragon.Policy, opts tetragon.EvalOptions, stderr io.Writer) ([]*tetragon.Evaluator, bool) {
	var out []*tetragon.Evaluator

	for _, p := range ps {
		ev, err := tetragon.NewEvaluatorOptions(p, opts)
		if err != nil {
			say(stderr, "bpf-tracing: policy %s: %v\n", p.Name, err)

			return nil, false
		}

		out = append(out, ev)
	}

	return out, true
}
