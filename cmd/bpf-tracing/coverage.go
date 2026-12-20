package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/tracingpolicy"
)

var coverageKinds = []string{
	tracingpolicy.CoverageHook, tracingpolicy.CoverageSelector, tracingpolicy.CoverageValue,
	tracingpolicy.CoverageFilter, tracingpolicy.CoverageBinary, tracingpolicy.CoverageProcess, tracingpolicy.CoverageAction,
}

func runCoverage(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		c       common
		asJSON  bool
		minAll  float64
		minKind string
	)

	fs := flag.NewFlagSet("bpf-tracing coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, true)
	fs.BoolVar(&asJSON, "json", false, "write JSON")
	fs.Float64Var(&minAll, "min", -1, "exit 1 when less than `RATIO` of the items fired")
	fs.StringVar(&minKind, "min-kind", "", "exit 1 when less than `RATIO` of the items of a kind fired, as kind=ratio,...")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	kinds, err := parseMinKind(minKind)
	if err == nil && minAll > 1 {
		err = fmt.Errorf("-min: %g is not between 0 and 1", minAll)
	}

	if err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return exitUsage
	}

	policies, p, code := prepare(&c, fs, stdin, stderr)
	if code != exitOK {
		return code
	}

	events := make([]*tracingpolicy.Event, len(p.events))
	for i, l := range p.events {
		events[i] = l.ev
	}

	status := exitOK

	for i, pol := range policies {
		rep, err := tracingpolicy.CoverageOf(pol, p.evals[i], events)
		if err != nil {
			say(stderr, "bpf-tracing: policy %s: %v\n", pol.Name, err)

			return exitUsage
		}

		if asJSON {
			err = rep.WriteJSON(stdout)
		} else {
			err = rep.WriteText(stdout)
		}

		if err != nil {
			say(stderr, "bpf-tracing: %v\n", err)

			return exitUsage
		}

		if minAll >= 0 && rep.Below(minAll) {
			say(stderr, "bpf-tracing: policy %s: %.1f%% of the items fired, under %.1f%%\n", rep.Policy, rep.Ratio*100, minAll*100)

			status = exitError
		}

		for _, k := range kinds {
			if rep.BelowKind(k.kind, k.min) {
				ratio, _ := rep.KindRatio(k.kind)
				say(stderr, "bpf-tracing: policy %s: %.1f%% of the %s items fired, under %.1f%%\n", rep.Policy, ratio*100, k.kind, k.min*100)

				status = exitError
			}
		}
	}

	return status
}

type kindMin struct {
	kind string
	min  float64
}

func parseMinKind(s string) ([]kindMin, error) {
	if s == "" {
		return nil, nil
	}

	var out []kindMin

	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || !slices.Contains(coverageKinds, k) {
			return nil, fmt.Errorf("-min-kind: %q is not kind=ratio with a kind from %s", part, strings.Join(coverageKinds, ", "))
		}

		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || f > 1 {
			return nil, fmt.Errorf("-min-kind: %q: the ratio is not a number from 0 to 1", part)
		}

		out = append(out, kindMin{kind: k, min: f})
	}

	return out, nil
}
