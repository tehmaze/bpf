package main

import (
	"flag"
	"io"
	"strings"

	"github.com/tehmaze/bpf/tetragon"
)

func runDiff(args []string, stdout, stderr io.Writer) int {
	var (
		c        common
		noKprobe bool
		noUprobe bool
		max      int
		verbose  bool
	)

	fs := flag.NewFlagSet("bpf-tracing diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, false)
	fs.BoolVar(&noKprobe, "no-kprobe-multi", false, "the agent attaches kprobes one by one (--disable-kprobe-multi)")
	fs.BoolVar(&noUprobe, "no-uprobe-multi", false, "the agent attaches uprobes and USDT probes one by one (--disable-uprobe-multi)")
	fs.IntVar(&max, "max", 0, "cap on the events generated per hook (0: the default)")
	fs.BoolVar(&verbose, "v", false, "print the number of events and the filters that were skipped")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if err := c.check(false); err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return exitUsage
	}

	if max < 0 {
		say(stderr, "bpf-tracing: -max: %d is negative\n", max)

		return exitUsage
	}

	if fs.NArg() != 2 {
		say(stderr, "bpf-tracing: diff takes exactly two policy files\n")

		return exitUsage
	}

	var ps [2]*tetragon.Policy

	for i, f := range fs.Args() {
		p, ok := loadOne(&c, f, stderr)
		if !ok {
			return exitUsage
		}

		ps[i] = p
	}

	r, err := tetragon.Diff(ps[0], ps[1], tetragon.DiffOptions{
		Eval:           tetragon.EvalOptions{NoKprobeMulti: noKprobe, NoUprobeMulti: noUprobe},
		MaxPerIdentity: max,
	})
	if err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return exitUsage
	}

	return printDiff(stdout, r, verbose)
}

// loadOne parses a file that holds one policy.
func loadOne(c *common, file string, stderr io.Writer) (*tetragon.Policy, bool) {
	save := c.policies
	c.policies = listFlag{file}

	ps, ok := loadPolicies(c, stderr)
	c.policies = save

	if !ok {
		return nil, false
	}

	if len(ps) != 1 {
		say(stderr, "bpf-tracing: %s: holds %d policies; diff compares one policy per file\n", file, len(ps))

		return nil, false
	}

	return ps[0], true
}

func printDiff(w io.Writer, r *tetragon.DiffReport, verbose bool) int {
	if verbose {
		say(w, "%d events generated for %d hooks\n", r.Generated, len(r.Identities))

		for _, s := range r.SkippedDims {
			say(w, "skipped: %s\n", s)
		}
	}

	for _, n := range r.Notes {
		say(w, "note: %s\n", n)
	}

	if r.Same {
		say(w, "no difference found over %d generated events (a bounded search, not a proof that the policies are equivalent)\n", r.Generated)

		return exitOK
	}

	for _, c := range r.Counterexamples {
		say(w, "DIFFERS %s: %s", c.Identity, strings.Join(c.Diffs, ", "))

		if c.Count > 1 {
			say(w, " (%d events)", c.Count)
		}

		say(w, "\n")

		if len(c.Changes) == 0 {
			say(w, "  event: all values neutral\n")
		}

		for _, ch := range c.Changes {
			say(w, "  event: %s\n", ch)
		}

		say(w, "  A: %s\n  B: %s\n", c.A, c.B)
	}

	if r.Undecided > 0 {
		say(w, "UNKNOWN: %d of %d generated events could not be compared\n", r.Undecided, r.Generated)
	}

	say(w, "%d differences found over %d generated events\n", len(r.Counterexamples), r.Generated)

	return exitError
}
