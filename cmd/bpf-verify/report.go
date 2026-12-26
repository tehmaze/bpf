package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/tehmaze/bpf/ebpf/object"
)

// report holds the verdicts on the programs of one object for one kernel.
type report struct {
	Target   *target
	Programs []programReport
}

type programReport struct {
	*object.Program
	Result result
}

func newReport(c *object.Collection, progs []*object.Program, t *target) *report {
	r := &report{Target: t}

	for _, p := range progs {
		r.Programs = append(r.Programs, programReport{Program: p, Result: judge(c, p, t)})
	}

	return r
}

// status returns the exit status: a refusal outranks an unverified program,
// and only a report with nothing but accepted programs is a success.
func (r *report) status() int {
	status := exitOK

	for _, p := range r.Programs {
		switch p.Result.Verdict {
		case accepted:
		case refused:
			return exitRefused
		default:
			status = exitUnverified
		}
	}

	return status
}

// writeText writes the kernel, a table of verdicts and a paragraph for every
// verdict that needs a reason.
func (r *report) writeText(w io.Writer) error {
	var b strings.Builder

	say(&b, "kernel %s\n\n", r.Target)

	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)

	say(tw, "PROGRAM\t%s\n", r.Target.Name)

	for _, p := range r.Programs {
		say(tw, "%s\t%s\n", p.Name, p.Result.Verdict)
	}

	if err := tw.Flush(); err != nil {
		return err
	}

	for _, p := range r.Programs {
		p.writeReason(&b)
	}

	_, err := io.WriteString(w, b.String())

	return err
}

func (p *programReport) writeReason(b *strings.Builder) {
	res := p.Result
	if res.Verdict == accepted {
		return
	}

	say(b, "\n%s: %s\n", p.Name, res.Verdict)

	if res.Insn >= 0 {
		say(b, "  insn %d: %s\n", res.Insn, res.Reason)
	} else {
		say(b, "  %s\n", res.Reason)
	}

	if l := res.Line; l != nil {
		say(b, "  %s\n", strings.TrimSuffix(fmt.Sprintf("%s:%d: %s", l.File, l.Line, l.Text), ": "))
	}

	for _, in := range res.Missing {
		say(b, "  missing: %s\n", in)
	}
}
