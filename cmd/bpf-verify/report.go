package main

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"text/tabwriter"

	"github.com/tehmaze/bpf/ebpf/object"
)

// report holds the verdicts on the programs of one object.
type report struct {
	Object   string
	Targets  []*target
	Programs []programReport
}

// programReport holds the results of one program, in the order of
// report.Targets.
type programReport struct {
	Name, Section, Type string

	// AttachTo is the target that the program was judged with.
	AttachTo string

	Results []result
}

// add judges progs, the same programs of the object on every call, for the
// next kernel of r.Targets.
func (r *report) add(c *object.Collection, progs []*object.Program, t *target, log io.Writer) {
	if r.Programs == nil {
		for _, p := range progs {
			r.Programs = append(r.Programs, programReport{Name: p.Name, Section: p.Section, Type: p.Type.String(), AttachTo: p.AttachTo})
		}
	}

	for i, p := range progs {
		r.Programs[i].Results = append(r.Programs[i].Results, judge(c, p, t, log))
	}
}

// status returns the exit status: a refusal outranks an unverified program,
// and only a report with nothing but accepted programs is a success.
func (r *report) status() int {
	status := exitOK

	for _, p := range r.Programs {
		for _, res := range p.Results {
			switch res.Verdict {
			case accepted:
			case refused:
				return exitRefused
			default:
				status = exitUnverified
			}
		}
	}

	return status
}

// writeText writes the kernels, a table of verdicts and a paragraph for every
// verdict that needs a reason. Kernels with the same reason share one.
func (r *report) writeText(w io.Writer) error {
	var b strings.Builder

	for _, t := range r.Targets {
		say(&b, "kernel %s\n", t)
	}

	b.WriteString("\n")

	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)

	say(tw, "PROGRAM")

	for _, t := range r.Targets {
		say(tw, "\t%s", t.Name)
	}

	say(tw, "\n")

	for _, p := range r.Programs {
		say(tw, "%s", p.Name)

		for _, res := range p.Results {
			say(tw, "\t%s", res.Verdict)
		}

		say(tw, "\n")
	}

	if err := tw.Flush(); err != nil {
		return err
	}

	for _, p := range r.Programs {
		p.writeReasons(&b, r.Targets)
	}

	_, err := io.WriteString(w, b.String())

	return err
}

func (p *programReport) writeReasons(b *strings.Builder, targets []*target) {
	done := make([]bool, len(targets))

	for i, res := range p.Results {
		if done[i] || res.Verdict == accepted && res.Rewrites == nil && res.Sizes == nil {
			continue
		}

		var names []string

		for j := i; j < len(targets); j++ {
			if !done[j] && reflect.DeepEqual(res, p.Results[j]) {
				done[j] = true

				names = append(names, targets[j].Name)
			}
		}

		say(b, "\n%s: %s on %s\n", p.Name, res.Verdict, strings.Join(names, ", "))

		switch {
		case res.Insn >= 0:
			say(b, "  insn %d: %s\n", res.Insn, res.Reason)
		case res.Reason != "":
			say(b, "  %s\n", res.Reason)
		}

		if l := res.Line; l != nil {
			say(b, "  %s\n", strings.TrimSuffix(fmt.Sprintf("%s:%d: %s", l.File, l.Line, l.Text), ": "))
		}

		for _, in := range res.Missing {
			say(b, "  missing: %s\n", in)
		}

		for _, s := range res.Sizes {
			say(b, "  %s\n", s)
		}

		for _, w := range res.Rewrites {
			say(b, "  with %s in place of %s, as loaders do for this kernel\n", w.To, w.From)
		}
	}
}

// The JSON form of a report. Fields are only added to it.
type (
	jsonReport struct {
		Object   string        `json:"object"`
		Kernels  []jsonKernel  `json:"kernels"`
		Programs []jsonProgram `json:"programs"`
	}

	jsonKernel struct {
		Name    string `json:"name"`
		Release string `json:"release,omitempty"`
		Rules   string `json:"rules"`
		Default bool   `json:"default,omitempty"`

		BTF        string `json:"btf,omitempty"`
		BTFWarning string `json:"btfWarning,omitempty"`
	}

	jsonProgram struct {
		Name    string `json:"name"`
		Section string `json:"section"`
		Type    string `json:"type"`

		AttachTo string `json:"attachTo,omitempty"`

		Results []jsonResult `json:"results"`
	}

	jsonResult struct {
		Kernel  string    `json:"kernel"`
		Verdict verdict   `json:"verdict"`
		Reason  string    `json:"reason,omitempty"`
		Insn    *int      `json:"insn,omitempty"`
		Line    *jsonLine `json:"line,omitempty"`
		Missing []input   `json:"missing,omitempty"`

		Rewrites []rewrite `json:"rewrites,omitempty"`
		Sizes    []standIn `json:"sizes,omitempty"`
	}

	jsonLine struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		Column int    `json:"column,omitempty"`
		Text   string `json:"text,omitempty"`
	}
)

func (r *report) writeJSON(w io.Writer) error {
	out := jsonReport{Object: r.Object}

	for _, t := range r.Targets {
		out.Kernels = append(out.Kernels, jsonKernel{
			Name: t.Name, Release: t.Release, Rules: t.Rules.String(), Default: t.Default,
			BTF: t.BTF, BTFWarning: t.BTFWarning,
		})
	}

	for _, p := range r.Programs {
		jp := jsonProgram{Name: p.Name, Section: p.Section, Type: p.Type, AttachTo: p.AttachTo}

		for i, res := range p.Results {
			jr := jsonResult{
				Kernel: r.Targets[i].Name, Verdict: res.Verdict, Reason: res.Reason, Missing: res.Missing,
				Rewrites: res.Rewrites, Sizes: res.Sizes,
			}
			if res.Insn >= 0 {
				jr.Insn = &res.Insn
			}

			if res.Line != nil {
				l := jsonLine(*res.Line)
				jr.Line = &l
			}

			jp.Results = append(jp.Results, jr)
		}

		out.Programs = append(out.Programs, jp)
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}

	return nil
}
