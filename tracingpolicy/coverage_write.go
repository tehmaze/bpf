package tracingpolicy

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteText writes the report for people: a header line, then the items
// that never fired, grouped by hook.
func (r *CoverageReport) WriteText(w io.Writer) error {
	var sb strings.Builder

	fired := r.Fired()
	fmt.Fprintf(&sb, "policy %s: %d events, %d of %d items fired (%.1f%%)\n",
		r.Policy, r.Events, fired, len(r.Items), r.Ratio*100)

	if r.Unmatched > 0 {
		fmt.Fprintf(&sb, "events that belong to no hook: %d\n", r.Unmatched)
	}

	un := r.Unfired()
	if len(un) == 0 {
		sb.WriteString("all items fired\n")

		_, err := io.WriteString(w, sb.String())

		return err
	}

	sb.WriteString("\nnot fired:\n")

	last := ""

	for _, it := range un {
		if it.Hook != last {
			last = it.Hook
			fmt.Fprintf(&sb, "%s\n", r.hookLine(it))
		}

		if it.Kind == CoverageHook {
			continue
		}

		fmt.Fprintf(&sb, "  %-8s %s", it.Kind, it.What)

		if pos := it.Pos.String(); pos != "" {
			fmt.Fprintf(&sb, "  %s", pos)
		}

		fmt.Fprintf(&sb, "  %s\n", it.Path)
	}

	_, err := io.WriteString(w, sb.String())

	return err
}

// hookLine is the heading of the group of the hook an item belongs to.
func (r *CoverageReport) hookLine(it CoverageItem) string {
	for _, h := range r.Items {
		if h.Kind == CoverageHook && h.Path == it.Hook {
			line := h.Path + " " + h.What
			if pos := h.Pos.String(); pos != "" {
				line += "  " + pos
			}

			if !h.Fired() {
				line += "  (no event)"
			}

			return line
		}
	}

	return it.Hook
}

type jsonPos struct {
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

type jsonItem struct {
	Kind  string   `json:"kind"`
	Path  string   `json:"path"`
	Hook  string   `json:"hook"`
	What  string   `json:"what"`
	Hits  int      `json:"hits"`
	Fired bool     `json:"fired"`
	Pos   *jsonPos `json:"pos,omitempty"`
}

type jsonKind struct {
	Kind  string  `json:"kind"`
	Fired int     `json:"fired"`
	Total int     `json:"total"`
	Ratio float64 `json:"ratio"`
}

type jsonReport struct {
	Policy    string     `json:"policy"`
	Events    int        `json:"events"`
	Unmatched int        `json:"unmatched"`
	Fired     int        `json:"fired"`
	Total     int        `json:"total"`
	Ratio     float64    `json:"ratio"`
	Kinds     []jsonKind `json:"kinds"`
	Items     []jsonItem `json:"items"`
}

// WriteJSON writes the report as indented JSON with snake_case names: the
// totals, a summary per item kind and every item with its hits.
func (r *CoverageReport) WriteJSON(w io.Writer) error {
	out := jsonReport{
		Policy: r.Policy, Events: r.Events, Unmatched: r.Unmatched,
		Fired: r.Fired(), Total: len(r.Items), Ratio: r.Ratio,
		Kinds: []jsonKind{}, Items: make([]jsonItem, 0, len(r.Items)),
	}

	for _, kind := range []string{CoverageHook, CoverageSelector, CoverageValue, CoverageFilter, CoverageBinary, CoverageProcess, CoverageAction} {
		ratio, total := r.KindRatio(kind)
		if total == 0 {
			continue
		}

		n := 0

		for _, it := range r.Items {
			if it.Kind == kind && it.Fired() {
				n++
			}
		}

		out.Kinds = append(out.Kinds, jsonKind{Kind: kind, Fired: n, Total: total, Ratio: ratio})
	}

	for _, it := range r.Items {
		ji := jsonItem{Kind: it.Kind, Path: it.Path, Hook: it.Hook, What: it.What, Hits: it.Hits, Fired: it.Fired()}

		if it.Pos != (Pos{}) {
			ji.Pos = &jsonPos{File: it.Pos.File, Line: it.Pos.Line, Column: it.Pos.Column}
		}

		out.Items = append(out.Items, ji)
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}

	_, err = w.Write(append(b, '\n'))

	return err
}
