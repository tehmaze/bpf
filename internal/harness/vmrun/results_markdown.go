package vmrun

import (
	"fmt"
	"io"
	"strings"
)

// mdRow writes one table row.
func mdRow(w io.Writer, cells ...string) {
	_, _ = fmt.Fprintf(w, "| %s |\n", strings.Join(cells, " | "))
}

// mdSep writes the header separator for n columns.
func mdSep(w io.Writer, n int) {
	seps := make([]string, n)
	for i := range seps {
		seps[i] = "---"
	}
	mdRow(w, seps...)
}

// WriteMarkdown renders the matrix as GitHub flavoured markdown, for a job
// summary: the check table (without the uniform rows unless all is set), the
// problems, and the corpus table. It carries the same information as
// [Matrix.Write].
func (m Matrix) WriteMarkdown(w io.Writer, all bool) error {
	_, _ = fmt.Fprintln(w, "## loadcheck")
	_, _ = fmt.Fprintln(w)
	if len(m.Rows) > 0 {
		header := []string{"check", "since"}
		for _, k := range m.Kernels {
			header = append(header, k.Series)
		}
		mdRow(w, header...)
		mdSep(w, len(header))
		hidden := 0
		for _, r := range m.Rows {
			if !all && r.uniform() {
				hidden++
				continue
			}
			since := r.Since
			if since == "" {
				since = "-"
			}
			cells := []string{"`" + r.Check + "`", since}
			for _, c := range r.Cells {
				s := "."
				if c.Seen {
					s = c.Verdict.String()
				}
				if c.Mismatch {
					s += " **!**"
				}
				cells = append(cells, s)
			}
			mdRow(w, cells...)
		}
		_, _ = fmt.Fprintln(w, "\nyes = present (the program loaded), no = absent, skip = not run or inconclusive, . = no data, ! = disagrees with since")
		if hidden > 0 {
			_, _ = fmt.Fprintf(w, "\n%d check(s) without a prediction behave the same on every kernel.\n", hidden)
		}
	} else if !m.hasCorpus() {
		_, _ = fmt.Fprintln(w, "No check results found.")
	}
	for _, k := range m.Kernels {
		if k.Summary != nil && k.Summary.Failed() {
			_, _ = fmt.Fprintf(w, "\n- test binary failed on %s (%s): %s\n", k.Series, k.Release(), k.Summary.Why())
		}
	}
	for _, k := range m.EmptyRuns() {
		_, _ = fmt.Fprintf(w, "\n- **no results** on %s (%s): every check was skipped or inconclusive\n", k.Series, k.Release())
	}
	for _, r := range m.Rows {
		for _, p := range r.Problems {
			_, _ = fmt.Fprintf(w, "\n- **disagreement** %s\n", p)
		}
	}

	rows, focus := m.corpusRows()
	if len(rows) == 0 {
		return nil
	}
	_, _ = fmt.Fprintln(w, "\n### Selftest corpus")
	_, _ = fmt.Fprintln(w)
	mdRow(w, corpusHeader...)
	mdSep(w, len(corpusHeader))
	for _, r := range rows {
		mdRow(w, r.cells()...)
	}
	_, _ = fmt.Fprintln(w)
	for _, n := range corpusNotes(rows) {
		_, _ = fmt.Fprintf(w, "- %s\n", n)
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", corpusLegend)
	m.writeExceptions(w, focus, "- ", "`")
	return nil
}
