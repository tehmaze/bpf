package main

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// Verdict cells of verdicts.tsv.
const (
	// Accepted is the cell of a program that the kernel loaded.
	Accepted = "A"

	// Missing is the cell of a kernel that has no record for the case.
	Missing = "-"

	// RejectedPrefix starts the cell of a rejected program, followed by the
	// kind of the verifier's complaint ("R:invalid-mem-access").
	RejectedPrefix = "R:"

	// InconclusivePrefix starts the cell of a program that says nothing
	// about the verifier, followed by the reason ("I:map-create-failed").
	InconclusivePrefix = "I:"
)

// Kernel is one column of the table.
type Kernel struct {
	// Series is the kernel's "major.minor", the key of the records.
	Series string

	// Release is the full release the series is pinned to ("6.1.194").
	Release string
}

// Case identifies a row: a suite and the feature name inside it.
type Case struct {
	Suite   string
	Feature string
}

// Tables are the two files, ready to be written.
type Tables struct {
	// Verdicts is verdicts.tsv.
	Verdicts []byte

	// Messages is messages.tsv.
	Messages []byte
}

// Counts is how many cells of one suite on one kernel hold each outcome.
type Counts struct {
	Accepted, Rejected, Inconclusive, Missing int
}

// Read parses the jsonl results of one kernel.
func Read(r io.Reader) ([]loadcheck.Record, error) {
	return loadcheck.ReadRecords(bufio.NewReader(r))
}

var (
	reQuoted   = regexp.MustCompile(`'[^']*'|"[^"]*"|\([^)]*\)`)
	reInsn     = regexp.MustCompile(`^insn \d+: `)
	reRegister = regexp.MustCompile(`(?i)\b[rw]\d+\b|\bfp\d+\b`)
	reNumber   = regexp.MustCompile(`\b(0x[0-9a-f]+|[+-]?\d+)\b`)
	reNonWord  = regexp.MustCompile(`[^a-z_!]+`)
)

// maxKindWords bounds the length of the slug of a rejection.
const maxKindWords = 6

// Kind reduces the message of a rejection to a short slug. The instruction
// index, register names, numbers, quoted text and parentheses go, so that
// "insn 12: R3 invalid mem access 'scalar'" and "insn 7: R1 invalid mem
// access 'map_value_or_null'" give the same kind, "invalid-mem-access". An
// empty message gives "unknown".
func Kind(message string) string {
	s := reInsn.ReplaceAllString(strings.TrimSpace(message), "")
	s = reQuoted.ReplaceAllString(s, " ")
	s = reRegister.ReplaceAllString(s, " ")
	s = reNumber.ReplaceAllString(strings.ToLower(s), " ")
	words := strings.Fields(reNonWord.ReplaceAllString(s, " "))
	for i, w := range words {
		words[i] = strings.Trim(w, "!_")
	}
	var kept []string
	for _, w := range words {
		if w != "" {
			kept = append(kept, w)
		}
	}
	if len(kept) > maxKindWords {
		kept = kept[:maxKindWords]
	}
	if len(kept) == 0 {
		return "unknown"
	}
	return strings.Join(kept, "-")
}

// Cell is the verdicts.tsv cell of a record.
func Cell(r loadcheck.Record) string {
	switch {
	case r.Loaded:
		return Accepted
	case r.Verdict == loadcheck.VerdictInconclusive:
		reason := r.Reason
		if reason == "" {
			reason = Kind(r.Detail)
		}
		return InconclusivePrefix + strings.Join(strings.Fields(reason), "-")
	}
	if reason, ok := HarnessLimit(r); ok {
		return InconclusivePrefix + reason
	}
	msg := Message(r)
	if msg == "" {
		msg = r.ErrnoName
	}
	return RejectedPrefix + Kind(msg)
}

// harnessLimits are verifier complaints that name something the loading
// harness does not provide (BTF of a map or of a function, func_info of the
// subprograms, the mapping of an arena). A rejection with such a message
// says nothing about the verifier.
var harnessLimits = []struct {
	re     *regexp.Regexp
	reason string
}{
	{regexp.MustCompile(`map '[^']*' has to have BTF in order to use `), loadcheck.ReasonNeedsBTF},
	{regexp.MustCompile(`Arg#\d+ type PTR in \S+ is not supported yet`), loadcheck.ReasonNeedsBTF},
	{regexp.MustCompile(`number of funcs in func_info doesn't match number of subprogs`), loadcheck.ReasonBTFUnsupported},
	{regexp.MustCompile(`must be set via map_extra or mmap`), loadcheck.ReasonNeedsArena},
}

// HarnessLimit reports whether a rejected record failed on something the
// harness did not provide, and the reason to record it under. Every error
// line of the record counts, not only the first.
func HarnessLimit(r loadcheck.Record) (string, bool) {
	lines := append([]string{r.Detail}, r.VerifierErrors...)
	for _, l := range lines {
		for _, h := range harnessLimits {
			if h.re.MatchString(l) {
				return h.reason, true
			}
		}
	}
	return "", false
}

// Message is the verifier's complaint in a record: the first error line when
// the record lists them all, else Detail, which older records fill with the
// last line.
func Message(r loadcheck.Record) string {
	if len(r.VerifierErrors) > 0 {
		return r.VerifierErrors[0]
	}
	return r.Detail
}

// programSuites are the suites whose records are verdicts on programs that
// the verifier judges. A sweep has others too, such as the helper probes,
// which Build leaves out.
var programSuites = map[string]bool{
	loadcheck.SuiteSelftests: true,
	"verifier-clang":         true,
}

// Build makes the tables from the records of every kernel, keyed by the
// kernel series. It keeps the records of the program suites only. The
// columns follow the order of kernels, the rows are sorted by suite and
// feature. A case that appears twice for a kernel keeps its last
// record. Records of a series that is not in kernels are an error. The
// returned counts are per suite and per series.
func Build(kernels []Kernel, records map[string][]loadcheck.Record) (Tables, map[string]map[string]*Counts, error) {
	col := map[string]int{}
	for i, k := range kernels {
		col[k.Series] = i
	}
	for series := range records {
		if _, ok := col[series]; !ok {
			return Tables{}, nil, fmt.Errorf("results for kernel %s, which is not pinned", series)
		}
	}
	type entry struct {
		cell, message string
	}
	rows := map[Case][]*entry{}
	for series, recs := range records {
		for _, r := range recs {
			if !programSuites[r.Suite] {
				continue
			}
			c := Case{r.Suite, r.Feature}
			row := rows[c]
			if row == nil {
				row = make([]*entry, len(kernels))
				rows[c] = row
			}
			e := &entry{cell: Cell(r)}
			if strings.HasPrefix(e.cell, RejectedPrefix) {
				e.message = clean(Message(r))
				if e.message == "" {
					e.message = clean(r.ErrnoName)
				}
			}
			row[col[series]] = e
		}
	}
	cases := make([]Case, 0, len(rows))
	for c := range rows {
		cases = append(cases, c)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Suite != cases[j].Suite {
			return cases[i].Suite < cases[j].Suite
		}
		return cases[i].Feature < cases[j].Feature
	})

	var v, m strings.Builder
	v.WriteString("#suite\tfeature")
	for _, k := range kernels {
		v.WriteString("\t" + k.Release)
	}
	v.WriteString("\n")
	m.WriteString("#suite\tfeature\tkernel\tmessage\n")
	counts := map[string]map[string]*Counts{}
	for _, c := range cases {
		v.WriteString(c.Suite + "\t" + clean(c.Feature))
		if counts[c.Suite] == nil {
			counts[c.Suite] = map[string]*Counts{}
		}
		for i, k := range kernels {
			cs := counts[c.Suite][k.Series]
			if cs == nil {
				cs = &Counts{}
				counts[c.Suite][k.Series] = cs
			}
			e := rows[c][i]
			cell := Missing
			if e != nil {
				cell = e.cell
			}
			v.WriteString("\t" + cell)
			switch {
			case e == nil:
				cs.Missing++
			case cell == Accepted:
				cs.Accepted++
			case strings.HasPrefix(cell, InconclusivePrefix):
				cs.Inconclusive++
			default:
				cs.Rejected++
				if e.message != "" {
					m.WriteString(c.Suite + "\t" + clean(c.Feature) + "\t" + k.Series + "\t" + e.message + "\n")
				}
			}
		}
		v.WriteString("\n")
	}
	return Tables{Verdicts: []byte(v.String()), Messages: []byte(m.String())}, counts, nil
}

// clean makes a string safe for a tab-separated line.
func clean(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
