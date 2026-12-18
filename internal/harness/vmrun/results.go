package vmrun

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// CompareVersions compares two dotted kernel versions numerically, ignoring
// anything after the first non-numeric component ("6.1.194-debug" is 6.1.194).
// Missing components count as zero. It returns -1, 0 or +1.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	var out []int
	for _, f := range strings.Split(v, ".") {
		n := 0
		for n < len(f) && f[n] >= '0' && f[n] <= '9' {
			n++
		}
		if n == 0 {
			break
		}
		x, _ := strconv.Atoi(f[:n])
		out = append(out, x)
		if n < len(f) {
			break
		}
	}
	return out
}

// Verdict is what a check observed on one kernel.
type Verdict int

// Verdicts. Present means the kernel has the feature (the program loaded),
// Absent that it lacks it. Skipped means the check could not run there or was
// inconclusive (no privileges, a rejection for another reason), and says
// nothing about the kernel.
const (
	Skipped Verdict = iota
	Present
	Absent
)

func (v Verdict) String() string {
	switch v {
	case Present:
		return "yes"
	case Absent:
		return "no"
	}
	return "skip"
}

// Record is one result line, reduced to what the matrix needs. The line
// format belongs to package loadcheck, which also parses it.
type Record struct {
	// Check is "suite:feature".
	Check string

	// Since is the predicted first release, "" if there is no prediction.
	Since string

	// Kernel is the full release the check ran on.
	Kernel string
	Result Verdict
	Detail string
}

// ParseRecords reads the JSON lines of a loadcheck results file. The records
// of the selftest corpus are not checks of the matrix and are left out; see
// [ParseCorpus].
func ParseRecords(r io.Reader) ([]Record, error) {
	recs, err := loadcheck.ReadRecords(r)
	checks, _ := splitCorpus(recs)
	out, cerr := convertRecords(checks)
	if err == nil {
		err = cerr
	}
	return out, err
}

// ParseCorpus reads the JSON lines of a loadcheck results file and returns
// the records of the selftest corpus (suite "selftests").
func ParseCorpus(r io.Reader) ([]loadcheck.Record, error) {
	recs, err := loadcheck.ReadRecords(r)
	_, corpus := splitCorpus(recs)
	return corpus, err
}

// splitCorpus separates the records of the selftest corpus from the others.
func splitCorpus(recs []loadcheck.Record) (checks, corpus []loadcheck.Record) {
	for _, r := range recs {
		if r.Suite == loadcheck.SuiteSelftests {
			corpus = append(corpus, r)
		} else {
			checks = append(checks, r)
		}
	}
	return checks, corpus
}

func convertRecords(recs []loadcheck.Record) ([]Record, error) {
	out := make([]Record, 0, len(recs))
	for _, lr := range recs {
		rec := Record{
			Check:  lr.Feature,
			Since:  lr.Since,
			Kernel: lr.Release,
			Detail: lr.Detail,
		}
		if lr.Suite != "" && !strings.HasPrefix(lr.Feature, lr.Suite+":") {
			rec.Check = lr.Suite + ":" + lr.Feature
		}
		if rec.Kernel == "" {
			rec.Kernel = lr.Kernel
		}
		switch lr.Verdict {
		case loadcheck.VerdictPresent:
			rec.Result = Present
		case loadcheck.VerdictAbsent:
			rec.Result = Absent
		case loadcheck.VerdictInconclusive:
			rec.Result = Skipped
		default:
			if lr.Loaded {
				rec.Result = Present
			} else {
				rec.Result = Absent
			}
		}
		if lr.Feature == "" {
			return out, fmt.Errorf("record without a feature")
		}
		out = append(out, rec)
	}
	return out, nil
}

// RunSummary is what bpf-loadcheck run records about one VM run, next to the
// results file, as <series>.json.
type RunSummary struct {
	Series      string  `json:"series"`
	Tag         string  `json:"tag,omitempty"`
	Release     string  `json:"release,omitempty"`
	Accel       string  `json:"accel,omitempty"`
	Started     bool    `json:"started"`
	Exited      bool    `json:"exited"`
	ExitCode    int     `json:"exit_code"`
	ExitMessage string  `json:"exit_message,omitempty"`
	TimedOut    bool    `json:"timed_out,omitempty"`
	BootSeconds float64 `json:"boot_seconds"`
	RunSeconds  float64 `json:"run_seconds"`
	Pass        int     `json:"pass"`
	Fail        int     `json:"fail"`
	Skip        int     `json:"skip"`
	Error       string  `json:"error,omitempty"`
}

// Failed reports whether the test binary did not finish cleanly.
func (s RunSummary) Failed() bool {
	return s.Error != "" || s.TimedOut || !s.Exited || s.ExitCode != 0
}

// Why describes a failure in a few words.
func (s RunSummary) Why() string {
	switch {
	case s.Error != "":
		return s.Error
	case s.TimedOut:
		return "timed out"
	case !s.Started:
		return "guest never started"
	case !s.Exited:
		return "guest stopped without reporting an exit status"
	case s.ExitCode != 0:
		if s.ExitMessage != "" {
			return fmt.Sprintf("exit %d (%s)", s.ExitCode, s.ExitMessage)
		}
		return fmt.Sprintf("exit %d", s.ExitCode)
	}
	return ""
}

// CountTests tallies the top-level "--- PASS/FAIL/SKIP" lines of go test -v
// output.
func CountTests(console []byte) (pass, fail, skip int) {
	for _, l := range strings.Split(string(console), "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasPrefix(l, "--- PASS:"):
			pass++
		case strings.HasPrefix(l, "--- FAIL:"):
			fail++
		case strings.HasPrefix(l, "--- SKIP:"):
			skip++
		}
	}
	return
}

// KernelRun is the data of one kernel for aggregation.
type KernelRun struct {
	Series  string
	Summary *RunSummary // nil if no summary file was found
	Records []Record

	// Corpus are the records of the selftest corpus, which have a table of
	// their own (see [CorpusOf]).
	Corpus []loadcheck.Record
}

// Release is the best known kernel version: the guest's, else the series.
func (k KernelRun) Release() string {
	if k.Summary != nil && k.Summary.Release != "" {
		return k.Summary.Release
	}
	for _, r := range k.Records {
		if r.Kernel != "" {
			return r.Kernel
		}
	}
	for _, r := range k.Corpus {
		if r.Release != "" {
			return r.Release
		}
	}
	return k.Series
}

// Cell is one check on one kernel.
type Cell struct {
	Seen     bool // a record exists
	Verdict  Verdict
	Detail   string
	Mismatch bool
}

// Row is one check across kernels.
type Row struct {
	Check string
	Since string
	Cells []Cell // parallel to Matrix.Kernels

	// Problems explains each disagreement between Since and the cells.
	Problems []string

	// Below and Above are the series of the newest kernel that lacked the
	// feature and the oldest that had it; either may be "" if that side was
	// never observed.
	Below, Above string
}

// Bracketed reports whether both sides of the feature's boundary were
// observed and the predicted release lies between them: the transition is in
// (Below, Above] and the prediction is consistent with that.
func (r Row) Bracketed() bool {
	return r.Since != "" && r.Below != "" && r.Above != "" && len(r.Problems) == 0
}

// Matrix is the aggregate of many kernels.
type Matrix struct {
	Kernels []KernelRun // sorted by release
	Rows    []Row       // sorted by check name
}

// Disagreements counts the problems over all rows.
func (m Matrix) Disagreements() int {
	n := 0
	for _, r := range m.Rows {
		n += len(r.Problems)
	}
	return n
}

// EmptyRuns lists the kernels that produced no conclusive result at all:
// every check skipped or inconclusive, usually for a missing kernel option or
// privilege, so the kernel says nothing about the library.
func (m Matrix) EmptyRuns() []KernelRun {
	var out []KernelRun
	for _, k := range m.Kernels {
		conclusive := false
		for _, r := range k.Records {
			if r.Result != Skipped {
				conclusive = true
				break
			}
		}
		for _, r := range k.Corpus {
			if r.Verdict != loadcheck.VerdictInconclusive {
				conclusive = true
				break
			}
		}
		if !conclusive {
			out = append(out, k)
		}
	}
	return out
}

// FailedRuns lists the kernels whose test binary did not finish cleanly.
func (m Matrix) FailedRuns() []KernelRun {
	var out []KernelRun
	for _, k := range m.Kernels {
		if k.Summary != nil && k.Summary.Failed() {
			out = append(out, k)
		}
	}
	return out
}

// Aggregate builds the matrix. A check is consistent if it loads on every
// kernel at or above its "since" and is rejected on every kernel below it.
// Skipped and missing cells are ignored. A check with no "since" has no
// prediction to disagree with; two different "since" values for one check
// are themselves a disagreement.
func Aggregate(runs []KernelRun) Matrix {
	m := Matrix{Kernels: append([]KernelRun(nil), runs...)}
	sort.SliceStable(m.Kernels, func(i, j int) bool {
		return CompareVersions(m.Kernels[i].Release(), m.Kernels[j].Release()) < 0
	})
	rows := map[string]*Row{}
	var names []string
	for ki, k := range m.Kernels {
		for _, rec := range k.Records {
			row := rows[rec.Check]
			if row == nil {
				row = &Row{Check: rec.Check, Cells: make([]Cell, len(m.Kernels))}
				rows[rec.Check] = row
				names = append(names, rec.Check)
			}
			switch {
			case rec.Since == "":
			case row.Since == "":
				row.Since = rec.Since
			case row.Since != rec.Since:
				row.Problems = append(row.Problems,
					fmt.Sprintf("kernel %s reports since %s, others %s", k.Series, rec.Since, row.Since))
			}
			row.Cells[ki] = merge(row.Cells[ki], rec)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		row := rows[n]
		if row.Since != "" {
			for ki, c := range row.Cells {
				if !c.Seen || c.Verdict == Skipped {
					continue
				}
				k := m.Kernels[ki]
				wantLoad := CompareVersions(k.Release(), row.Since) >= 0
				switch {
				case wantLoad && c.Verdict == Absent:
					row.Cells[ki].Mismatch = true
					row.Problems = append(row.Problems,
						fmt.Sprintf("%s: since %s but rejected on %s%s", n, row.Since, k.Series, detail(c.Detail)))
				case !wantLoad && c.Verdict == Present:
					row.Cells[ki].Mismatch = true
					row.Problems = append(row.Problems,
						fmt.Sprintf("%s: since %s but loads on %s", n, row.Since, k.Series))
				}
			}
		}
		for ki, c := range row.Cells {
			switch {
			case !c.Seen:
			case c.Verdict == Absent:
				row.Below = m.Kernels[ki].Series // kernels ascend: the last wins
			case c.Verdict == Present && row.Above == "":
				row.Above = m.Kernels[ki].Series
			}
		}
		m.Rows = append(m.Rows, *row)
	}
	return m
}

// merge folds a further record of the same check on the same kernel into a
// cell: an absence outranks a presence, which outranks a skip.
func merge(c Cell, r Record) Cell {
	if !c.Seen || rank(r.Result) > rank(c.Verdict) {
		return Cell{Seen: true, Verdict: r.Result, Detail: r.Detail}
	}
	return c
}

func rank(v Verdict) int {
	switch v {
	case Absent:
		return 2
	case Present:
		return 1
	}
	return 0
}

func detail(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return " (" + s + ")"
}

// uniform reports whether a row carries no information: no prediction, and
// the same verdict on every kernel that ran it.
func (r Row) uniform() bool {
	if r.Since != "" || len(r.Problems) > 0 {
		return false
	}
	seen := Skipped
	first := true
	for _, c := range r.Cells {
		if !c.Seen || c.Verdict == Skipped {
			continue
		}
		if !first && c.Verdict != seen {
			return false
		}
		seen, first = c.Verdict, false
	}
	return true
}

// Write renders the matrix as a text table followed by the problems. Unless
// all is set, checks without a prediction that behave the same everywhere are
// summarised in one line instead of listed.
func (m Matrix) Write(w io.Writer, all bool) error {
	tw := tabwriter.NewWriter(w, 2, 0, 2, ' ', 0)
	_, _ = fmt.Fprint(tw, "CHECK\tSINCE")
	for _, k := range m.Kernels {
		_, _ = fmt.Fprintf(tw, "\t%s", k.Series)
	}
	_, _ = fmt.Fprintln(tw)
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
		_, _ = fmt.Fprintf(tw, "%s\t%s", r.Check, since)
		for _, c := range r.Cells {
			s := "."
			if c.Seen {
				s = c.Verdict.String()
			}
			if c.Mismatch {
				s += " !"
			}
			_, _ = fmt.Fprintf(tw, "\t%s", s)
		}
		_, _ = fmt.Fprintln(tw)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w, "\nyes = present (the program loaded), no = absent, skip = not run or inconclusive, . = no data, ! = disagrees with SINCE")
	if hidden > 0 {
		_, _ = fmt.Fprintf(w, "%d check(s) without a prediction behave the same on every kernel (matrix -all lists them)\n", hidden)
	}
	if len(m.Rows) == 0 && !m.hasCorpus() {
		_, _ = fmt.Fprintln(w, "no check results found")
	}
	for _, k := range m.Kernels {
		if k.Summary != nil && k.Summary.Failed() {
			_, _ = fmt.Fprintf(w, "test binary failed on %s (%s): %s\n", k.Series, k.Release(), k.Summary.Why())
		}
	}
	for _, k := range m.EmptyRuns() {
		_, _ = fmt.Fprintf(w, "NO RESULTS on %s (%s): every check was skipped or inconclusive\n", k.Series, k.Release())
	}
	for _, r := range m.Rows {
		for _, p := range r.Problems {
			_, _ = fmt.Fprintf(w, "DISAGREEMENT %s\n", p)
		}
	}
	m.writeBoundaries(w)
	m.writeCorpus(w)
	return nil
}

func (m Matrix) hasCorpus() bool {
	for _, k := range m.Kernels {
		if len(k.Corpus) > 0 {
			return true
		}
	}
	return false
}

// writeBoundaries reports, for every feature with a prediction, where the
// observed transition lies. The pinned kernels are series, not every release,
// so a transition is bracketed between two of them, not pinned to a version.
func (m Matrix) writeBoundaries(w io.Writer) {
	var both, presentOnly, absentOnly, predicted int
	var lines []string
	for _, r := range m.Rows {
		if r.Since == "" {
			continue
		}
		predicted++
		switch {
		case r.Below != "" && r.Above != "":
			both++
			status := "consistent"
			if len(r.Problems) > 0 {
				status = "DISAGREES"
			}
			lines = append(lines, fmt.Sprintf("  %-40s since %-6s absent on %-5s present on %-5s transition in (%s, %s]: %s",
				r.Check, r.Since, r.Below, r.Above, r.Below, r.Above, status))
		case r.Above != "":
			presentOnly++
		case r.Below != "":
			absentOnly++
		}
	}
	if predicted == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "\nBOUNDARIES: %d feature(s) with a predicted since; transition observed for %d, present everywhere seen for %d (absent side not observed), absent everywhere seen for %d\n",
		predicted, both, presentOnly, absentOnly)
	for _, l := range lines {
		_, _ = fmt.Fprintln(w, l)
	}
}

// LoadDir reads the results of many kernels from dir: <series>.jsonl and the
// optional <series>.json summary written by bpf-loadcheck run.
func LoadDir(dir string) ([]KernelRun, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sums, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	byName := map[string]*KernelRun{}
	var order []string
	get := func(series string) *KernelRun {
		if k := byName[series]; k != nil {
			return k
		}
		byName[series] = &KernelRun{Series: series}
		order = append(order, series)
		return byName[series]
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		lrs, err := loadcheck.ReadRecords(fh)
		_ = fh.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		checks, corpus := splitCorpus(lrs)
		recs, err := convertRecords(checks)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		k := get(strings.TrimSuffix(filepath.Base(f), ".jsonl"))
		k.Records, k.Corpus = recs, corpus
	}
	for _, f := range sums {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var s RunSummary
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		get(strings.TrimSuffix(filepath.Base(f), ".json")).Summary = &s
	}
	out := make([]KernelRun, 0, len(order))
	for _, s := range order {
		out = append(out, *byName[s])
	}
	return out, nil
}

// MarshalSummary encodes a summary as indented JSON with a final newline.
func MarshalSummary(s RunSummary) ([]byte, error) {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
