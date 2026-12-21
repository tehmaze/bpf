package vmrun

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// Ratio is a count of agreements out of the comparisons that could be made.
type Ratio struct {
	Agree, Total int
}

func (r *Ratio) add(agree bool) {
	r.Total++
	if agree {
		r.Agree++
	}
}

func (r Ratio) plus(o Ratio) Ratio { return Ratio{r.Agree + o.Agree, r.Total + o.Total} }

// String renders "n/N p%", or "-" when nothing was compared.
func (r Ratio) String() string {
	if r.Total == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d %.1f%%", r.Agree, r.Total, 100*float64(r.Agree)/float64(r.Total))
}

// Exception is a selftest on which the kernel disagrees with its annotation.
type Exception struct {
	// Name is "file:function".
	Name string

	// Kind is "verdict" (the kernel accepted what the annotation rejects or
	// the other way round) or "retval" (the kernel returned another value).
	Kind string

	// Detail is the kernel's complaint or the two values.
	Detail string
}

// CorpusStats is what the selftest corpus says about one kernel.
type CorpusStats struct {
	// Cases is the number of programs that were offered to the kernel,
	// including those that could not be (NotRun).
	Cases int

	// Loaded and Rejected count the kernel's verdicts.
	Loaded, Rejected int

	// NotRun counts the cases that the harness or the release could not
	// put to the verifier, by reason.
	NotRun map[string]int

	// Skipped counts the programs that the corpus loader excluded, by
	// reason ("load:core", "auxiliary", ...).
	Skipped map[string]int

	// Annot is the agreement of the kernel's verdict with the annotation,
	// Msg the share of verifier logs that match the __msg patterns, Ours
	// the agreement of ebpf.Validate with the kernel, Retval the agreement of
	// the kernel's return value with __retval and VM the agreement of this
	// module's interpreter with the kernel's return value.
	Annot, Msg, Ours, Retval, VM Ratio

	// RunErrors counts programs that the kernel loaded but could not run.
	RunErrors int

	// BTFDropped counts the programs that the kernel judged without their
	// BTF, because it refused the BTF or the func_info.
	BTFDropped int

	// Exceptions are the disagreements with the annotation, in corpus
	// order.
	Exceptions []Exception
}

// NotRunTotal is the number of cases that did not reach the verifier.
func (s CorpusStats) NotRunTotal() int {
	n := 0
	for _, c := range s.NotRun {
		n += c
	}
	return n
}

// CorpusOf tallies the selftest records of one kernel.
func CorpusOf(recs []loadcheck.Record) CorpusStats {
	s := CorpusStats{NotRun: map[string]int{}, Skipped: map[string]int{}}
	for _, r := range recs {
		if rest, ok := strings.CutPrefix(r.Reason, loadcheck.ReasonSkipPrefix); ok {
			s.Skipped[rest]++
			continue
		}
		s.Cases++
		switch r.Verdict {
		case loadcheck.VerdictPresent:
			s.Loaded++
		case loadcheck.VerdictAbsent:
			s.Rejected++
		default:
			reason := r.Reason
			if reason == "" {
				reason = "unspecified"
			}
			s.NotRun[reason]++
			continue
		}
		if r.Agree != nil {
			s.Annot.add(*r.Agree)
			if !*r.Agree {
				s.Exceptions = append(s.Exceptions, Exception{Name: r.Feature, Kind: "verdict",
					Detail: fmt.Sprintf("kernel %s, annotation %s: %s", r.Verdict, r.Expected, r.Detail)})
			}
		}
		st := r.Selftest
		if st == nil {
			continue
		}
		if st.BTF == loadcheck.BTFDropped {
			s.BTFDropped++
		}
		if st.MsgMatch != nil {
			s.Msg.add(*st.MsgMatch)
		}
		if st.OursAgree != nil {
			s.Ours.add(*st.OursAgree)
		}
		if st.RunErr != "" {
			s.RunErrors++
		}
		if st.RetvalAgree != nil {
			s.Retval.add(*st.RetvalAgree)
			if !*st.RetvalAgree && st.Got != nil && st.Want != nil {
				s.Exceptions = append(s.Exceptions, Exception{Name: r.Feature, Kind: "retval",
					Detail: fmt.Sprintf("kernel returned %d, annotation %d", *st.Got, *st.Want)})
			}
		}
		if st.VMAgree != nil {
			s.VM.add(*st.VMAgree)
		}
	}
	return s
}

// sum adds the counts of another kernel; the exceptions are not merged.
func (s CorpusStats) sum(o CorpusStats) CorpusStats {
	out := CorpusStats{
		Cases: s.Cases + o.Cases, Loaded: s.Loaded + o.Loaded, Rejected: s.Rejected + o.Rejected,
		NotRun: map[string]int{}, Skipped: map[string]int{},
		Annot: s.Annot.plus(o.Annot), Msg: s.Msg.plus(o.Msg), Ours: s.Ours.plus(o.Ours),
		Retval: s.Retval.plus(o.Retval), VM: s.VM.plus(o.VM), RunErrors: s.RunErrors + o.RunErrors, BTFDropped: s.BTFDropped + o.BTFDropped,
	}
	for _, m := range []map[string]int{s.NotRun, o.NotRun} {
		for k, v := range m {
			out.NotRun[k] += v
		}
	}
	return out
}

// countList renders {"a": 2, "b": 1} as "a 2, b 1", largest first.
func countList(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// corpusRow is one kernel of the corpus table.
type corpusRow struct {
	label string
	stats CorpusStats
}

// corpusRows returns the kernels that have corpus records, with the totals
// row when there are several, and the kernel whose exceptions are listed:
// the series 7.3 (the release the corpus was built from), else the newest.
func (m Matrix) corpusRows() (rows []corpusRow, focus *corpusRow) {
	var total CorpusStats
	for _, k := range m.Kernels {
		if len(k.Corpus) == 0 {
			continue
		}
		st := CorpusOf(k.Corpus)
		rows = append(rows, corpusRow{label: k.Series, stats: st})
		total = total.sum(st)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	focus = &rows[len(rows)-1]
	for i := range rows {
		if rows[i].label == corpusSeries {
			focus = &rows[i]
		}
	}
	if len(rows) > 1 {
		rows = append(rows, corpusRow{label: "all", stats: total})
	}
	return rows, focus
}

// corpusSeries is the kernel series whose exceptions the matrix lists: the
// release the selftests were taken from, where the annotations should hold.
// It must match LINUX_TAG in internal/harness/selftests/build.sh, which a test
// checks.
const corpusSeries = "7.3"

// maxExceptions bounds the exception list of the matrix.
const maxExceptions = 60

var corpusHeader = []string{"KERNEL", "CASES", "LOADED", "REJECTED", "NOT RUN", "ANNOTATION", "MSG", "VERIFY=KERNEL", "RETVAL", "VM=KERNEL"}

func (r corpusRow) cells() []string {
	s := r.stats
	return []string{
		r.label, fmt.Sprint(s.Cases), fmt.Sprint(s.Loaded), fmt.Sprint(s.Rejected), fmt.Sprint(s.NotRunTotal()),
		s.Annot.String(), s.Msg.String(), s.Ours.String(), s.Retval.String(), s.VM.String(),
	}
}

// corpusNotes returns the lines that follow the table: what was not run and
// what was skipped, per kernel, and the legend.
func corpusNotes(rows []corpusRow) []string {
	var notes []string
	skipped := ""
	for _, r := range rows {
		if r.label == "all" {
			continue
		}
		if n := r.stats.NotRunTotal(); n > 0 {
			notes = append(notes, fmt.Sprintf("not run on %s: %s", r.label, countList(r.stats.NotRun)))
		}
		if v := countList(r.stats.Skipped); v != "" && v != skipped {
			notes = append(notes, fmt.Sprintf("skipped by the corpus loader (%s): %s", r.label, v))
			skipped = v
		}
		if r.stats.BTFDropped > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d program(s) were judged without BTF, which the kernel refused", r.label, r.stats.BTFDropped))
		}
		if r.stats.RunErrors > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d loaded program(s) could not be run with BPF_PROG_TEST_RUN", r.label, r.stats.RunErrors))
		}
	}
	return notes
}

const corpusLegend = "ANNOTATION = kernel verdict equals __success/__failure; MSG = verifier log matches the __msg patterns; " +
	"VERIFY=KERNEL = ebpf.Validate and the kernel both accept or both reject; RETVAL = BPF_PROG_TEST_RUN equals __retval; " +
	"VM=KERNEL = this module's interpreter returns what the kernel did. NOT RUN = unsupported by the release or the harness."

// writeCorpus renders the corpus table as text. It writes nothing when no
// kernel has corpus records.
func (m Matrix) writeCorpus(w io.Writer) {
	rows, focus := m.corpusRows()
	if len(rows) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "\nSELFTEST CORPUS")
	tw := tabwriter.NewWriter(w, 2, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, strings.Join(corpusHeader, "\t"))
	for _, r := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(r.cells(), "\t"))
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintln(w)
	for _, n := range corpusNotes(rows) {
		_, _ = fmt.Fprintln(w, n)
	}
	_, _ = fmt.Fprintln(w, corpusLegend)
	m.writeExceptions(w, focus, "", "")
}

// writeExceptions lists the annotation disagreements of the focus kernel;
// bullet prefixes each line (markdown) and quote wraps names.
func (m Matrix) writeExceptions(w io.Writer, focus *corpusRow, bullet, quote string) {
	if focus == nil {
		return
	}
	ex := focus.stats.Exceptions
	_, _ = fmt.Fprintf(w, "\nexceptions on %s: %d disagreement(s) with the annotations\n", focus.label, len(ex))
	for i, e := range ex {
		if i == maxExceptions {
			_, _ = fmt.Fprintf(w, "%s... and %d more\n", bullet, len(ex)-i)
			break
		}
		_, _ = fmt.Fprintf(w, "%s%s%s%s [%s] %s\n", bullet, quote, e.Name, quote, e.Kind, e.Detail)
	}
}
