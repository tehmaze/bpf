package selftests

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// Summary counts the results of a corpus run.
type Summary struct {
	Cases int

	// Verify counts the Verify outcomes; Retval the run outcomes.
	Verify map[string]int
	Retval map[string]int

	// ByType counts the Verify outcomes per program type.
	ByType map[ProgType]map[string]int

	// VerifyStubbed counts the Verify outcomes when every helper ID is
	// registered, so that an unregistered helper hides nothing.
	VerifyStubbed map[string]int

	// Helpers counts the helpers that Verify rejected as unregistered.
	Helpers map[string]int

	// VerifyCategories counts "outcome category" pairs of Verify
	// disagreements and rejections; RetvalCategories the same for runs.
	VerifyCategories map[string]int
	RetvalCategories map[string]int

	// Example keeps the first detail of each category key.
	Example map[string]string
}

// Summarize counts results.
func Summarize(results []Result) *Summary {
	s := &Summary{
		Cases:            len(results),
		Verify:           map[string]int{},
		VerifyStubbed:    map[string]int{},
		Helpers:          map[string]int{},
		Retval:           map[string]int{},
		ByType:           map[ProgType]map[string]int{},
		VerifyCategories: map[string]int{},
		RetvalCategories: map[string]int{},
		Example:          map[string]string{},
	}
	for _, r := range results {
		s.Verify[r.Verify]++
		s.VerifyStubbed[r.VerifyStubbedOutcome]++
		if r.VerifyCategory == "helper-unsupported" {
			s.Helpers[r.VerifyDetail]++
		}
		t := ProgType(r.ProgType)
		if s.ByType[t] == nil {
			s.ByType[t] = map[string]int{}
		}
		s.ByType[t][r.Verify]++
		if r.VerifyCategory != "" {
			k := r.Verify + " " + r.VerifyCategory
			s.VerifyCategories[k]++
			if _, ok := s.Example["v "+k]; !ok {
				s.Example["v "+k] = r.File + ":" + r.Func + ": " + r.VerifyDetail
			}
		}
		if r.Retval != "" {
			s.Retval[r.Retval]++
		}
		if r.RetvalCategory != "" {
			k := r.Retval + " " + r.RetvalCategory
			s.RetvalCategories[k]++
			if _, ok := s.Example["r "+k]; !ok {
				s.Example["r "+k] = r.File + ":" + r.Func + ": " + r.RetvalDetail
			}
		}
	}
	return s
}

func sortedCounts(m map[string]int) []string {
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
	return keys
}

// Write prints the summary as tables.
func (s *Summary) Write(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	var err error
	pf := func(format string, args ...any) {
		if err == nil {
			_, err = fmt.Fprintf(tw, format, args...)
		}
	}
	pf("cases\t%d\n", s.Cases)
	pf("\nverify outcome\tcount\n")
	for _, k := range sortedCounts(s.Verify) {
		pf("%s\t%d\n", k, s.Verify[k])
	}
	pf("\nverify outcome, all helpers registered\tcount\n")
	for _, k := range sortedCounts(s.VerifyStubbed) {
		pf("%s\t%d\n", k, s.VerifyStubbed[k])
	}
	pf("\nunregistered helper\tprograms\n")
	for i, k := range sortedCounts(s.Helpers) {
		if i == 12 {
			break
		}
		pf("%s\t%d\n", k, s.Helpers[k])
	}
	pf("\nretval outcome\tcount\n")
	for _, k := range sortedCounts(s.Retval) {
		pf("%s\t%d\n", k, s.Retval[k])
	}
	pf("\nprogram type\taccept\treject\tfalse-accept\tfalse-reject\n")
	types := make([]string, 0, len(s.ByType))
	for t := range s.ByType {
		types = append(types, string(t))
	}
	sort.Strings(types)
	for _, t := range types {
		m := s.ByType[ProgType(t)]
		pf("%s\t%d\t%d\t%d\t%d\n", t, m[AgreeAccept], m[AgreeReject], m[FalseAccept], m[FalseReject])
	}
	pf("\nverify category\tcount\texample\n")
	for _, k := range sortedCounts(s.VerifyCategories) {
		pf("%s\t%d\t%s\n", k, s.VerifyCategories[k], clip(s.Example["v "+k]))
	}
	pf("\nretval category\tcount\texample\n")
	for _, k := range sortedCounts(s.RetvalCategories) {
		pf("%s\t%d\t%s\n", k, s.RetvalCategories[k], clip(s.Example["r "+k]))
	}
	if err != nil {
		return err
	}
	return tw.Flush()
}

func clip(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 110 {
		s = s[:107] + "..."
	}
	return s
}
