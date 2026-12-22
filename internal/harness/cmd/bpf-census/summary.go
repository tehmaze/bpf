package main

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

// A row of the census table.
type row struct {
	source, object, program, typ, kernel, result, message string
}

func readTable(path string) ([]row, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var rows []row
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), "\t")
		if len(fs) < 7 || fs[0] == "source" {
			continue
		}
		rows = append(rows, row{fs[0], fs[1], fs[2], fs[3], fs[4], fs[5], fs[6]})
	}
	return rows, sc.Err()
}

var (
	reInsn    = regexp.MustCompile(`\binsn \d+\b`)
	reNumber  = regexp.MustCompile(`\b\d+\b`)
	rePrefix  = regexp.MustCompile(`^(ebpf: program not verified: )?(verifier: )?(not implemented: )?`)
	reLineRef = regexp.MustCompile(` \(at [^)]*\)`)
	reReg     = regexp.MustCompile(`\bR\d+\b`)
)

// reason is the message of a row with what differs between programs taken
// out: the prefixes that every unverified message has, the program's name,
// instruction numbers, register names, other numbers and source lines.
func reason(msg, program string) string {
	s := rePrefix.ReplaceAllString(msg, "")
	if program != "" && program != "*" {
		s = regexp.MustCompile(`\b`+regexp.QuoteMeta(program)+`\b`).ReplaceAllString(s, "PROG")
	}
	s = reLineRef.ReplaceAllString(s, "")
	s = reInsn.ReplaceAllString(s, "insn N")
	s = reReg.ReplaceAllString(s, "Rn")
	s = reNumber.ReplaceAllString(s, "N")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// summarize prints, per source and kernel, how many programs had each
// result, and for each result other than verified the reasons, ranked by the
// number of programs, with one program that shows each.
func summarize(w io.Writer, path string) error {
	rows, err := readTable(path)
	if err != nil {
		return err
	}
	printf := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	results := []string{resVerified, resRefused, resRefusedNew, resUnverified, resTimeout, resNoMaps, resNotBuilt, resNotLoaded}
	for _, source := range []string{"cilium", "cilium-ci", "tetragon"} {
		var mine []row
		for _, r := range rows {
			if r.source == source {
				mine = append(mine, r)
			}
		}
		if len(mine) == 0 {
			continue
		}
		printf("## %s\n\n| kernel | programs | %s |\n|---|---|%s\n", source, strings.Join(results, " | "), strings.Repeat("---|", len(results)))
		counts := map[string]map[string]int{}
		var kernels []string
		for _, r := range mine {
			if counts[r.kernel] == nil {
				counts[r.kernel] = map[string]int{}
				kernels = append(kernels, r.kernel)
			}
			counts[r.kernel][r.result]++
		}
		slices.SortFunc(kernels, func(a, b string) int {
			ka, _ := parseSeries(a)
			kb, _ := parseSeries(b)
			return ka.Compare(kb)
		})
		for _, k := range kernels {
			total := 0
			cells := make([]string, len(results))
			for i, res := range results {
				cells[i] = fmt.Sprint(counts[k][res])
				total += counts[k][res]
			}
			printf("| %s | %d | %s |\n", k, total, strings.Join(cells, " | "))
		}
		for _, res := range results[1:] {
			type group struct {
				reason   string
				programs map[string]bool
				example  string
			}
			groups := map[string]*group{}
			for _, r := range mine {
				if r.result != res {
					continue
				}
				key := reason(r.message, r.program)
				g := groups[key]
				if g == nil {
					g = &group{reason: key, programs: map[string]bool{}, example: fmt.Sprintf("%s %s on %s: %s", r.object, r.program, r.kernel, r.message)}
					groups[key] = g
				}
				g.programs[r.object+" "+r.program] = true
			}
			if len(groups) == 0 {
				continue
			}
			list := make([]*group, 0, len(groups))
			for _, g := range groups {
				list = append(list, g)
			}
			slices.SortFunc(list, func(a, b *group) int {
				return cmp.Or(cmp.Compare(len(b.programs), len(a.programs)), cmp.Compare(a.reason, b.reason))
			})
			printf("\n### %s %s: reasons by programs\n\n| programs | reason | example |\n|---|---|---|\n", source, res)
			for _, g := range list {
				printf("| %d | %s | %s |\n", len(g.programs), cell(g.reason), cell(lastBytes(g.example, 300)))
			}
		}
		printf("\n")
	}
	return nil
}

func cell(s string) string { return strings.ReplaceAll(s, "|", "\\|") }
