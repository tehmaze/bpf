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
	source, object, program, typ, kernel, result, message, loader string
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
		r := row{fs[0], fs[1], fs[2], fs[3], fs[4], fs[5], fs[6], ""}
		if len(fs) > 8 {
			r.loader = fs[8]
		}
		rows = append(rows, r)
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
// number of programs, with one program that shows each. The programs that
// Cilium's loader drops are counted apart, with their results after those
// of the programs it loads.
func summarize(w io.Writer, path string) error {
	rows, err := readTable(path)
	if err != nil {
		return err
	}
	for _, source := range []string{"cilium", "cilium-ci", "tetragon"} {
		var loaded, dropped []row
		for _, r := range rows {
			switch {
			case r.source != source:
			case r.loader == loaderDrops:
				dropped = append(dropped, r)
			default:
				loaded = append(loaded, r)
			}
		}
		if len(loaded) > 0 || len(dropped) > 0 {
			section(w, source, loaded, dropped)
		}
		if len(dropped) > 0 {
			section(w, source+", programs Cilium's loader drops", dropped, nil)
		}
	}
	// The tools together, to rank the reasons, then each project.
	var tools []row
	projects := map[string][]row{}
	for _, r := range rows {
		if strings.HasPrefix(r.source, toolsSource) {
			tools = append(tools, r)
			projects[r.source] = append(projects[r.source], r)
		}
	}
	if len(tools) > 0 {
		section(w, "tools", tools, nil)
		for _, p := range slices.Sorted(mapKeys(projects)) {
			section(w, p, projects[p], nil)
		}
	}
	return nil
}

// section prints the result counts of rows per kernel, with the number of
// dropped rows when there are any, and the reasons of each result.
func section(w io.Writer, title string, rows, dropped []row) {
	printf := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	results := []string{resVerified, resRefused, resRefusedNew, resUnverified, resTimeout, resNoMaps, resNotBuilt}
	cols := slices.Clone(results)
	if len(dropped) > 0 {
		cols = append(cols, "dropped by Cilium's loader")
	}
	printf("## %s\n\n| kernel | programs | %s |\n|---|---|%s\n", title, strings.Join(cols, " | "), strings.Repeat("---|", len(cols)))
	counts := map[string]map[string]int{}
	var kernels []string
	count := func(rs []row, key func(row) string) {
		for _, r := range rs {
			if counts[r.kernel] == nil {
				counts[r.kernel] = map[string]int{}
				kernels = append(kernels, r.kernel)
			}
			counts[r.kernel][key(r)]++
		}
	}
	count(rows, func(r row) string { return r.result })
	count(dropped, func(row) string { return "dropped by Cilium's loader" })
	slices.SortFunc(kernels, func(a, b string) int {
		ka, _ := parseSeries(a)
		kb, _ := parseSeries(b)
		return ka.Compare(kb)
	})
	for _, k := range kernels {
		total := 0
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = fmt.Sprint(counts[k][c])
		}
		for _, res := range results {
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
		for _, r := range rows {
			if r.result != res {
				continue
			}
			key := reason(r.message, r.program)
			g := groups[key]
			if g == nil {
				g = &group{reason: key, programs: map[string]bool{}, example: fmt.Sprintf("%s %s on %s: %s", r.object, r.program, r.kernel, r.message)}
				groups[key] = g
			}
			g.programs[r.source+" "+r.object+" "+r.program] = true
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
		printf("\n### %s, %s: reasons by programs\n\n| programs | reason | example |\n|---|---|---|\n", title, res)
		for _, g := range list {
			printf("| %d | %s | %s |\n", len(g.programs), cell(g.reason), cell(lastBytes(g.example, 300)))
		}
	}
	printf("\n")
}

func cell(s string) string { return strings.ReplaceAll(s, "|", "\\|") }
