//go:build ignore

// Command mktable writes ztables.go from testdata/names.txt. With -raw it
// first writes names.txt from the output of the resolvers of testdata, and
// reports on stderr where libseccomp differs from package since.
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
)

// arches maps the architectures of seccomp to the files of package since.
var arches = []struct{ name, since string }{
	{"x86_64", "x86_64"},
	{"x86", "i386"},
	{"x32", "x32"},
	{"aarch64", "aarch64"},
	{"arm", "arm"},
	{"riscv64", "riscv64"},
}

const namesFile = "testdata/names.txt"

// gaps are the releases that lost a name an earlier release resolves. Any
// other such loss is an error, to be looked at before it is listed here.
var gaps = map[string][]string{
	"aarch64 getrlimit": {"2.4.2", "2.4.3"},
	"aarch64 setrlimit": {"2.4.2", "2.4.3"},
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("mktable: ")
	raw := flag.String("raw", "", "output of the resolvers; rewrites "+namesFile)
	flag.Parse()
	if *raw != "" {
		if err := writeNames(*raw); err != nil {
			log.Fatal(err)
		}
	}
	if err := writeTables(); err != nil {
		log.Fatal(err)
	}
}

// fields returns the fields of every line of a file that is not a comment.
func fields(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out [][]string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if line := s.Text(); line != "" && line[0] != '#' {
			out = append(out, strings.Fields(line))
		}
	}
	return out, s.Err()
}

type answer struct {
	nr          int
	direct, mux bool
}

func writeNames(raw string) error {
	lines, err := fields(raw)
	if err != nil {
		return err
	}
	var releases []string
	archFirst := map[string]string{}
	got := map[string]map[string]answer{} // release, "arch name"
	names := map[string][]string{}
	for _, l := range lines {
		release := l[0]
		if got[release] == nil {
			got[release] = map[string]answer{}
			releases = append(releases, release)
		}
		if l[1] == "arch" {
			if l[3] == "1" && archFirst[l[2]] == "" {
				archFirst[l[2]] = release
			} else if l[3] != "1" && archFirst[l[2]] != "" {
				return fmt.Errorf("%s drops architecture %s", release, l[2])
			}
			continue
		}
		nr, err := strconv.Atoi(l[3])
		if err != nil {
			return fmt.Errorf("bad line %q: %w", l, err)
		}
		got[release][l[1]+" "+l[2]] = answer{nr, l[4] == "1", l[5] == "1"}
		if release == releases[0] || !slices.Contains(names[l[1]], l[2]) {
			names[l[1]] = append(names[l[1]], l[2])
		}
	}

	var b bytes.Buffer
	b.WriteString("# The system call names that each libseccomp release resolves, recorded by\n" +
		"# testdata/gen.sh from builds of the releases. Generated; do not edit.\n" +
		"#\n" +
		"#   release <release>\n" +
		"#   arch <architecture> <first release that knows it>\n" +
		"#   <architecture> <name> <number> <first release> [not <release>,...]\n" +
		"#\n" +
		"# A row is a name whose rule covers the kernel's number of the call on the\n" +
		"# architecture. The number is the newest release's resolution; \"mux\" is a\n" +
		"# pseudo number, which libseccomp translates when it adds the rule.\n")
	for _, r := range releases {
		fmt.Fprintf(&b, "release %s\n", r)
	}
	for _, a := range arches {
		fmt.Fprintf(&b, "arch %s %s\n", a.name, archFirst[a.name])
	}
	newest := releases[len(releases)-1]
	for _, a := range arches {
		ours := map[string]int{}
		rows, err := fields("../since/testdata/syscalls_" + a.since + ".txt")
		if err != nil {
			return err
		}
		for _, r := range rows {
			if ours[r[0]], err = strconv.Atoi(r[1]); err != nil {
				return err
			}
		}
		slices.Sort(names[a.name])
		for _, name := range slices.Compact(names[a.name]) {
			key := a.name + " " + name
			first := ""
			var lost []string
			for _, r := range releases {
				v, ok := got[r][key]
				if !ok {
					if first != "" {
						return fmt.Errorf("%s: no answer of %s", key, r)
					}
					continue
				}
				if v.direct {
					if first == "" {
						first = r
					}
				} else if first != "" {
					lost = append(lost, r)
				}
				want, has := ours[name]
				switch {
				case v.mux && !v.direct && has:
					report("mux-only", r, key, v)
				case v.nr >= 0 && !has:
					report("libseccomp-only", r, key, v)
				case v.nr >= 0 && v.nr != want:
					report(fmt.Sprintf("number-differs (since: %d)", want), r, key, v)
				}
			}
			if !slices.Equal(lost, gaps[key]) {
				return fmt.Errorf("%s: resolved by %s, then not by %v; gaps lists %v", key, first, lost, gaps[key])
			}
			v := got[newest][key]
			if first == "" {
				if _, has := ours[name]; has {
					report("never-resolved", newest, key, v)
				}
				continue
			}
			nr := "mux"
			if v.nr >= 0 {
				nr = strconv.Itoa(v.nr)
			}
			fmt.Fprintf(&b, "%s %s %s", key, nr, first)
			if lost != nil {
				fmt.Fprintf(&b, " not %s", strings.Join(lost, ","))
			}
			b.WriteByte('\n')
		}
	}
	return os.WriteFile(namesFile, b.Bytes(), 0o644)
}

func report(what, release, key string, v answer) {
	fmt.Fprintf(os.Stderr, "%s: %s %s nr=%d direct=%t mux=%t\n", what, release, key, v.nr, v.direct, v.mux)
}

func writeTables() error {
	lines, err := fields(namesFile)
	if err != nil {
		return err
	}
	var releases []string
	index := map[string]int{}
	var b bytes.Buffer
	var archRows, rows, gapRows bytes.Buffer
	current := ""
	for _, l := range lines {
		switch l[0] {
		case "release":
			index[l[1]] = len(releases)
			releases = append(releases, l[1])
		case "arch":
			fmt.Fprintf(&archRows, "%q: %d,\n", l[1], index[l[2]])
		default:
			if l[0] != current {
				if current != "" {
					io.WriteString(&rows, "},\n")
				}
				current = l[0]
				fmt.Fprintf(&rows, "%q: {\n", current)
			}
			fmt.Fprintf(&rows, "%q: %d,\n", l[1], index[l[3]])
			if len(l) == 6 {
				fmt.Fprintf(&gapRows, "{%q, %q}: {", l[0], l[1])
				for _, r := range strings.Split(l[5], ",") {
					fmt.Fprintf(&gapRows, "%d,", index[r])
				}
				gapRows.WriteString("},\n")
			}
		}
	}
	b.WriteString("// Code generated by mktable.go from testdata/names.txt; DO NOT EDIT.\n\npackage libseccomp\n\n")
	b.WriteString("// releases are the covered releases, oldest first.\nvar releases = []string{\n")
	for _, r := range releases {
		fmt.Fprintf(&b, "%q,\n", r)
	}
	b.WriteString("}\n\n// archSince is the index in releases of the first release with the architecture.\n")
	fmt.Fprintf(&b, "var archSince = map[string]uint8{\n%s}\n\n", archRows.String())
	b.WriteString("// nameSince is, per architecture, the index in releases of the first release\n// that resolves the name.\n")
	fmt.Fprintf(&b, "var nameSince = map[string]map[string]uint8{\n%s},\n}\n\n", rows.String())
	b.WriteString("// nameGaps lists, per architecture and name, the later releases that do not\n// resolve it.\n")
	fmt.Fprintf(&b, "var nameGaps = map[[2]string][]uint8{\n%s}\n", gapRows.String())
	out, err := format.Source(b.Bytes())
	if err != nil {
		return err
	}
	return os.WriteFile("ztables.go", out, 0o644)
}
