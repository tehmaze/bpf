package seccomp

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

// listingRow is a committed systemd-analyze listing of the oracle.
type listingRow struct {
	name    string // v252-almalinux9/x86_64
	release int
	dir     string // the row, v252-almalinux9
	data    []byte
}

var listingDir = regexp.MustCompile(`^v(\d+)-`)

// listingRows reads every committed listing of the per-machine rows.
func listingRows(t testing.TB) []listingRow {
	t.Helper()

	files, err := filepath.Glob("testdata/systemd/*/*/syscall-filter.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no listings: %v", err)
	}

	var rows []listingRow

	for _, f := range files {
		row := filepath.Base(filepath.Dir(filepath.Dir(f)))

		m := listingDir.FindStringSubmatch(row)
		if m == nil {
			continue
		}

		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}

		rel, _ := strconv.Atoi(m[1])
		rows = append(rows, listingRow{
			name:    row + "/" + filepath.Base(filepath.Dir(f)),
			release: rel,
			dir:     row,
			data:    data,
		})
	}

	return rows
}

// sdBuildOfRow is the build that a row is the output of, empty for upstream
// like rows.
func sdBuildOfRow(row string) string {
	switch row {
	case "v252-almalinux9":
		return "el9"
	case "v257-almalinux10":
		return "el10"
	}

	return ""
}

// sdDiffersFromUpstream names the groups in which a distribution's listing
// differs from the pinned upstream release it is a build of: the patch level
// of the distribution is not the pinned one. That is the case a caller
// supplies a listing for.
var sdDiffersFromUpstream = map[string][]string{
	"v245-ubuntu2004": {"@debug", "@file-system", "@system-service"},
}

func TestParseSystemdGroupsListings(t *testing.T) {
	for _, row := range listingRows(t) {
		t.Run(row.name, func(t *testing.T) {
			build := sdBuildOfRow(row.dir)

			// An upstream like row is compared with the pinned release;
			// a build row with the table of its build.
			if _, err := systemdBuildGroups(row.release, build); err != nil {
				t.Skipf("no built-in table: %v", err)
			}

			tab, err := ParseSystemdGroups(row.data)
			if err != nil {
				t.Fatal(err)
			}

			want, _ := systemdBuildGroups(row.release, build)
			if got := tab.Groups(); !slices.Equal(got, want) {
				t.Errorf("Groups() = %v, want %v", got, want)
			}

			var differs []string

			for _, g := range want {
				flat, err := systemdBuildGroup(row.release, build, g)
				if err != nil {
					t.Fatal(err)
				}

				names, err := tab.Group(g)
				if err != nil {
					t.Errorf("%s: %v", g, err)

					continue
				}

				// From 247 to 253 some builds leave the calls of other
				// machines out of @known (see sdForeignCall).
				if g == "@known" && row.release >= 247 && row.release <= 253 {
					names = slices.DeleteFunc(slices.Clone(names), sdForeignCall)
					flat = slices.DeleteFunc(slices.Clone(flat), sdForeignCall)
				}

				if !slices.Equal(names, flat) {
					differs = append(differs, g)
				}
			}

			if want := sdDiffersFromUpstream[row.dir]; !slices.Equal(differs, want) {
				t.Errorf("groups that differ from the built-in table: %v, want %v", differs, want)
			}
		})
	}
}

func TestSystemdGroupTableNil(t *testing.T) {
	var tab *SystemdGroupTable

	if g := tab.Groups(); g != nil {
		t.Errorf("Groups() = %v, want nil", g)
	}

	if _, err := tab.Group("@default"); !errors.Is(err, ErrSystemdGroup) {
		t.Errorf("Group on a nil table: %v, want ErrSystemdGroup", err)
	}
}

func TestParseSystemdGroupsSyntax(t *testing.T) {
	const listing = "# comment\n" +
		"\x1b[1m@default\x1b[0m\n" +
		"    # always permitted\n" +
		"    \x1b[0mexecve\n" +
		"    exit\n" +
		"\n" +
		"@file-system\n" +
		"    # files\n" +
		"    @default\n" +
		"    open\n" +
		"    execve\n" +
		"\n" +
		"# Ungrouped System Calls (known but not included in any of the groups):\n" +
		"#   somecall\n" +
		"@bogus\n"

	tab, err := ParseSystemdGroups([]byte(listing))
	if err != nil {
		t.Fatal(err)
	}

	if got, want := tab.Groups(), []string{"@default", "@file-system"}; !slices.Equal(got, want) {
		t.Errorf("Groups() = %v, want %v", got, want)
	}

	got, err := tab.Group("@file-system")
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"execve", "exit", "open"}; !slices.Equal(got, want) {
		t.Errorf("Group(@file-system) = %v, want %v", got, want)
	}

	got[0] = "changed"

	if again, _ := tab.Group("@file-system"); again[0] != "execve" {
		t.Error("Group returns a slice that aliases the table")
	}

	if _, err := tab.Group("@nope"); !errors.Is(err, ErrSystemdGroup) {
		t.Errorf("Group(@nope): %v, want ErrSystemdGroup", err)
	}
}

func TestParseSystemdGroupsErrors(t *testing.T) {
	tests := map[string]string{
		"empty":         "",
		"comments only": "# nothing\n",
		"no @default":   "@file-system\n    open\n",
		"undefined ref": "@default\n    execve\n@file-system\n    @missing\n",
		"cycle":         "@default\n    @a\n@a\n    @b\n@b\n    @a\n",
		"self cycle":    "@default\n    @default\n",
		"duplicate":     "@default\n    execve\n@default\n    exit\n",
		"member first":  "    execve\n@default\n",
		"junk":          "@default\n    execve\nwhat is this\n",
	}

	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			tab, err := ParseSystemdGroups([]byte(in))
			if !errors.Is(err, ErrSystemdGroups) {
				t.Fatalf("err = %v, want ErrSystemdGroups", err)
			}

			if tab != nil {
				t.Error("table returned with an error")
			}
		})
	}
}

// TestSystemdGroupTableMatchesBuild checks that a listing of an installation
// stands in for the build table: the same policy comes out of both.
func TestSystemdGroupTableMatchesBuild(t *testing.T) {
	units := []string{
		"[Service]\nSystemCallFilter=@system-service @mount\nSystemCallFilter=~@resources:EPERM ptrace\nSystemCallErrorNumber=EACCES\nSystemCallArchitectures=native\n",
		"[Service]\nSystemCallFilter=~@mount @obsolete ptrace\n",
		"[Service]\nSystemCallFilter=@default @file-system\n",
	}

	rows := map[string]struct {
		release int
		build   string
	}{
		"v252-almalinux9":  {252, "el9"},
		"v257-almalinux10": {257, "el10"},
	}

	for _, row := range listingRows(t) {
		w, ok := rows[row.dir]
		if !ok {
			continue
		}

		t.Run(row.name, func(t *testing.T) {
			tab, err := ParseSystemdGroups(row.data)
			if err != nil {
				t.Fatal(err)
			}

			for _, in := range units {
				a, err := ParseSystemd([]byte(in), SystemdOptions{Release: w.release, Build: w.build})
				if err != nil {
					t.Fatal(err)
				}

				b, err := ParseSystemd([]byte(in), SystemdOptions{Release: w.release, GroupTable: tab})
				if err != nil {
					t.Fatal(err)
				}

				same, wit, err := Equivalent(compiledOf(t, a), compiledOf(t, b))
				if err != nil || !same {
					t.Fatalf("policies differ: %v, witness %v\n%s", err, wit, in)
				}

				// MarshalSystemd with group compression uses the table too.
				out, err := b.MarshalSystemd(SystemdOptions{Release: w.release, GroupTable: tab, Groups: true})
				if err != nil {
					t.Fatal(err)
				}

				ref, err := a.MarshalSystemd(SystemdOptions{Release: w.release, Build: w.build, Groups: true})
				if err != nil {
					t.Fatal(err)
				}

				if string(out) != string(ref) {
					t.Errorf("drop-in differs:\n%s\nwant\n%s", out, ref)
				}
			}
		})
	}
}

func compiledOf(t *testing.T, p *Policy) []cbpf.RawInstruction {
	t.Helper()

	prog, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}

	return prog
}

func TestSystemdGroupTableOptions(t *testing.T) {
	var small = []byte("@default\n    execve\n    exit\n    exit_group\n")

	tab, err := ParseSystemdGroups(small)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("with Build", func(t *testing.T) {
		_, err := ParseSystemd(nil, SystemdOptions{Release: 252, Build: "el9", GroupTable: tab})
		if !errors.Is(err, ErrSystemdGroups) {
			t.Errorf("err = %v, want ErrSystemdGroups", err)
		}
	})

	t.Run("release rules need @known", func(t *testing.T) {
		for _, rel := range []int{255, 257, 0} {
			_, err := ParseSystemd(nil, SystemdOptions{Release: rel, GroupTable: tab})
			if !errors.Is(err, ErrSystemdGroups) || !strings.Contains(err.Error(), "@known") {
				t.Errorf("release %d: err = %v, want ErrSystemdGroups naming @known", rel, err)
			}

			p := &Policy{DefaultAction: ActKillProcess}
			if _, err := p.MarshalSystemd(SystemdOptions{Release: rel, GroupTable: tab}); !errors.Is(err, ErrSystemdGroups) {
				t.Errorf("release %d: MarshalSystemd err = %v, want ErrSystemdGroups", rel, err)
			}
		}
	})

	t.Run("older release without @known", func(t *testing.T) {
		p, err := ParseSystemd([]byte("[Service]\nSystemCallFilter=@default read\n"), SystemdOptions{Release: 252, GroupTable: tab})
		if err != nil {
			t.Fatal(err)
		}

		if p == nil {
			t.Fatal("no policy")
		}
	})

	t.Run("unknown release", func(t *testing.T) {
		_, err := ParseSystemd(nil, SystemdOptions{Release: 999, GroupTable: tab})
		if !errors.Is(err, ErrSystemdRelease) {
			t.Errorf("err = %v, want ErrSystemdRelease", err)
		}
	})

	t.Run("unknown group in the unit", func(t *testing.T) {
		unit := []byte("[Service]\nSystemCallFilter=@default @file-system\n")

		if _, err := ParseSystemd(unit, SystemdOptions{Release: 252, GroupTable: tab, Strict: true}); err == nil {
			t.Error("@file-system is not in the listing, want an error in strict mode")
		}
	})
}
