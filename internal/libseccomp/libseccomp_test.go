package libseccomp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestTable(t *testing.T) {
	all := Releases()
	if !slices.IsSortedFunc(all, compare) || all[0] != "2.4.0" {
		t.Fatalf("Releases() = %v", all)
	}
	for _, release := range all {
		for _, name := range []string{"read", "write", "exit_group", "socket", "openat"} {
			for _, arch := range []string{"x86_64", "x86", "aarch64"} {
				if ok, supported := Resolves(release, arch, name); !ok || !supported {
					t.Errorf("Resolves(%s, %s, %s) = %t, %t", release, arch, name, ok, supported)
				}
			}
		}
	}
}

func TestResolves(t *testing.T) {
	for _, tc := range []struct {
		release, arch, name string
		resolves, supported bool
	}{
		{"2.4.4", "riscv64", "read", false, false},
		{"2.5.0", "riscv64", "read", true, true},
		{"2.6.2", "x86_64", "no_such_call", false, true},
		{"2.6.2", "aarch64", "open", false, true},
		{"2.4.1", "aarch64", "getrlimit", true, true},
		{"2.4.2", "aarch64", "getrlimit", false, true},
		{"2.4.4", "aarch64", "getrlimit", true, true},
		{"1.0.0", "x86_64", "read", false, false},
		{"2.6.2", "mips", "read", false, false},
	} {
		resolves, supported := Resolves(tc.release, tc.arch, tc.name)
		if resolves != tc.resolves || supported != tc.supported {
			t.Errorf("Resolves(%s, %s, %s) = %t, %t, want %t, %t",
				tc.release, tc.arch, tc.name, resolves, supported, tc.resolves, tc.supported)
		}
	}
}

func TestRelease(t *testing.T) {
	newest := releases[len(releases)-1]
	for _, tc := range []struct {
		version, release string
		beyond, ok       bool
	}{
		{"2.5.4", "2.5.4", false, true},
		{"2.5.2-2.el9", "2.5.2", false, true},
		{"2.5.3-2ubuntu3~22.04.1", "2.5.3", false, true},
		{"2.5.4-1+deb12u1", "2.5.4", false, true},
		{"1:2.6.0-2ubuntu5", "2.6.0", false, true},
		{"2.5.7", "2.5.6", true, true},
		{"2.10.0", newest, true, true},
		{"2.3.3", "", false, false},
		{"2.6.0~rc1", "", false, false},
		{"2.6", "", false, false},
		{"", "", false, false},
	} {
		release, beyond, ok := Release(tc.version)
		if release != tc.release || beyond != tc.beyond || ok != tc.ok {
			t.Errorf("Release(%q) = %q, %t, %t, want %q, %t, %t",
				tc.version, release, beyond, ok, tc.release, tc.beyond, tc.ok)
		}
	}
}

// TestReleaseProfiles reads the version of every recorded distribution.
func TestReleaseProfiles(t *testing.T) {
	paths, err := filepath.Glob("../../kernel/profiles/*.json")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			Userspace struct {
				Libseccomp string `json:"libseccomp"`
			} `json:"userspace"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		v := p.Userspace.Libseccomp
		if v == "" {
			continue
		}
		found++
		if release, beyond, ok := Release(v); !ok || beyond || !strings.HasPrefix(v, release+"-") {
			t.Errorf("%s: Release(%q) = %q, %t, %t", path, v, release, beyond, ok)
		}
	}
	if found == 0 {
		t.Fatal("no profile has a libseccomp version")
	}
}

// TestGenerated checks that ztables.go is what names.txt says.
func TestGenerated(t *testing.T) {
	data, err := os.ReadFile("testdata/names.txt")
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	names, gaps := 0, 0
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		l := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "#"):
		case l[0] == "release":
			listed = append(listed, l[1])
		case l[0] == "arch":
			if got := releases[archSince[l[1]]]; got != l[2] {
				t.Errorf("%s: first release %s, want %s", l[1], got, l[2])
			}
		default:
			arch, name := l[0], l[1]
			if _, err := strconv.Atoi(l[2]); err != nil && l[2] != "mux" {
				t.Errorf("%s: bad number", line)
			}
			names++
			var lost []string
			if len(l) == 6 {
				lost = strings.Split(l[5], ",")
				gaps++
			}
			first := slices.Index(releases, l[3])
			for i, release := range releases {
				_, known := Resolves(release, arch, "read")
				want := known && i >= first && !slices.Contains(lost, release)
				if got, _ := Resolves(release, arch, name); got != want {
					t.Errorf("Resolves(%s, %s, %s) = %t, want %t", release, arch, name, got, want)
				}
			}
		}
	}
	if !slices.Equal(listed, releases) {
		t.Errorf("releases = %v, names.txt has %v", releases, listed)
	}
	rows := 0
	for _, m := range nameSince {
		rows += len(m)
	}
	if rows != names || len(nameGaps) != gaps {
		t.Errorf("ztables.go has %d names and %d gaps, names.txt %d and %d", rows, len(nameGaps), names, gaps)
	}
}
