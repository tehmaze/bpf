package policy

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

func listing(t *testing.T, path string) *seccomp.SystemdGroupTable {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tab, err := seccomp.ParseSystemdGroups(data)
	if err != nil {
		t.Fatal(err)
	}

	return tab
}

// comments drops the header, which names the build or the table.
func comments(b []byte) string {
	var keep []string

	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "#") {
			keep = append(keep, l)
		}
	}

	return strings.Join(keep, "\n")
}

func TestSystemdBuildAndGroupTable(t *testing.T) {
	rows := []struct {
		release int
		build   string
		path    string
	}{
		{252, "el9", "../testdata/systemd/v252-almalinux9/x86_64/syscall-filter.txt"},
		{257, "el10", "../testdata/systemd/v257-almalinux10/x86_64/syscall-filter.txt"},
	}

	for _, r := range rows {
		t.Run(r.build, func(t *testing.T) {
			tab := listing(t, r.path)

			c, err := baselineDoc(t).Compile(Target{Architectures: []string{"x86_64"}})
			if err != nil {
				t.Fatal(err)
			}

			// No release: the newest that has the build.
			viaBuild, _, err := c.Systemd(SystemdOptions{Groups: true, Build: r.build})
			if err != nil {
				t.Fatal(err)
			}

			viaTable, _, err := c.Systemd(SystemdOptions{Release: r.release, Groups: true, GroupTable: tab})
			if err != nil {
				t.Fatal(err)
			}

			if comments(viaBuild) != comments(viaTable) {
				t.Errorf("build and table drop-ins differ:\n%s\n---\n%s", viaBuild, viaTable)
			}

			if !strings.Contains(string(viaBuild), "("+r.build+")") {
				t.Errorf("header does not name the build:\n%s", viaBuild)
			}

			if !strings.Contains(string(viaTable), "(groups of the host)") {
				t.Errorf("header does not say the groups come from the host:\n%s", viaTable)
			}
		})
	}
}

func TestSystemdBuildAndGroupTableErrors(t *testing.T) {
	c, err := baselineDoc(t).Compile(Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	tab := listing(t, "../testdata/systemd/v252-almalinux9/x86_64/syscall-filter.txt")

	tests := []struct {
		name string
		opts SystemdOptions
		want error
	}{
		{"both", SystemdOptions{Build: "el9", GroupTable: tab}, seccomp.ErrSystemdGroups},
		{"unknown build", SystemdOptions{Build: "el8"}, seccomp.ErrSystemdBuild},
		{"build of another release", SystemdOptions{Release: 257, Build: "el9"}, seccomp.ErrSystemdBuild},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := c.Systemd(tt.opts); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}

	// The newest release needs @known, which this listing defines.
	if _, _, err := c.Systemd(SystemdOptions{GroupTable: tab}); err != nil {
		t.Errorf("newest release with the el9 listing: %v", err)
	}
}
