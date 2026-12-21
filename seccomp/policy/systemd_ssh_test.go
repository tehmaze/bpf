package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// sshUnit is a systemd golden of an ssh-shell baseline.
type sshUnit struct {
	unit, builtin string
	groups        bool
}

// sshUnits are the systemd goldens of the ssh-shell baselines: each tier
// with call names, and compressed into the groups of the release.
var sshUnits = func() []sshUnit {
	var out []sshUnit

	for _, tier := range sshTiers {
		out = append(out, sshUnit{tier.name, tier.name, false}, sshUnit{tier.name + "-groups", tier.name, true})
	}

	return out
}()

// sshDropIn compiles an ssh-shell baseline as the drop-in of a release.
func sshDropIn(t testing.TB, builtin string, rel int, arches []string, groups bool) (*Compiled, []byte, error) {
	t.Helper()

	f, err := Builtin(builtin)
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(Target{Architectures: arches, Systemd: strconv.Itoa(rel)})
	if err != nil {
		t.Fatal(err)
	}

	out, _, err := c.Systemd(SystemdOptions{Groups: groups})

	return c, out, err
}

// TestSystemdSSHGolden checks the drop-ins of the ssh-shell baselines for
// every pinned release and both machines against
// testdata/systemd/<distro>/<unit>.<machine>.conf. Before systemd 252 the
// namespace rules have no directive, and the drop-in fails with SP1040.
func TestSystemdSSHGolden(t *testing.T) {
	testenv.SkipUnderRace(t)
	for _, row := range sdRows(t) {
		for _, m := range sdMachines {
			for _, u := range sshUnits {
				name := fmt.Sprintf("%s/%s.%s", row.dir, u.unit, m.name)

				t.Run(name, func(t *testing.T) {
					_, got, err := sshDropIn(t, u.builtin, row.release, m.arches, u.groups)

					if row.release < 252 {
						if err == nil || !strings.Contains(err.Error(), "SP1040") || !strings.Contains(err.Error(), "rule new-namespaces") {
							t.Fatalf("want SP1040 for the namespaces rule before systemd 252, got %v", err)
						}

						return
					}

					if err != nil {
						t.Fatal(err)
					}

					golden := filepath.Join("testdata", "systemd", name+".conf")

					if *update {
						if err := os.WriteFile(golden, got, 0o644); err != nil {
							t.Fatal(err)
						}
					}

					want, err := os.ReadFile(golden)
					if err != nil {
						t.Fatal(err)
					}

					if string(got) != string(want) {
						t.Errorf("drop-in differs from %s (run go test -update)\n--- got\n%s--- want\n%s", golden, got, want)
					}

					for _, line := range []string{"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictNamespaces=yes", "LockPersonality=yes"} {
						if !strings.Contains(string(got), line+"\n") {
							t.Errorf("drop-in lacks %q", line)
						}
					}

					if !strings.Contains(string(got), ":kill") {
						t.Error("drop-in kills on nothing")
					}
				})
			}
		}
	}
}

// sshOracleUnits are the ssh-shell drop-ins as units of the policy oracle
// (sdOracleUnits): TestSystemdOracle replays their dumps, argument values
// included, and TestSystemdProbe checks what a unit under them saw.
func sshOracleUnits() []sdOracleUnit {
	var out []sdOracleUnit

	for _, u := range sshUnits {
		doc := func(t testing.TB) *Document {
			t.Helper()

			f, err := Builtin(u.builtin)
			if err != nil {
				t.Fatal(err)
			}

			return f.Documents[0]
		}

		out = append(out, sdOracleUnit{unit: u.unit, doc: doc, groups: u.groups, minRelease: 252})
	}

	return out
}
