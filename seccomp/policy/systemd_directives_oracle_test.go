package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sdDirectiveFixture is a policy that compiles to one directive of systemd
// (testdata/systemd/directives/<name>.yaml). The oracle installs its drop-in
// as unit directive-<name> on every release it is exact for.
type sdDirectiveFixture struct {
	name string

	// line is the line of the drop-in that the policy becomes.
	line string

	// lineUntil257 is the line for systemd 257 and older, when it differs.
	lineUntil257 string

	// minRelease and maxRelease bound the releases (0: no bound).
	minRelease int
	maxRelease int

	// variants are the policies of the releases the default one does not
	// say right: the first whose range holds the release names the policy.
	variants []sdVariant
}

// sdVariant is the policy <name>-<suffix>.yaml of a fixture for the releases
// from minRelease to maxRelease (0: no bound).
type sdVariant struct {
	suffix     string
	minRelease int
	maxRelease int
}

// since262 is the variant of systemd 262 and later: 262.1 compares the
// arguments of socket() and setns() on their low 32 bits and has
// RestrictRealtime= refuse sched_setattr(), which the policy of the older
// releases does not say.
var since262 = []sdVariant{{suffix: "262", minRelease: 262}}

// docFor returns the parser of the policy for the release, or nil for the
// default policy of the fixture.
func (d sdDirectiveFixture) docFor(release int) func(testing.TB) *Document {
	for _, v := range d.variants {
		if release < v.minRelease || (v.maxRelease != 0 && release > v.maxRelease) {
			continue
		}

		return func(t testing.TB) *Document {
			t.Helper()

			doc := parseDirectiveFixture(t, d.name+"-"+v.suffix)

			// The drop-in is the one the machines installed, its header
			// included, which names the fixture of the default policy.
			doc.Metadata.Name = d.name
			doc.file = filepath.Join("testdata", "systemd", "directives", d.name+".yaml")

			return doc
		}
	}

	return nil
}

// doc parses the policy of the fixture.
func (d sdDirectiveFixture) doc(t testing.TB) *Document {
	t.Helper()

	return parseDirectiveFixture(t, d.name)
}

func parseDirectiveFixture(t testing.TB, name string) *Document {
	t.Helper()

	f, err := ParseFile(filepath.Join("testdata", "systemd", "directives", name+".yaml"), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

// sdDirectiveFixtures are the directives the systemd output writes
// (systemd_directives.go), each in a policy of its own. The baseline-args
// units cover RestrictAddressFamilies=, RestrictNamespaces=yes and
// LockPersonality= together from 252 on; these cover every release and the
// other forms.
var sdDirectiveFixtures = []sdDirectiveFixture{
	{name: "af-allow", line: "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"},
	{name: "af-deny", line: "RestrictAddressFamilies=~AF_PACKET AF_ALG", variants: since262},
	{name: "ns-some", line: "RestrictNamespaces=~net user", lineUntil257: "RestrictNamespaces=cgroup ipc mnt pid uts time", minRelease: 252, variants: since262},
	{name: "ns-some-pre252", line: "RestrictNamespaces=~net user", maxRelease: 251, variants: []sdVariant{{suffix: "250", minRelease: 250}}},
	{name: "personality", line: "LockPersonality=yes"},
	// From 254 a kernel that has PR_SET_MDWE (6.3) gets prctl() instead of a
	// filter, so the 254 drop-in has no dump to compare on such a machine.
	{name: "mdwe", line: "MemoryDenyWriteExecute=yes", maxRelease: 254},
	{name: "suid", line: "RestrictSUIDSGID=yes", minRelease: 252, variants: []sdVariant{{suffix: "253", minRelease: 253, maxRelease: 253}}},
	{name: "suid-pre252", line: "RestrictSUIDSGID=yes", maxRelease: 251, variants: []sdVariant{{suffix: "pre248", maxRelease: 247}}},
	{name: "realtime", line: "RestrictRealtime=yes", variants: since262},
}

// TestSystemdDirectiveGolden checks the drop-in of each directive fixture,
// for every pinned release it is exact for and both machines, against
// testdata/systemd/<distro>/directive-<name>.<machine>.conf, which gen.sh of
// the oracle installs. Run with -update to rewrite them. A release outside
// the range of a fixture has no drop-in file.
func TestSystemdDirectiveGolden(t *testing.T) {
	for _, row := range sdRows(t) {
		for _, m := range sdMachines {
			for _, d := range sdDirectiveFixtures {
				u := sdOracleUnit{unit: "directive-" + d.name, doc: d.doc, docFor: d.docFor, minRelease: d.minRelease, maxRelease: d.maxRelease}
				name := fmt.Sprintf("%s/%s.%s", row.dir, u.unit, m.name)
				golden := filepath.Join("testdata", "systemd", name+".conf")

				t.Run(name, func(t *testing.T) {
					if !u.in(row.release) {
						if _, err := os.Stat(golden); err == nil {
							t.Errorf("%s exists, but systemd %d is outside the range of the fixture", golden, row.release)
						}

						return
					}

					_, got, err := u.compile(t, row.release, m.arches)
					if err != nil {
						t.Fatalf("%v\n%v", err, DiagnosticsOf(err))
					}

					line := d.line
					if d.lineUntil257 != "" && row.release <= 257 {
						line = d.lineUntil257
					}

					if !strings.Contains(string(got), "\n"+line+"\n") {
						t.Errorf("drop-in lacks %q:\n%s", line, got)
					}

					if strings.Contains(string(got), "SystemCallFilter=~") {
						t.Errorf("rules left over as a filter line:\n%s", got)
					}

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
				})
			}
		}
	}
}
