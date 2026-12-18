package seccomp

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSystemdBehaviorOf(t *testing.T) {
	// The first release of each change, see sdBehavior.
	base := SystemdBehavior{DefaultGroups: []string{"@default"}}

	v247 := base
	v247.SystemCallLog = true
	v247.KillErrorNumber = true
	v247.RISCV64Architecture = true

	v248 := v247
	v248.KillSuffix = true
	v248.AllowListErrorWords = true
	v248.AllowListSuffixSkipped = true

	v255 := v248
	v255.UnknownCallsENOSYS = true
	v255.KnownGroup = "@known"

	v256 := v255
	v256.ExemptCalls = []string{"write"}

	for _, r := range SystemdReleases() {
		w := base

		switch {
		case r >= 256:
			w = v256
		case r >= 255:
			w = v255
		case r >= 248:
			w = v248
		case r >= 247:
			w = v247
		}

		w.Release = r

		got, err := SystemdBehaviorOf(r)
		if err != nil {
			t.Fatalf("SystemdBehaviorOf(%d): %v", r, err)
		}

		if !reflect.DeepEqual(got, w) {
			t.Errorf("SystemdBehaviorOf(%d) = %+v, want %+v", r, got, w)
		}
	}
}

// oracleReleases is the releases with an upstream row (no build column) in
// the oracle table: the ones whose filters were compared with a systemd.
func oracleReleases(t *testing.T) []int {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "systemd", "oracle", "releases.tsv"))
	if err != nil {
		t.Fatal(err)
	}

	var out []int

	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		f := strings.Split(line, "\t")
		if len(f) != 4 {
			continue
		}

		n, err := strconv.Atoi(f[1])
		if err != nil {
			t.Fatalf("releases.tsv: %q: %v", line, err)
		}

		out = append(out, n)
	}

	slices.Sort(out)

	return out
}

func TestSystemdReleasesAllFrom245(t *testing.T) {
	rs := SystemdReleases()

	if rs[0] != 245 {
		t.Fatalf("oldest release %d, want 245", rs[0])
	}

	for i := 1; i < len(rs); i++ {
		if rs[i] != rs[i-1]+1 {
			t.Fatalf("releases %v are not consecutive", rs)
		}
	}

	for _, r := range rs {
		groups, err := SystemdGroups(r)
		if err != nil {
			t.Fatalf("SystemdGroups(%d): %v", r, err)
		}

		if len(groups) == 0 {
			t.Errorf("release %d has no groups", r)
		}

		def, err := SystemdGroup(r, "@default")
		if err != nil || len(def) == 0 {
			t.Errorf("release %d: @default = %v, %v", r, def, err)
		}

		if r >= 247 {
			if known, err := SystemdGroup(r, "@known"); err != nil || len(known) == 0 {
				t.Errorf("release %d: @known = %d names, %v", r, len(known), err)
			}
		}
	}
}

// TestSystemdReleasesHaveOracle fails for a table that was added without a
// dump: every release needs a row without a build column in the oracle table.
func TestSystemdReleasesHaveOracle(t *testing.T) {
	have := oracleReleases(t)

	for _, r := range SystemdReleases() {
		if !slices.Contains(have, r) {
			t.Errorf("release %d has a group table and no row in testdata/systemd/oracle/releases.tsv", r)
		}
	}
}

func TestSystemdBehaviorOfNewest(t *testing.T) {
	rels := SystemdReleases()
	want := rels[len(rels)-1]

	got, err := SystemdBehaviorOf(0)
	if err != nil {
		t.Fatal(err)
	}

	if got.Release != want {
		t.Errorf("release 0 gave %d, want the newest, %d", got.Release, want)
	}

	for _, r := range []int{244, 263, 999} {
		if _, err := SystemdBehaviorOf(r); !errors.Is(err, ErrSystemdRelease) {
			t.Errorf("SystemdBehaviorOf(%d) = %v, want ErrSystemdRelease", r, err)
		}
	}
}

func TestSystemdBehaviorOfUnknown(t *testing.T) {
	for _, r := range []int{1, 244, 1000} {
		if _, err := SystemdBehaviorOf(r); !errors.Is(err, ErrSystemdRelease) {
			t.Errorf("SystemdBehaviorOf(%d): err = %v, want ErrSystemdRelease", r, err)
		}
	}
}

func TestSystemdBehaviorOfCopies(t *testing.T) {
	b, err := SystemdBehaviorOf(256)
	if err != nil {
		t.Fatal(err)
	}

	b.ExemptCalls[0] = "read"
	b.DefaultGroups[0] = "@x"

	again, _ := SystemdBehaviorOf(256)
	if again.ExemptCalls[0] != "write" || again.DefaultGroups[0] != "@default" {
		t.Errorf("mutating a result changed the table: %+v", again)
	}
}

// TestSystemdBehaviorMatchesPolicy checks that the facts the table states
// are what SystemdDirectives.Policy does for each pinned release.
func TestSystemdBehaviorMatchesPolicy(t *testing.T) {
	ar := ArchX86_64

	allow, err := ParseSystemdDirectives([]byte("SystemCallFilter=read\nSystemCallErrorNumber=EPERM"))
	if err != nil {
		t.Fatal(err)
	}

	deny, err := ParseSystemdDirectives([]byte("SystemCallFilter=~write"))
	if err != nil {
		t.Fatal(err)
	}

	// A call number no table names: only an allow list that fails unknown
	// numbers with ENOSYS answers differently from the list's error.
	const unknownNr = 9999 // no table names it

	for _, r := range SystemdReleases() {
		b, err := SystemdBehaviorOf(r)
		if err != nil {
			t.Fatal(err)
		}

		p, err := allow.Policy(SystemdOptions{Release: r, Native: ar})
		if err != nil {
			t.Fatalf("release %d: %v", r, err)
		}

		wantUnknown := ActErrno(1)
		if b.UnknownCallsENOSYS {
			wantUnknown = ActErrno(38)
		}

		if got := p.Evaluate(ar, &Data{NR: unknownNr, Arch: ar.AuditArch()}); got != wantUnknown {
			t.Errorf("release %d: unknown number = %v, want %v", r, got, wantUnknown)
		}

		// A call of KnownGroup that the native table has gets the list's error.
		if b.UnknownCallsENOSYS {
			names, err := SystemdGroup(r, b.KnownGroup)
			if err != nil || len(names) == 0 {
				t.Fatalf("release %d: group %q: %v", r, b.KnownGroup, err)
			}
		}

		if got := actionOf(t, p, ar, "mount"); got != ActErrno(1) {
			t.Errorf("release %d: mount = %v, want EPERM", r, got)
		}

		for _, call := range []string{"write"} {
			exempt := false

			for _, n := range b.ExemptCalls {
				exempt = exempt || n == call
			}

			got := actionOf(t, p, ar, call)
			if exempt && got != ActAllow {
				t.Errorf("release %d: %s in an allow list = %v, want allow (exempt)", r, call, got)
			}

			if !exempt && got == ActAllow {
				t.Errorf("release %d: %s in an allow list is allowed, table says not exempt", r, call)
			}
		}

		q, err := deny.Policy(SystemdOptions{Release: r, Native: ar})
		if err != nil {
			t.Fatalf("release %d: %v", r, err)
		}

		denied := actionOf(t, q, ar, "write") != ActAllow
		if denied == (len(b.ExemptCalls) > 0) {
			t.Errorf("release %d: write denied = %v with ExemptCalls %v", r, denied, b.ExemptCalls)
		}
	}
}

func actionOf(t *testing.T, p *Policy, arch Arch, name string) Action {
	t.Helper()

	nr, ok := arch.Syscall(name)
	if !ok {
		t.Fatalf("%v has no %s", arch, name)
	}

	return p.Evaluate(arch, &Data{NR: nr, Arch: arch.AuditArch()})
}
