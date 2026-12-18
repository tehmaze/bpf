package seccomp

import (
	"errors"
	"reflect"
	"testing"
)

func TestSystemdBehaviorOf(t *testing.T) {
	v245 := SystemdBehavior{
		Release:       245,
		DefaultGroups: []string{"@default"},
	}

	v249 := v245
	v249.Release = 249
	v249.SystemCallLog = true
	v249.KillSuffix = true
	v249.KillErrorNumber = true
	v249.RISCV64Architecture = true
	v249.AllowListErrorWords = true
	v249.AllowListSuffixSkipped = true

	v252 := v249
	v252.Release = 252

	v255 := v252
	v255.Release = 255
	v255.UnknownCallsENOSYS = true
	v255.KnownGroup = "@known"

	v256 := v255
	v256.Release = 256
	v256.ExemptCalls = []string{"write"}

	want := map[int]SystemdBehavior{245: v245, 249: v249, 252: v252, 255: v255, 256: v256}

	for _, r := range []int{257, 258, 259} {
		b := v256
		b.Release = r
		want[r] = b
	}

	for _, r := range SystemdReleases() {
		w, ok := want[r]
		if !ok {
			t.Errorf("release %d has no expectation", r)

			continue
		}

		got, err := SystemdBehaviorOf(r)
		if err != nil {
			t.Fatalf("SystemdBehaviorOf(%d): %v", r, err)
		}

		if !reflect.DeepEqual(got, w) {
			t.Errorf("SystemdBehaviorOf(%d) = %+v, want %+v", r, got, w)
		}
	}

	if len(want) != len(SystemdReleases()) {
		t.Errorf("expectations for %d releases, %d pinned", len(want), len(SystemdReleases()))
	}
}

func TestSystemdBehaviorOfNewest(t *testing.T) {
	rs := SystemdReleases()
	newest := rs[len(rs)-1]

	got, err := SystemdBehaviorOf(0)
	if err != nil {
		t.Fatal(err)
	}

	if got.Release != newest {
		t.Errorf("release 0 gave %d, want %d", got.Release, newest)
	}
}

func TestSystemdBehaviorOfUnknown(t *testing.T) {
	for _, r := range []int{1, 253, 1000} {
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
