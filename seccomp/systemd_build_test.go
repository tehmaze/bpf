package seccomp

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

func TestSystemdBuilds(t *testing.T) {
	want := map[int][]string{252: {"el9"}, 257: {"el10"}}

	for _, r := range SystemdReleases() {
		if got := SystemdBuilds(r); !slices.Equal(got, want[r]) {
			t.Errorf("SystemdBuilds(%d) = %v, want %v", r, got, want[r])
		}
	}

	if got := SystemdBuilds(253); got != nil {
		t.Errorf("SystemdBuilds(253) = %v, want nil", got)
	}
}

func TestSystemdBuildAccessorsMatchUpstream(t *testing.T) {
	for _, r := range append(SystemdReleases(), 0) {
		a, err := SystemdGroups(r)
		if err != nil {
			t.Fatal(err)
		}

		b, err := systemdBuildGroups(r, "")
		if err != nil || !slices.Equal(a, b) {
			t.Errorf("release %d: systemdBuildGroups(\"\") = %v, %v; want %v", r, b, err, a)
		}

		for _, g := range a {
			x, err := SystemdGroup(r, g)
			if err != nil {
				t.Fatal(err)
			}

			y, err := systemdBuildGroup(r, "", g)
			if err != nil || !slices.Equal(x, y) {
				t.Errorf("release %d %s: build \"\" differs from the plain accessor (%v)", r, g, err)
			}
		}

		bx, err := SystemdBehaviorOf(r)
		if err != nil {
			t.Fatal(err)
		}

		by, err := systemdBuildBehaviorOf(r, "")
		if err != nil || !reflect.DeepEqual(bx, by) {
			t.Errorf("release %d: systemdBuildBehaviorOf(\"\") = %+v, %v; want %+v", r, by, err, bx)
		}
	}
}

func TestSystemdBuildErrors(t *testing.T) {
	tests := []struct {
		release int
		build   string
		want    error
	}{
		{252, "el10", ErrSystemdBuild},
		{257, "el9", ErrSystemdBuild},
		{252, "nope", ErrSystemdBuild},
		{255, "el9", ErrSystemdBuild},
		{0, "nope", ErrSystemdBuild},
		{253, "", ErrSystemdRelease},
		{253, "el9", ErrSystemdRelease},
	}

	for _, tt := range tests {
		if _, err := systemdBuildGroups(tt.release, tt.build); !errors.Is(err, tt.want) {
			t.Errorf("systemdBuildGroups(%d, %q): %v, want %v", tt.release, tt.build, err, tt.want)
		}

		if _, err := systemdBuildGroup(tt.release, tt.build, "@default"); !errors.Is(err, tt.want) {
			t.Errorf("systemdBuildGroup(%d, %q): %v, want %v", tt.release, tt.build, err, tt.want)
		}

		if _, err := systemdBuildBehaviorOf(tt.release, tt.build); !errors.Is(err, tt.want) {
			t.Errorf("systemdBuildBehaviorOf(%d, %q): %v, want %v", tt.release, tt.build, err, tt.want)
		}

		_, err := ParseSystemd([]byte("SystemCallFilter=~mount"), SystemdOptions{Release: tt.release, Build: tt.build})
		if !errors.Is(err, tt.want) {
			t.Errorf("ParseSystemd(%d, %q): %v, want %v", tt.release, tt.build, err, tt.want)
		}

		_, err = (&Policy{}).MarshalSystemd(SystemdOptions{Release: tt.release, Build: tt.build})
		if !errors.Is(err, tt.want) {
			t.Errorf("MarshalSystemd(%d, %q): %v, want %v", tt.release, tt.build, err, tt.want)
		}
	}
}

func TestSystemdBuildRelease0(t *testing.T) {
	for build, rel := range map[string]int{"el9": 252, "el10": 257} {
		b, err := systemdBuildBehaviorOf(0, build)
		if err != nil {
			t.Fatal(err)
		}

		if b.Release != rel {
			t.Errorf("release 0, build %q: got %d, want %d", build, b.Release, rel)
		}
	}
}

func TestSystemdBuildBehavior(t *testing.T) {
	el9 := SystemdBehavior{
		Release:                252,
		SystemCallLog:          true,
		KillSuffix:             true,
		KillErrorNumber:        true,
		RISCV64Architecture:    true,
		AllowListErrorWords:    true,
		AllowListSuffixSkipped: true,
		DefaultGroups:          []string{"@default"},
	}

	el10 := el9
	el10.Release = 257
	el10.UnknownCallsENOSYS = true
	el10.KnownGroup = "@known"
	el10.ExemptCalls = []string{"write"}

	for build, want := range map[string]SystemdBehavior{"el9": el9, "el10": el10} {
		got, err := systemdBuildBehaviorOf(want.Release, build)
		if err != nil {
			t.Fatal(err)
		}

		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", build, got, want)
		}
	}
}

// TestSystemdBuildGroupsDiffer checks that the build tables are not the
// upstream ones: a call of the upstream group that the build lacks.
func TestSystemdBuildGroupsDiffer(t *testing.T) {
	tests := []struct {
		release      int
		build, group string
		call         string
	}{
		{252, "el9", "@default", "futex_waitv"},
		{252, "el9", "@file-system", "fchmodat2"},
		{257, "el10", "@default", "lsm_list_modules"},
		{257, "el10", "@file-system", "file_getattr"},
		{257, "el10", "@known", "usr26"},
	}

	for _, tt := range tests {
		up, err := SystemdGroup(tt.release, tt.group)
		if err != nil {
			t.Fatal(err)
		}

		b, err := systemdBuildGroup(tt.release, tt.build, tt.group)
		if err != nil {
			t.Fatal(err)
		}

		if !slices.Contains(up, tt.call) || slices.Contains(b, tt.call) {
			t.Errorf("%s of %d: upstream has %s = %v, %s build has it = %v", tt.group, tt.release, tt.call, slices.Contains(up, tt.call), tt.build, slices.Contains(b, tt.call))
		}
	}
}

// TestSystemdBuildPolicyDiffers parses the same unit with the upstream table
// and with the build's: an allow list gets the calls of @default, which
// EL9's lacks futex_waitv of.
func TestSystemdBuildPolicyDiffers(t *testing.T) {
	const conf = "SystemCallFilter=read\nSystemCallErrorNumber=EPERM"

	up, err := ParseSystemd([]byte(conf), SystemdOptions{Release: 252})
	if err != nil {
		t.Fatal(err)
	}

	el9, err := ParseSystemd([]byte(conf), SystemdOptions{Release: 252, Build: "el9"})
	if err != nil {
		t.Fatal(err)
	}

	if got := actionOf(t, up, ArchX86_64, "futex_waitv"); got != ActAllow {
		t.Errorf("upstream 252: futex_waitv = %v, want allow", got)
	}

	if got := actionOf(t, el9, ArchX86_64, "futex_waitv"); got != ActErrno(1) {
		t.Errorf("el9: futex_waitv = %v, want EPERM", got)
	}

	if reflect.DeepEqual(up, el9) {
		t.Error("policies for Build \"\" and \"el9\" are equal")
	}
}
