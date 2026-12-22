package profiles_test

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/profilediff"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/kernel"
)

// kernelDir is package kernel in the root module, whose profiles and
// test data these tests check.
const kernelDir = "../../../kernel"

var update = flag.Bool("update", false, "rewrite the golden files of kernel/testdata")

// golden compares data with the file name of kernel/testdata, rewriting it
// first with -update.
func golden(t *testing.T, name string, data []byte) {
	t.Helper()

	path := filepath.Join(kernelDir, "testdata", name)
	if *update {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(data, want) {
		t.Errorf("%s differs from the golden file: run go test ./profiles -update in internal/harness and review the diff", name)
	}
}

// profileJSON reads the committed file of a profile.
func profileJSON(t testing.TB, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "-")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// compared reports whether a key of a difference is one a probe and the
// mainline tables both speak of: the global categories. The per-type helper
// and attach records have no mainline data, and neither do the user
// notification features; only the system calls of the architecture that was
// probed, arch, are.
func compared(key, arch string) bool {
	switch {
	case strings.HasPrefix(key, "seccompNotify:"):
		return false
	case strings.HasPrefix(key, "feature:"):
		// A recorded profile does not probe the kernel capability features,
		// so it leaves them Unknown; they are not compared with mainline.
		return false
	case strings.HasPrefix(key, "syscall:"):
		return strings.HasPrefix(key, "syscall:"+arch+":")
	case strings.HasPrefix(key, "helper:"), strings.HasPrefix(key, "attach:"):
		return strings.Count(key, ":") == 1
	case strings.HasPrefix(key, "limit:"):
		return key == "limit:max_insns"
	}
	return true
}

// mustDecide are the categories where a profile may not leave a feature
// Unknown that the mainline tables know: the probe has a definite answer for
// them on every kernel, apart from the listed exceptions.
func mustDecide(key string) bool {
	for _, p := range []string{"prog:", "map:", "isa:", "seccompAction:", "seccompFlag:"} {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// An exception explains a difference between a probed set and the mainline
// set of its base: "key | kernels | state | reason" in
// testdata/mainline_exceptions.txt (kernels are series) and
// testdata/profile_exceptions.txt (kernels are profile names).
type exception struct {
	key     string
	kernels []string
	state   kernel.State
	reason  string

	// line is the line of the file the exception is on, counted from 1.
	line int

	used bool
}

func (e *exception) covers(key, kernel string, st kernel.State) bool {
	return e.key == key && e.state == st && (slices.Contains(e.kernels, "*") || slices.Contains(e.kernels, kernel))
}

func loadExceptions(t *testing.T, file string) []*exception {
	t.Helper()
	f, err := os.Open(filepath.Join(kernelDir, "testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []*exception
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 {
			t.Fatalf("%s:%d: want key | kernels | state | reason", file, n)
		}
		e := &exception{key: strings.TrimSpace(fields[0]), reason: strings.TrimSpace(fields[3]), line: n}
		for k := range strings.SplitSeq(fields[1], ",") {
			e.kernels = append(e.kernels, strings.TrimSpace(k))
		}
		switch s := strings.TrimSpace(fields[2]); s {
		case "present":
			e.state = kernel.Present
		case "absent":
			e.state = kernel.Absent
		case "unknown":
			e.state = kernel.Unknown
		default:
			t.Fatalf("%s:%d: state %q", file, n, s)
		}
		if e.reason == "" {
			t.Fatalf("%s:%d: an exception needs a reason", file, n)
		}
		out = append(out, e)
	}
	return out
}

func series(v bpf.KernelVersion) string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// TestProfileValidation is the validation of the committed profiles: each
// parses, matches its manifest line (name and sha256), round-trips byte for
// byte through UnmarshalJSON and MarshalJSON (oracle 7, the offline half:
// the same set always gives the same bytes), and leaves no feature Unknown
// that the mainline tables know in the categories that must be decided.
func TestProfileValidation(t *testing.T) {
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := vmrun.Kernels()
	if err != nil {
		t.Fatal(err)
	}
	mainlineExceptions := loadExceptions(t, "mainline_exceptions.txt")
	profileExceptions := loadExceptions(t, "profile_exceptions.txt")

	infos := kernel.Profiles()
	if len(infos) == 0 {
		t.Fatal("no profiles")
	}
	seen := map[string]bool{}
	for _, info := range infos {
		seen[info.Name] = true
		t.Run(info.Name, func(t *testing.T) {
			s, err := kernel.Profile(info.Name)
			if err != nil {
				t.Fatal(err)
			}
			if s.Name() != info.Name || s.Release() != info.Release || s.Package() != info.Kernel {
				t.Errorf("Profiles and Profile disagree: %+v and %q %q %+v", info, s.Name(), s.Release(), s.Package())
			}
			raw := profileJSON(t, filepath.Join(kernelDir, "profiles"), info.Name)
			again, err := s.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(bytes.TrimRight(raw, "\n"), bytes.TrimRight(again, "\n")) {
				t.Error("the file does not round-trip through UnmarshalJSON and MarshalJSON; regenerate it")
			}
			if len(raw) == 0 || raw[len(raw)-1] != '\n' {
				t.Error("the file does not end in a newline")
			}
			if d := s.Diff(s); len(d) != 0 {
				t.Errorf("a profile differs from itself: %v", d)
			}
			want := "x86_64"
			if distro.ProfileArch(info.Name) == "arm64" {
				want = "aarch64"
			}
			if s.Arch() != want {
				t.Errorf("arch %q, want %q", s.Arch(), want)
			}

			// The manifest line, or the pinned mainline kernel.
			if info.Distro == "mainline" {
				k, err := vmrun.Find(pinned, info.Version)
				if err != nil {
					t.Fatal(err)
				}
				if got := "sha256:" + info.Kernel.SHA256; got != k.Digest || s.Release() != k.Release() {
					t.Errorf("pinned %s is %s %s; the profile has %s %s", k.Version, k.Release(), k.Digest, s.Release(), got)
				}
			} else {
				es := m.Profile(info.Name)
				if len(es) == 0 {
					t.Fatalf("no manifest line for %s", info.Name)
				}
				if info.Kernel.SHA256 != es[0].SHA256 || info.Kernel.URL != es[0].URL || info.Kernel.Name != distro.PackageFile(es[0].URL) {
					t.Errorf("the profile pins %+v, the manifest %+v", info.Kernel, es[0])
				}
				if us := s.Userspace(); us.Systemd == "" || us.Libseccomp == "" {
					t.Errorf("userspace %+v: systemd and libseccomp are packaged by every distribution", us)
				}
			}

			// Decided where it must be.
			base := kernel.Mainline(s.Kernel())
			for _, d := range s.Diff(base) {
				if d.A != kernel.Unknown || d.B == kernel.Unknown || !mustDecide(d.Key) || !compared(d.Key, s.Arch()) {
					continue
				}
				if explained(d.Key, series(s.Kernel()), info.Name, d.A, mainlineExceptions, profileExceptions) {
					continue
				}
				t.Errorf("%s is unknown, where mainline %s says %v", d.Key, series(s.Kernel()), d.B)
			}
			for _, a := range info.Aliases {
				if got, err := kernel.Profile(a); err != nil || got != s {
					t.Errorf("alias %q: %v, %v", a, got, err)
				}
			}
		})
	}
	// Every manifest profile has its file, except the cross-check builds.
	for _, name := range m.Profiles() {
		if !strings.Contains(name, "/") && !seen[name] {
			t.Errorf("manifest profile %s has no file in kernel/profiles", name)
		}
	}
	for _, name := range vmrun.ProfileNames(pinned) {
		if !seen[name] {
			t.Errorf("pinned mainline kernel %s has no profile", name)
		}
	}
}

// explained reports whether an exception covers a difference, and marks it
// used.
func explained(key, ser, profile string, st kernel.State, mainline, profiles []*exception) bool {
	for _, e := range mainline {
		if e.covers(key, ser, st) {
			e.used = true
			return true
		}
	}
	for _, e := range profiles {
		if e.covers(key, profile, st) {
			e.used = true
			return true
		}
	}
	return false
}

func TestProfileAliases(t *testing.T) {
	newest := func(major string) string {
		var best string
		for _, p := range kernel.Profiles() {
			if p.Distro == "rhel" && p.Build != "" && strings.HasPrefix(p.Version, major+".") {
				if best == "" || distro.CompareRPM(p.Version, strings.TrimPrefix(best, "rhel-")) > 0 {
					best = p.Name
				}
			}
		}
		return best
	}
	for _, major := range []string{"9", "10"} {
		want, err := kernel.Profile(newest(major))
		if err != nil {
			t.Fatal(err)
		}
		got, err := kernel.Profile("rhel-" + major)
		if err != nil {
			t.Fatalf("rhel-%s: %v", major, err)
		}
		if got != want {
			t.Errorf("rhel-%s is %s, want %s", major, got.Name(), want.Name())
		}
		if !slices.Contains(got.Aliases(), "rhel-"+major) {
			t.Errorf("%s does not list the alias rhel-%s: %v", got.Name(), major, got.Aliases())
		}
	}
	// An alias is on the newest minor release only.
	s, err := kernel.Profile("rhel-9.4")
	if err != nil || len(s.Aliases()) != 0 {
		t.Errorf("rhel-9.4: %v %v", s.Aliases(), err)
	}

	_, err = kernel.Profile("rhel-99")
	if !errors.Is(err, kernel.ErrUnknownProfile) || !strings.Contains(err.Error(), "rhel-9.4") {
		t.Errorf("unknown profile: %v", err)
	}
	// The same set every time, and a copy of the list.
	a, _ := kernel.Profile("debian-12")
	b, _ := kernel.Profile("debian-12")
	if a != b {
		t.Error("Profile returns a different set on each call")
	}
	list := kernel.Profiles()
	if !sort.SliceIsSorted(list, func(i, j int) bool { return list[i].Name < list[j].Name }) {
		t.Error("Profiles is not sorted by name")
	}
	list[0].Name = "changed"
	list[0].Aliases = append(list[0].Aliases, "x")
	if kernel.Profiles()[0].Name == "changed" {
		t.Error("Profiles returns its own slice")
	}
}

// TestRebuildAgreement is oracle 5: kernels of one RHEL minor release built
// independently from one source (AlmaLinux and Rocky) have the same features.
func TestRebuildAgreement(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(kernelDir, "testdata", "crosscheck", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no cross-check builds: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var cross kernel.Set
		if err := cross.UnmarshalJSON(raw); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		name, _, ok := strings.Cut(cross.Name(), "/")
		if !ok {
			t.Fatalf("%s: %q is not a cross-check build", f, cross.Name())
		}
		t.Run(cross.Name(), func(t *testing.T) {
			ref, err := kernel.Profile(name)
			if err != nil {
				t.Fatal(err)
			}
			if cross.Distro().Build == ref.Distro().Build {
				t.Errorf("both are builds by %q: not independent", ref.Distro().Build)
			}
			t.Logf("%s (%s) against %s (%s)", cross.Name(), cross.Release(), ref.Name(), ref.Release())
			for _, d := range ref.Diff(&cross) {
				t.Errorf("%s: %s says %v, %s says %v", d.Key, ref.Name(), d.A, cross.Name(), d.B)
			}
			// The userspace is the other distribution's: not compared.
			for _, opt := range distro.FactOptions() {
				x, _ := ref.Config(opt)
				y, _ := cross.Config(opt)
				if x != y {
					t.Errorf("CONFIG_%s: %q in %s, %q in %s", opt, x, ref.Name(), y, cross.Name())
				}
			}
		})
	}
}

// nonBackporting are the profiles of distributions that follow a stable
// series without backporting BPF features (oracle 6), by the series their
// kernel is based on. The ci-kernels are the baseline.
var nonBackporting = []string{
	"debian-12", "debian-13", "oracle-10-uek8", "oracle-9-uek8", "oracle-9-uek8-arm64", "ubuntu-22.04", "ubuntu-26.04",
	"ubuntu-24.04", "ubuntu-22.04-hwe", "ubuntu-24.04-hwe", "ubuntu-26.04-hwe",
}

// TestNonBackporting is oracle 6: the profiles of distributions that do not
// backport equal the mainline set of their base release, on the entries the
// mainline tables cover, apart from the differences that
// testdata/profile_exceptions.txt explains (a config option the distribution
// leaves out, a fix its stable series took).
func TestNonBackporting(t *testing.T) {
	mainlineExceptions := loadExceptions(t, "mainline_exceptions.txt")
	profileExceptions := loadExceptions(t, "profile_exceptions.txt")
	for _, name := range nonBackporting {
		t.Run(name, func(t *testing.T) {
			s, err := kernel.Profile(name)
			if err != nil {
				t.Fatal(err)
			}
			ser := series(s.Kernel())
			base := kernel.Mainline(s.Kernel())
			for _, d := range s.Diff(base) {
				if !compared(d.Key, s.Arch()) || d.B == kernel.Unknown {
					continue
				}
				if explained(d.Key, ser, name, d.A, mainlineExceptions, profileExceptions) {
					continue
				}
				t.Errorf("%s: %s says %v, mainline %s says %v: add it to kernel/testdata/profile_exceptions.txt with a reason, or fix the probe",
					d.Key, name, d.A, ser, d.B)
			}
		})
	}
	var stale []*exception
	for _, e := range profileExceptions {
		if e.used {
			continue
		}
		if *update {
			t.Logf("profile_exceptions.txt: %s | %s | %v is not needed: removed", e.key, strings.Join(e.kernels, ","), e.state)
			stale = append(stale, e)
			continue
		}
		t.Errorf("profile_exceptions.txt: %s | %s | %v is not needed: remove it, or run go test ./profiles -run TestNonBackporting -update", e.key, strings.Join(e.kernels, ","), e.state)
	}
	if len(stale) > 0 {
		removeExceptions(t, "profile_exceptions.txt", stale)
	}
}

// removeExceptions rewrites testdata/file without the lines of the
// exceptions, and folds the blank lines that leaves into one.
func removeExceptions(t *testing.T, file string, drop []*exception) {
	t.Helper()
	name := filepath.Join(kernelDir, "testdata", file)
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	gone := make(map[int]bool, len(drop))
	for _, e := range drop {
		gone[e.line] = true
	}
	var out []string
	for i, line := range strings.Split(string(data), "\n") {
		if gone[i+1] {
			continue
		}
		if line == "" && len(out) > 0 && out[len(out)-1] == "" {
			continue
		}
		out = append(out, line)
	}
	if err := os.WriteFile(name, []byte(strings.Join(out, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
}

// backportsText renders testdata/backports.txt: what each distribution kernel
// has beyond its mainline base (backported) and what the base has that it
// lacks (missing), by profile. Only features that both sets decided count.
func backportsText(t testing.TB) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`# What each distribution kernel profile has beyond the mainline release its
# kernel is based on ("+": absent from the base, present in the profile), and
# what it lacks of that release ("-": present in the base, absent from the
# profile). Differences of the features the mainline tables cover, in
# kernel.Mainline of the base against the probed profile; a feature that
# either side does not know is not listed.
#
# Generated by the oracle of the non-backporting distributions:
#
#   go test ./profiles -run TestBackports -update (in internal/harness)
#
# A "## profile base B backported N missing M" line starts each profile.
`)
	for _, info := range kernel.Profiles() {
		if info.Distro == "mainline" {
			continue
		}
		s, err := kernel.Profile(info.Name)
		if err != nil {
			t.Fatal(err)
		}
		base := kernel.Mainline(s.Kernel())
		var diffs []kernel.Difference
		for _, d := range base.Diff(s) {
			if compared(d.Key, s.Arch()) {
				diffs = append(diffs, d)
			}
		}
		var plus, minus []string
		for _, c := range profilediff.Group(diffs) {
			// One architecture is probed, and the name of the profile says which.
			c.Scope = nil
			switch {
			case c.Backported():
				plus = append(plus, "+ "+c.String())
			case c.Removed():
				minus = append(minus, "- "+c.String())
			}
		}
		fmt.Fprintf(&b, "\n## %s base %s backported %d missing %d\n", info.Name, series(s.Kernel()), len(plus), len(minus))
		for _, l := range plus {
			b.WriteString(l + "\n")
		}
		for _, l := range minus {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// TestBackports produces testdata/backports.txt, which docs/profiles.md is
// generated from, and checks what it says: the RHEL kernels backport (the
// whole point of profiles), the non-backporting distributions do not.
func TestBackports(t *testing.T) {
	text := backportsText(t)
	golden(t, "backports.txt", []byte(text))

	counts := map[string][2]int{}
	var name string
	for line := range strings.SplitSeq(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "## "); ok {
			var base string
			var n, m int
			if _, err := fmt.Sscanf(rest, "%s base %s backported %d missing %d", &name, &base, &n, &m); err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			counts[name] = [2]int{n, m}
		}
	}
	for _, p := range []string{"rhel-9.0", "rhel-9.4", "rhel-9.8", "centos-stream-9"} {
		if c := counts[p]; c[0] == 0 {
			t.Errorf("%s: a RHEL 9 kernel (5.14) backports BPF features, but the list has %d", p, c[0])
		}
	}
	if counts["rhel-9.8"][0] < counts["rhel-9.0"][0] {
		t.Errorf("rhel-9.8 backports %d, fewer than rhel-9.0 with %d", counts["rhel-9.8"][0], counts["rhel-9.0"][0])
	}
	for _, p := range []string{"debian-13", "ubuntu-26.04"} {
		if c := counts[p]; c[0] != 0 {
			t.Errorf("%s: %d backports, expected none of a non-backporting distribution", p, c[0])
		}
	}
}
