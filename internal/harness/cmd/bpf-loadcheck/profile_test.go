package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/kernel"
)

var updateDocs = flag.Bool("update", false, "rewrite docs/profiles.md")

func TestDescribe(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         kernel.Distro
	}{
		{"rhel-9.4", "almalinux", kernel.Distro{ID: "rhel", Version: "9.4", Build: "almalinux"}},
		{"rhel-9.4/rocky", "rocky", kernel.Distro{ID: "rhel", Version: "9.4", Build: "rocky"}},
		{"centos-stream-9", "centos", kernel.Distro{ID: "centos-stream", Version: "9"}},
		{"oracle-9-uek8", "oracle", kernel.Distro{ID: "oracle", Version: "9", Flavor: "uek8"}},
		{"oracle-9-uek8-arm64", "oracle", kernel.Distro{ID: "oracle", Version: "9", Flavor: "uek8"}},
		{"oracle-9-rhck", "oracle", kernel.Distro{ID: "oracle", Version: "9", Flavor: "rhck"}},
		{"debian-12", "debian", kernel.Distro{ID: "debian", Version: "12"}},
		{"ubuntu-24.04-hwe", "launchpad", kernel.Distro{ID: "ubuntu", Version: "24.04", Flavor: "hwe"}},
	} {
		if got := describe(tc.name, tc.source); got != tc.want {
			t.Errorf("describe(%q) = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestAliasesFor(t *testing.T) {
	all := []string{"rhel-9.8", "rhel-9.10", "rhel-9.9/rocky", "rhel-10.0", "rhel-10.2", "debian-12", "rhel-x.y", "rhel-9"}
	for name, want := range map[string]string{
		"rhel-9.10": "rhel-9", // numerically, not as text
		"rhel-10.2": "rhel-10",
		"rhel-9.8":  "",
		"rhel-10.0": "",
		"debian-12": "",
		"rhel-9":    "",
	} {
		got := aliasesFor(name, all)
		if want == "" && got != nil || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("aliasesFor(%q) = %v, want %q", name, got, want)
		}
	}
	// A cross-check build never takes the alias.
	if got := aliasesFor("rhel-9.9/rocky", all); got != nil {
		t.Errorf("cross-check alias %v", got)
	}
}

func TestBaseVersion(t *testing.T) {
	for release, want := range map[string]string{
		"5.14.0-427.42.1.el9_4.x86_64": "5.14",
		"6.12.121+deb13-amd64":         "6.12",
		"7.3.8":                        "7.3",
		"4.19.322":                     "4.19",
	} {
		v, err := baseVersion(release)
		if err != nil || v.String() != want {
			t.Errorf("baseVersion(%q) = %v, %v; want %s", release, v, err, want)
		}
	}
	if _, err := baseVersion("custom"); err == nil {
		t.Error("baseVersion accepted a release without a version")
	}
}

// probed returns the JSON a probe of a kernel like mainline 5.14 would write.
func probed(t *testing.T) []byte {
	t.Helper()
	raw, err := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 14}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAssemble(t *testing.T) {
	tg := target{
		name:    "rhel-9.4",
		entry:   &distro.Entry{Profile: "rhel-9.4", Source: "almalinux", Package: "kernel-core-5.14.0-1.el9.x86_64", SHA256: strings.Repeat("ab", 32), URL: "https://example.org/Packages/kernel-core-5.14.0-1.el9.x86_64.rpm"},
		config:  distro.Config{"BPF_JIT": "y"},
		aliases: []string{"rhel-9"},
		us:      distro.Userspace{Systemd: "252-1", Libseccomp: "2.5.2-2", DefaultRuntime: "crun"},
	}
	raw, err := assemble(tg, probed(t), "5.14.0-1.el9.x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if raw[len(raw)-1] != '\n' || bytes.HasSuffix(raw, []byte("\n\n")) {
		t.Error("the profile does not end in exactly one newline")
	}
	var s kernel.Set
	if err := s.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	if s.Name() != "rhel-9.4" || s.Release() != "5.14.0-1.el9.x86_64" || s.Kernel().String() != "5.14" {
		t.Errorf("identity: %q %q %v", s.Name(), s.Release(), s.Kernel())
	}
	if d := s.Distro(); d != (kernel.Distro{ID: "rhel", Version: "9.4", Build: "almalinux"}) {
		t.Errorf("distro %+v", d)
	}
	if p := s.Package(); p.Name != "kernel-core-5.14.0-1.el9.x86_64.rpm" || p.SHA256 != tg.entry.SHA256 || p.URL != tg.entry.URL {
		t.Errorf("package %+v", p)
	}
	if u := s.Userspace(); u.Systemd != "252-1" || u.DefaultRuntime != "crun" {
		t.Errorf("userspace %+v", u)
	}
	if v, ok := s.Config("BPF_JIT"); !ok || v != "y" {
		t.Errorf("config BPF_JIT = %q, %v", v, ok)
	}
	if got := s.Aliases(); len(got) != 1 || got[0] != "rhel-9" {
		t.Errorf("aliases %v", got)
	}
	// What the probe measured is kept.
	if d := s.Diff(kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 14})); len(d) != 0 {
		t.Errorf("assemble changed the measurement: %v", d)
	}
	// Assembling twice gives the same bytes.
	again, err := assemble(tg, probed(t), "5.14.0-1.el9.x86_64")
	if err != nil || !bytes.Equal(raw, again) {
		t.Errorf("assemble is not deterministic: %v", err)
	}
	if _, err := assemble(tg, []byte("{"), "5.14.0"); err == nil {
		t.Error("assemble accepted broken JSON")
	}
	if _, err := assemble(tg, probed(t), "weird"); err == nil {
		t.Error("assemble accepted a release without a version")
	}
}

func TestAssembleMainline(t *testing.T) {
	k := vmrun.Kernel{Version: "6.1", Tag: "6.1.194", Digest: "sha256:" + strings.Repeat("cd", 32)}
	raw, err := assemble(target{name: "mainline-6.1", kernel: &k}, probed(t), "6.1.194")
	if err != nil {
		t.Fatal(err)
	}
	var s kernel.Set
	if err := s.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	if d := s.Distro(); d.ID != "mainline" || d.Version != "6.1" {
		t.Errorf("distro %+v", d)
	}
	if p := s.Package(); p.SHA256 != strings.Repeat("cd", 32) || !strings.Contains(p.URL, k.Digest) || p.Name != "ci-kernels:6.1.194" {
		t.Errorf("package %+v", p)
	}
}

// generateFixture is a cache with the kernel of one profile and a manifest
// for it, and a fake VM that answers like a probe.
type generateFixture struct {
	cache, out, work, userspace, root string
	answer                            func(vmrun.Config) (*vmrun.Outcome, error)
}

const fixtureSum = "1111111111111111111111111111111111111111111111111111111111111111"

func newGenerateFixture(t *testing.T) *generateFixture {
	t.Helper()
	f := &generateFixture{root: fakeRoot(t), cache: t.TempDir(), out: filepath.Join(t.TempDir(), "profiles"), work: t.TempDir()}
	m := &distro.Manifest{}
	for _, name := range []string{"rhel-9.4", "rhel-9.5", "rhel-9.5/rocky"} {
		sum := fixtureSum
		if name == "rhel-9.5/rocky" {
			sum = strings.Repeat("2", 64)
		}
		src := "almalinux"
		if strings.HasSuffix(name, "rocky") {
			src = "rocky"
		}
		m.Replace(name, []distro.Entry{{Profile: name, Source: src, Package: "kernel-core-5.14.0-1.el9", SHA256: sum, URL: "https://example.org/k/kernel-core-5.14.0-1.el9.rpm"}}, nil)
	}
	for _, sum := range []string{fixtureSum, strings.Repeat("2", 64)} {
		dir := distro.KernelDir(f.cache, sum)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, distro.KernelImageFile), "kernel", 0o644)
		write(t, filepath.Join(dir, distro.KernelReleaseFile), "5.14.0-1.el9.x86_64\n", 0o644)
		write(t, filepath.Join(dir, distro.KernelConfigFile), "CONFIG_BPF_JIT=y\n# CONFIG_BPF_LSM is not set\n", 0o644)
	}
	us, _ := json.Marshal(map[string]distro.Userspace{
		"rhel-9.4": {Systemd: "252-1"}, "rhel-9.5": {Systemd: "252-2"}, "rhel-9.5/rocky": {Systemd: "252-2"},
	})
	f.userspace = write(t, filepath.Join(t.TempDir(), "userspace.json"), string(us), 0o644)

	set := probed(t)
	f.answer = func(c vmrun.Config) (*vmrun.Outcome, error) {
		return &vmrun.Outcome{Console: &vmrun.Console{
			Started: true, Exited: true, Release: "5.14.0-1.el9.x86_64",
			Files: map[string][]byte{guestProbeSet: set, guestProbeReport: []byte(`{}`)},
		}}, nil
	}

	oldM, oldRun := distroManifest, runVM
	distroManifest = func() (*distro.Manifest, error) { return m, nil }
	runVM = func(_ context.Context, c vmrun.Config) (*vmrun.Outcome, error) {
		if c.Env == nil || !strings.Contains(strings.Join(c.Env, " "), "LOADCHECK_DISPOSABLE_KERNEL=1") {
			t.Errorf("the probe VM is not marked disposable: %v", c.Env)
		}
		return f.answer(c)
	}
	t.Cleanup(func() { distroManifest, runVM = oldM, oldRun })
	return f
}

func (f *generateFixture) generate(extra ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	args := append([]string{"generate", "-root", f.root, "-cache", f.cache, "-out", f.out, "-cross-out", filepath.Join(f.out, "cross"), "-work", f.work,
		"-userspace", f.userspace, "-init-binary", "init", "-probe-binary", "probe"}, extra...)
	code = cmdProfile(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestProfileGenerate(t *testing.T) {
	f := newGenerateFixture(t)
	code, stdout, stderr := f.generate()
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	// rhel-9.5 is the newest 9: it has the alias; the cross-check build is
	// written elsewhere.
	for file, alias := range map[string]string{"rhel-9.4.json": "", "rhel-9.5.json": "rhel-9", "cross/rhel-9.5-rocky.json": ""} {
		raw, err := os.ReadFile(filepath.Join(f.out, file))
		if err != nil {
			t.Fatal(err)
		}
		var s kernel.Set
		if err := s.UnmarshalJSON(raw); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if (alias == "") != (len(s.Aliases()) == 0) {
			t.Errorf("%s: aliases %v, want %q", file, s.Aliases(), alias)
		}
		if v, _ := s.Config("BPF_JIT"); v != "y" {
			t.Errorf("%s: BPF_JIT %q", file, v)
		}
		if v, ok := s.Config("BPF_LSM"); !ok || v != "" {
			t.Errorf("%s: BPF_LSM %q %v: an option that is not set is recorded as empty", file, v, ok)
		}
	}
	if _, err := os.Stat(filepath.Join(f.work, "rhel-9.5.report.json")); err != nil {
		t.Errorf("no probe report kept: %v", err)
	}

	// One profile, again: the same bytes.
	first, _ := os.ReadFile(filepath.Join(f.out, "rhel-9.4.json"))
	if code, _, stderr := f.generate("rhel-9.4"); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	second, _ := os.ReadFile(filepath.Join(f.out, "rhel-9.4.json"))
	if !bytes.Equal(first, second) {
		t.Error("generating a profile twice gives different bytes")
	}
}

func TestProfileGenerateFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(vmrun.Config) (*vmrun.Outcome, error)
		args   []string
		want   string
		code   int
	}{
		"timeout": {func(vmrun.Config) (*vmrun.Outcome, error) { return &vmrun.Outcome{TimedOut: true}, nil }, nil, "timed out", exitFindings},
		"no boot": {func(vmrun.Config) (*vmrun.Outcome, error) { return &vmrun.Outcome{Console: &vmrun.Console{}}, nil }, nil, "never reported", exitFindings},
		"probe failed": {func(vmrun.Config) (*vmrun.Outcome, error) {
			return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true, ExitCode: 2, ExitMessage: "no root"}}, nil
		}, nil, "exited with 2 no root", exitFindings},
		"damaged": {func(vmrun.Config) (*vmrun.Outcome, error) {
			return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true, FileErrors: map[string]string{guestProbeSet: "bad digest"}}}, nil
		}, nil, "damaged", exitFindings},
		"no set": {func(vmrun.Config) (*vmrun.Outcome, error) {
			return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true}}, nil
		}, nil, "wrote no set", exitFindings},
		"wrong kernel": {func(vmrun.Config) (*vmrun.Outcome, error) {
			return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true, Release: "6.1.0", Files: map[string][]byte{guestProbeSet: []byte("{}")}}}, nil
		}, nil, "the package says", exitFindings},
		"unknown profile": {nil, []string{"rhel-1.0"}, "no profile", exitUsage},
		"bad jobs":        {nil, []string{"-j", "0"}, "-j must be", exitUsage},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGenerateFixture(t)
			if tc.answer != nil {
				f.answer = tc.answer
			}
			args := append([]string{"rhel-9.4"}, nil...)
			if tc.args != nil {
				args = tc.args
			}
			code, _, stderr := f.generate(args...)
			if code != tc.code || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stderr %q; want %d with %q", code, stderr, tc.code, tc.want)
			}
			if entries, _ := os.ReadDir(f.out); len(entries) != 0 {
				t.Errorf("a failed run wrote %d file(s)", len(entries))
			}
		})
	}
}

func TestProfileGenerateNeedsTheInputs(t *testing.T) {
	f := newGenerateFixture(t)
	f.userspace = ""
	if code, _, stderr := f.generate("rhel-9.4"); code != exitUsage || !strings.Contains(stderr, "-userspace is required") {
		t.Errorf("no userspace: exit %d, %q", code, stderr)
	}
	f = newGenerateFixture(t)
	write(t, f.userspace, `{"rhel-9.5":{}}`, 0o644)
	if code, _, stderr := f.generate("rhel-9.4"); code != exitUsage || !strings.Contains(stderr, "no userspace versions") {
		t.Errorf("missing userspace entry: exit %d, %q", code, stderr)
	}
	f = newGenerateFixture(t)
	if err := os.RemoveAll(distro.KernelDir(f.cache, fixtureSum)); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := f.generate("rhel-9.4"); code != exitUsage || !strings.Contains(stderr, "bpf-distro fetch rhel-9.4") {
		t.Errorf("kernel not fetched: exit %d, %q", code, stderr)
	}
}

func TestProfileGenerateMainline(t *testing.T) {
	f := newGenerateFixture(t)
	oldFetch := fetchMainline
	fetchMainline = func(_ context.Context, k vmrun.Kernel, arch, _ string) (string, error) {
		return "/boot/vmlinuz-" + k.Version + "-" + arch, nil
	}
	t.Cleanup(func() { fetchMainline = oldFetch })
	f.answer = func(c vmrun.Config) (*vmrun.Outcome, error) {
		set, _ := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).MarshalJSON()
		return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true, Release: "6.1.194", Files: map[string][]byte{guestProbeSet: set}}}, nil
	}
	code, stdout, stderr := f.generate("-mainline", "mainline-6.1")
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	s, err := loadProfile(filepath.Join(f.out, "mainline-6.1.json"), "")
	if err != nil || s.Name() != "mainline-6.1" || s.Distro().ID != "mainline" {
		t.Fatalf("profile %v, %v", s, err)
	}

	// An arm64 profile boots the arm64 image in an arm64 guest.
	f.answer = func(c vmrun.Config) (*vmrun.Outcome, error) {
		if c.Arch != "arm64" || !strings.HasSuffix(c.Kernel, "-arm64") {
			t.Errorf("arm64 profile: guest %q, kernel %q", c.Arch, c.Kernel)
		}
		set, _ := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 12}).MarshalJSON()
		return &vmrun.Outcome{Console: &vmrun.Console{Started: true, Exited: true, Release: "6.12.121", Files: map[string][]byte{guestProbeSet: set}}}, nil
	}
	if code, stdout, stderr := f.generate("-mainline", "mainline-6.12-arm64"); code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	if s, err := loadProfile(filepath.Join(f.out, "mainline-6.12-arm64.json"), ""); err != nil || s.Name() != "mainline-6.12-arm64" || s.Distro().Version != "6.12" {
		t.Errorf("arm64 profile %v, %v", s, err)
	}

	if code, _, stderr := f.generate("-mainline", "3.2"); code != exitUsage || stderr == "" {
		t.Errorf("unpinned series: exit %d, %q", code, stderr)
	}
}

func TestProfileShow(t *testing.T) {
	var o, e bytes.Buffer
	if code := cmdProfile(context.Background(), []string{"show", "rhel-9"}, &o, &e); code != exitOK {
		t.Fatalf("exit %d: %s", code, e.String())
	}
	for _, want := range []string{"profile   rhel-9.8 (also rhel-9)", "mainline base 5.14", "+ helper loop", "  - prog lirc_mode2"} {
		if !strings.Contains(o.String(), want) {
			t.Errorf("show lacks %q:\n%s", want, o.String())
		}
	}
	if strings.Contains(o.String(), "prog unspec") {
		t.Error("show lists a feature that one side does not know")
	}
	o.Reset()
	if code := cmdProfile(context.Background(), []string{"show", "-json", "debian-12"}, &o, &e); code != exitOK || !strings.HasPrefix(o.String(), "{\n  \"format\": 1") {
		t.Errorf("show -json: exit %d\n%.80s", code, o.String())
	}
	e.Reset()
	if code := cmdProfile(context.Background(), []string{"show", "nope"}, &o, &e); code != exitUsage || !strings.Contains(e.String(), "unknown profile") {
		t.Errorf("show nope: exit %d, %s", code, e.String())
	}
	if code := cmdProfile(context.Background(), []string{"show"}, &o, &e); code != exitUsage {
		t.Errorf("show without a name: exit %d", code)
	}
}

// copyProfile writes a profile to dir, changing it with edit.
func copyProfile(t *testing.T, dir, name string, edit func(string) string) {
	t.Helper()
	s, err := kernel.Profile(name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, name+".json"), edit(string(raw)), 0o644)
}

func TestProfileDiff(t *testing.T) {
	oldDir, newDir := t.TempDir(), t.TempDir()
	same := func(s string) string { return s }
	copyProfile(t, oldDir, "rhel-9.4", same)
	copyProfile(t, newDir, "rhel-9.4", same)
	// The releases are set here: the profile's own one moves with every
	// refresh.
	release := regexp.MustCompile(`"release":"[^"]*"`)
	copyProfile(t, oldDir, "debian-12", func(s string) string {
		return release.ReplaceAllLiteralString(s, `"release":"6.1.0-58-amd64"`)
	})
	copyProfile(t, newDir, "debian-12", func(s string) string {
		s = release.ReplaceAllLiteralString(s, `"release":"6.1.0-59-amd64"`)
		s = strings.Replace(s, `"systemd":"`, `"systemd":"1-`, 1)
		return strings.Replace(s, `"maxInsns":1000000`, `"maxInsns":4096`, 1)
	})
	copyProfile(t, oldDir, "ubuntu-22.04", same)
	copyProfile(t, newDir, "ubuntu-24.04", same)

	run := func(args ...string) (int, string, string) {
		var o, e bytes.Buffer
		code := cmdProfile(context.Background(), append([]string{"diff"}, args...), &o, &e)
		return code, o.String(), e.String()
	}
	code, out, errs := run(oldDir, newDir)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"debian-12:", "kernel 6.1.0-58-amd64 -> 6.1.0-59-amd64", "systemd ", "limit max_insns: 1000000 -> 4096", "ubuntu-22.04: profile removed", "ubuntu-24.04: new profile"} {
		if !strings.Contains(out, want) {
			t.Errorf("text diff lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "rhel-9.4") {
		t.Errorf("an unchanged profile is listed:\n%s", out)
	}

	code, md, _ := run("-markdown", oldDir, newDir)
	if code != exitOK || !strings.HasPrefix(md, "| Profile | Kernel package | Changes |") || !strings.Contains(md, "\n### `debian-12`\n") || !strings.Contains(md, "- limit max_insns: 1000000 -> 4096") {
		t.Errorf("markdown diff (exit %d):\n%s", code, md)
	}

	// No difference.
	if code, out, _ := run(oldDir, oldDir); code != exitOK || out != "no differences\n" {
		t.Errorf("same directory: %d %q", code, out)
	}
	if _, out, _ := run("-markdown", oldDir, oldDir); out != "No profile changed.\n" {
		t.Errorf("markdown, same directory: %q", out)
	}
	// Two named profiles, and a file.
	if code, out, _ := run("rhel-9.4", "debian-12"); code != exitOK || !strings.Contains(out, "rhel-9.4 -> debian-12") {
		t.Errorf("two names: %d\n%.200s", code, out)
	}
	if code, out, _ := run("rhel-9.4", filepath.Join(oldDir, "rhel-9.4.json")); code != exitOK || out != "no differences\n" {
		t.Errorf("name and file: %d %q", code, out)
	}
	if code, _, _ := run("rhel-9.4"); code != exitUsage {
		t.Errorf("one argument: exit %d", code)
	}
	if code, _, errs := run("rhel-9.4", "nope"); code != exitUsage || !strings.Contains(errs, "unknown profile") {
		t.Errorf("unknown name: %d %q", code, errs)
	}
}

func TestCutAtBoundary(t *testing.T) {
	text := strings.Repeat("- a line of the diff\n", 100)
	if got := cutAtBoundary(text, len(text)); got != text {
		t.Error("a short text was cut")
	}
	got := cutAtBoundary(text, 500)
	if len(got) > 500 || !strings.Contains(got, "full diff is attached") || !strings.HasPrefix(got, "- a line") {
		t.Errorf("cut text (%d bytes): %q", len(got), got)
	}
	body := strings.TrimSuffix(strings.Split(got, "\n\n_The diff")[0], "\n")
	if strings.Contains(body[strings.LastIndex(body, "\n")+1:], "- a line of the diff\n\n") || !strings.HasSuffix(body, "diff") {
		t.Errorf("not cut at a line boundary: %q", body[max(0, len(body)-30):])
	}
}

func TestParseBackports(t *testing.T) {
	text := "# comment\n## rhel-9.4 base 5.14 backported 65 missing 5\n+ isa memsx: absent -> present\n\n## debian-13 base 6.12 backported 0 missing 2\n"
	got, err := parseBackports(text)
	if err != nil {
		t.Fatal(err)
	}
	if c := got["rhel-9.4"]; c != (backportCount{Base: "5.14", Backports: 65, Missing: 5}) {
		t.Errorf("rhel-9.4: %+v", c)
	}
	if c := got["debian-13"]; c.Backports != 0 || c.Missing != 2 {
		t.Errorf("debian-13: %+v", c)
	}
	if _, err := parseBackports("## rhel-9.4 broken\n"); err == nil {
		t.Error("a broken summary line was accepted")
	}
	if _, err := parseBackports("# nothing\n"); err == nil {
		t.Error("an empty list was accepted")
	}
}

func TestReplaceTable(t *testing.T) {
	doc := "intro\n" + tableBegin + "\nold\n" + tableEnd + "\noutro\n"
	got, err := replaceTable(doc, "| a |\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := "intro\n" + tableBegin + "\n\n| a |\n\n" + tableEnd + "\noutro\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	again, _ := replaceTable(got, "| a |\n")
	if again != got {
		t.Error("replacing the table twice changes the document")
	}
	for _, bad := range []string{"no markers", tableEnd + tableBegin} {
		if _, err := replaceTable(bad, "x"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestProfilesDoc checks docs/profiles.md: its table is the one the profiles
// and kernel/testdata/backports.txt produce. "go test ./cmd/bpf-loadcheck
// -run TestProfilesDoc -update" in internal/harness (or "make profiles-docs") rewrites it.
func TestProfilesDoc(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join(repoRoot, "docs", "profiles.md"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "kernel", "testdata", "backports.txt"))
	if err != nil {
		t.Fatal(err)
	}
	counts, err := parseBackports(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	table := profileTable(kernel.Profiles(), counts)
	want, err := replaceTable(string(doc), table)
	if err != nil {
		t.Fatal(err)
	}
	if *updateDocs && want != string(doc) {
		if err := os.WriteFile(filepath.Join(repoRoot, "docs", "profiles.md"), []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if want != string(doc) {
		t.Error("docs/profiles.md is out of date: run make profiles-docs")
	}
	for _, p := range kernel.Profiles() {
		if p.Distro != "mainline" && !strings.Contains(table, "`"+p.Name+"`") {
			t.Errorf("the table lacks %s", p.Name)
		}
	}
}

func TestProfileUsage(t *testing.T) {
	var o, e bytes.Buffer
	for args, want := range map[string]int{"": exitUsage, "help": exitOK, "bogus": exitUsage} {
		var a []string
		if args != "" {
			a = []string{args}
		}
		if code := cmdProfile(context.Background(), a, &o, &e); code != want {
			t.Errorf("profile %q: exit %d, want %d", args, code, want)
		}
	}
	if code := realMain(context.Background(), []string{"profile", "help"}, &o, &e); code != exitOK || !strings.Contains(o.String(), "generate") {
		t.Errorf("realMain profile help: %d", code)
	}
	if code := cmdProfile(context.Background(), []string{"table", "-root", fakeRoot(t), "-backports", filepath.Join(t.TempDir(), "none")}, &o, &e); code != exitUsage {
		t.Errorf("table without a list: exit %d", code)
	}
}

func TestProfileAliasesFollowTheManifest(t *testing.T) {
	dir := t.TempDir()
	// rhel-9.4 still holds the alias, but rhel-9.5 is now the newest.
	for name, alias := range map[string][]string{"rhel-9.4": {"rhel-9"}, "rhel-9.5": nil, "mainline-6.1": nil} {
		raw, err := assemble(target{name: name, aliases: alias, kernel: &vmrun.Kernel{Version: "6.1", Tag: "6.1.1", Digest: "sha256:" + strings.Repeat("ab", 32)}}, probed(t), "5.14.0")
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, name+".json"), string(raw), 0o644)
	}
	m := write(t, filepath.Join(t.TempDir(), "kernels.txt"),
		"rhel-9.4 almalinux k-1 "+strings.Repeat("a", 64)+" https://example.org/1.rpm\nrhel-9.5 almalinux k-2 "+strings.Repeat("b", 64)+" https://example.org/2.rpm\n", 0o644)

	var o, e bytes.Buffer
	if code := cmdProfile(context.Background(), []string{"aliases", "-root", fakeRoot(t), "-dir", dir, "-manifest", m}, &o, &e); code != exitOK {
		t.Fatalf("exit %d: %s", code, e.String())
	}
	if got := strings.Fields(o.String()); len(got) != 2 {
		t.Errorf("rewrote %v, want the two rhel files", got)
	}
	for name, want := range map[string]string{"rhel-9.4": "", "rhel-9.5": "rhel-9", "mainline-6.1": ""} {
		s, err := loadProfile(filepath.Join(dir, name+".json"), "")
		if err != nil {
			t.Fatal(err)
		}
		if (want == "") != (len(s.Aliases()) == 0) || want != "" && s.Aliases()[0] != want {
			t.Errorf("%s: aliases %v, want %q", name, s.Aliases(), want)
		}
	}
	// Nothing left to do the second time.
	o.Reset()
	if code := cmdProfile(context.Background(), []string{"aliases", "-root", fakeRoot(t), "-dir", dir, "-manifest", m}, &o, &e); code != exitOK || o.Len() != 0 {
		t.Errorf("second run: exit %d, rewrote %q", code, o.String())
	}
	if code := cmdProfile(context.Background(), []string{"aliases", "-root", fakeRoot(t), "-dir", dir, "-manifest", filepath.Join(dir, "none")}, &o, &e); code != exitUsage {
		t.Errorf("missing manifest: exit %d", code)
	}
	write(t, filepath.Join(dir, "bad.json"), "{", 0o644)
	if code := cmdProfile(context.Background(), []string{"aliases", "-root", fakeRoot(t), "-dir", dir, "-manifest", m}, &o, &e); code != exitFindings {
		t.Errorf("broken profile: exit %d", code)
	}
}
