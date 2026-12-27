package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

func parseProfileDoc(t *testing.T, target string) *Document {
	t.Helper()

	f, err := Parse([]byte(`
apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: web
spec:
  defaultAction: Errno
  defaultArgError: EPERM
  unknownSyscallsArgError: ENOSYS
  target:
    architectures: [x86_64]
`+target+`
  rules:
    - name: basics
      syscalls: [read, write, cachestat]
      action: Allow
`), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

func TestProfileTargetOverride(t *testing.T) {
	for _, tc := range []struct {
		name, doc   string
		override    Target
		wantProfile string
		wantKernel  string
	}{
		{name: "document profile", doc: "    profile: rhel-9.4", wantProfile: "rhel-9.4"},
		{name: "alias", doc: "    profile: rhel-9", wantProfile: "rhel-9.8"},
		{name: "kernel over profile", doc: "    profile: rhel-9.4", override: Target{Kernel: "6.1"}, wantKernel: "6.1"},
		{name: "profile over kernel", doc: `    kernel: "6.1"`, override: Target{Profile: "rhel-9.4"}, wantProfile: "rhel-9.4"},
		{name: "profile over profile", doc: "    profile: rhel-9.4", override: Target{Profile: "debian-12"}, wantProfile: "debian-12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parseProfileDoc(t, tc.doc).Compile(tc.override)
			if err != nil {
				t.Fatal(err)
			}

			var profile, kernelVersion string

			if c.Profile != nil {
				profile = c.Profile.Name()
			}

			if !c.Kernel.IsZero() {
				kernelVersion = c.Kernel.String()
			}

			if profile != tc.wantProfile || kernelVersion != tc.wantKernel {
				t.Errorf("profile %q kernel %q, want %q %q", profile, kernelVersion, tc.wantProfile, tc.wantKernel)
			}

			if (c.Options.Features != nil) != (tc.wantProfile != "") {
				t.Errorf("Options.Features = %v", c.Options.Features)
			}
		})
	}
}

func TestProfileTargetOverrideBoth(t *testing.T) {
	diags := parseProfileDoc(t, "").Validate(Target{Kernel: "6.1", Profile: "rhel-9.4"})
	if !diags.HasErrors() || diags[0].Code != CodeKernel {
		t.Errorf("diagnostics: %s", diags)
	}
}

// The calls of the target decide the verdicts of the compiled filter: RHEL 9.4
// has cachestat, mainline 5.14 does not.
func TestProfileTargetVerdicts(t *testing.T) {
	nr, _ := seccomp.ArchX86_64.Syscall("cachestat")

	for _, tc := range []struct {
		target string
		want   seccomp.Action
	}{
		{"    profile: rhel-9.4", seccomp.ActAllow},
		{`    kernel: "5.14"`, seccomp.ActErrno(38)},
	} {
		c, err := parseProfileDoc(t, tc.target).Compile(Target{})
		if err != nil {
			t.Fatal(err)
		}

		got, err := c.Policy.EvaluateWith(seccomp.ArchX86_64, &seccomp.Data{NR: nr}, c.Options)
		if err != nil {
			t.Fatal(err)
		}

		if got != tc.want {
			t.Errorf("%s: cachestat is %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestProfileSystemdDefaults(t *testing.T) {
	releases := seccomp.SystemdReleases()
	newest := fmt.Sprintf("systemd %d on", releases[len(releases)-1])

	for _, tc := range []struct {
		profile string
		release int
		build   string
		header  string
	}{
		{"rhel-9.4", 252, "el9", "systemd 252 (el9) on"},
		{"rhel-9.0", 250, "", "systemd 250 on"}, // no el9 build of 250
		{"rhel-10.0", 257, "el10", "systemd 257 (el10) on"},
		{"centos-stream-9", 252, "el9", "systemd 252 (el9) on"},
		{"oracle-9-uek8", 252, "el9", "systemd 252 (el9) on"},
		{"debian-12", 252, "", "systemd 252 on"},
		{"ubuntu-24.04", 255, "", "systemd 255 on"},
		{"mainline-6.1", 0, "", newest}, // no userspace
	} {
		t.Run(tc.profile, func(t *testing.T) {
			c, err := parseProfileDoc(t, "    profile: "+tc.profile).Compile(Target{})
			if err != nil {
				t.Fatal(err)
			}

			if c.SystemdRelease != tc.release || c.SystemdBuild != tc.build {
				t.Errorf("release %d build %q, want %d %q", c.SystemdRelease, c.SystemdBuild, tc.release, tc.build)
			}

			checkSystemdHeader(t, c, SystemdOptions{}, tc.header)
		})
	}
}

// What the caller says about systemd wins over the profile.
func TestProfileSystemdExplicit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  Target
		options SystemdOptions
		header  string
	}{
		{"release", Target{Systemd: "257"}, SystemdOptions{}, "systemd 257 on"},
		{"release option", Target{}, SystemdOptions{Release: 255}, "systemd 255 on"},
		{"same release", Target{Systemd: "252"}, SystemdOptions{}, "systemd 252 (el9) on"},
		{"build", Target{}, SystemdOptions{Build: "el10"}, "systemd 257 (el10) on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parseProfileDoc(t, "    profile: rhel-9.4").Compile(tc.target)
			if err != nil {
				t.Fatal(err)
			}

			checkSystemdHeader(t, c, tc.options, tc.header)
		})
	}
}

func checkSystemdHeader(t *testing.T, c *Compiled, o SystemdOptions, want string) {
	t.Helper()

	out, _, err := c.Systemd(o)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(out), want) {
		t.Errorf("drop-in does not say %q:\n%s", want, out)
	}
}

// The shipped baseline, which names all architectures, compiles to every
// format for every distribution profile.
func TestProfileTargetBaseline(t *testing.T) {
	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	for _, info := range kernel.Profiles() {
		if info.Distro == "mainline" {
			continue
		}

		t.Run(info.Name, func(t *testing.T) {
			c, err := f.Documents[0].Compile(Target{Profile: info.Name})
			if err != nil {
				t.Fatal(err)
			}

			native := seccomp.ArchX86_64
			if c.Profile.Arch() == "aarch64" {
				native = seccomp.ArchAARCH64
			}

			checkBaselineSystemd(t, c, native)

			if _, err := c.Docker(); err != nil {
				t.Errorf("docker: %v", err)
			}

			if _, err := c.BPF(); err != nil {
				t.Errorf("bpf: %v", err)
			}

			// OCI has no rules per architecture.
			one, err := f.Documents[0].Compile(Target{Profile: info.Name, Architectures: []string{native.String()}})
			if err != nil {
				t.Fatal(err)
			}

			if _, err := one.OCI(); err != nil {
				t.Errorf("oci: %v", err)
			}
		})
	}
}

// checkBaselineSystemd compiles the baseline to a drop-in. Before systemd 251
// one of its rules, new-namespaces, has no directive, and that is the only
// thing a drop-in may be refused for.
func checkBaselineSystemd(t *testing.T, c *Compiled, native seccomp.Arch) {
	t.Helper()

	_, _, err := c.Systemd(SystemdOptions{Native: native})
	if err == nil {
		return
	}

	diags := DiagnosticsOf(err)
	old := c.SystemdRelease != 0 && c.SystemdRelease < 251

	if !old || len(diags) != 1 || diags[0].Rule != "new-namespaces" {
		t.Errorf("systemd %d: %v", c.SystemdRelease, err)
	}
}
