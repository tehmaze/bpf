package policy

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// lintText parses a document and returns its lint under the target.
func lintText(t *testing.T, body string, target Target) Diagnostics {
	t.Helper()

	f, err := Parse([]byte(header+body), ParseOptions{Filename: "t.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0].Lint(target)
}

func codes(ds Diagnostics, code string) Diagnostics {
	var out Diagnostics

	for _, d := range ds {
		if d.Code == code {
			out = append(out, d)
		}
	}

	return out
}

const plainBody = `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read, write]
      action: Allow
`

// SP2005 is advice for raw BPF output only: OCI cannot express KillProcess
// and systemd refuses it.
func TestBadArchAdviceOnlyForBPF(t *testing.T) {
	if ds := codes(lintText(t, plainBody, Target{}), CodeBadArchKillThread); len(ds) != 0 {
		t.Errorf("Lint reports SP2005: %v", ds)
	}

	c := compileText(t, plainBody, Target{})
	if ds := codes(c.BPFDiags(), CodeBadArchKillThread); len(ds) != 1 {
		t.Errorf("BPFDiags: %v", c.BPFDiags())
	}

	c = compileText(t, strings.Replace(plainBody, "  rules:", "  badArchAction: KillProcess\n  rules:", 1), Target{})
	if ds := c.BPFDiags(); len(ds) != 0 {
		t.Errorf("KillProcess: %v", ds)
	}
}

func TestUnknownSyscallsInfoByDefault(t *testing.T) {
	deny := lintText(t, plainBody+"  unknownSyscallsArgError: ENOSYS\n", Target{})
	if ds := codes(deny, CodeUnknownSyscallsInfo); len(ds) != 1 || !strings.Contains(ds[0].Msg, "raw BPF output applies it") {
		t.Errorf("deny list: %v", ds)
	}

	allow := lintText(t, strings.Replace(plainBody, "Errno\n  defaultArgError: EPERM", "Allow", 1)+"  unknownSyscallsArgError: ENOSYS\n", Target{})
	if ds := codes(allow, CodeUnknownSyscallsInfo); len(ds) != 1 || !strings.Contains(ds[0].Msg, "no effect when the default action is Allow, Log or Trace") || strings.Contains(ds[0].Msg, "applies it") {
		t.Errorf("allow list: %v", ds)
	}
}

func TestLayerPinMessages(t *testing.T) {
	const pin = "sha256:eefca2a510201bc9b017b706e8d0a6f0d89bb0028c9c5068a185bbb055a81611"

	pinned := lintText(t, "  extends:\n    - builtin: internet-facing-daemon\n      digest: "+pin+"\n  defaultAction: Allow\n", Target{})
	if ds := codes(pinned, CodeLayerDigest); len(ds) != 0 {
		t.Errorf("a pinned layer is told to pin: %v", ds)
	}

	unpinned := lintText(t, "  extends:\n    - builtin: internet-facing-daemon\n  defaultAction: Allow\n", Target{})
	if ds := codes(unpinned, CodeLayerDigest); len(ds) != 1 || !strings.Contains(ds[0].Msg, "pin it with digest:") {
		t.Errorf("unpinned: %v", ds)
	}

	wrong := "sha256:" + strings.Repeat("0", 64)

	f, err := Parse([]byte(header+"  extends:\n    - builtin: internet-facing-daemon\n      digest: "+wrong+"\n  defaultAction: Allow\n"), ParseOptions{Filename: "t.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	ds := codes(f.Validate(Target{}), CodeDigest)
	if len(ds) != 1 || !strings.Contains(ds[0].Msg, "read the changelog entries for internet-facing-daemon") {
		t.Errorf("builtin: %v", ds)
	}

	dir := t.TempDir()
	layer := dir + "/layer.yaml"
	if err := os.WriteFile(layer, []byte(header+"  defaultAction: Allow\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f, err = Parse([]byte(header+"  extends:\n    - path: "+layer+"\n      digest: "+wrong+"\n  defaultAction: Allow\n"), ParseOptions{Filename: dir + "/top.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	ds = codes(f.Validate(Target{}), CodeDigest)
	if len(ds) != 1 || !strings.Contains(ds[0].Msg, "the file changed since it was pinned") || strings.Contains(ds[0].Msg, "changelog") {
		t.Errorf("path: %v", ds)
	}
}

// An Allow rule that a denying layer overrides is a conflict with the layer
// (SP2030), not a rule that equals the default (SP2001).
func TestAllowOverLayerIsConflict(t *testing.T) {
	ds := lintText(t, `
  extends:
    - builtin: internet-facing-daemon
  defaultAction: Allow
  rules:
    - syscalls: [ptrace]
      action: Allow
`, Target{})

	if got := codes(ds, CodeLayerConflict); len(got) != 1 {
		t.Errorf("SP2030: %v", ds)
	}

	if got := codes(ds, CodeNeverWins); len(got) != 0 {
		t.Errorf("SP2001: %v", got)
	}

	// Without a layer the rule is still redundant.
	ds = lintText(t, `
  defaultAction: Allow
  rules:
    - syscalls: [ptrace]
      action: Allow
`, Target{})
	if got := codes(ds, CodeNeverWins); len(got) != 1 {
		t.Errorf("SP2001 without a layer: %v", ds)
	}
}

const notEqual32 = `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read]
      action: Allow
    - name: families
      syscalls: [socket, socketpair]
      action: Allow
      matchArgs:
        - index: 0
          operator: NotEqual
          values: [AF_UNIX, AF_INET]
`

func TestOCIErrorNamesRuleAndOperator(t *testing.T) {
	c := compileText(t, notEqual32, Target{Architectures: []string{"x86_64"}})

	for name, fn := range map[string]func() ([]byte, error){"oci": c.OCI, "docker": c.Docker, "spo": func() ([]byte, error) { return c.SPO("x") }} {
		_, err := fn()
		if !errors.Is(err, seccomp.ErrNotRepresentable) {
			t.Fatalf("%s: %v", name, err)
		}

		msg := err.Error()
		for _, want := range []string{"rule families (spec.rules[1]) at t.yaml:", "NotEqual", "width: 64 on matchArgs[0]"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: %q lacks %q", name, msg, want)
			}
		}

		if strings.Contains(msg, "operator 1") || strings.Contains(msg, "operator 2") || strings.Contains(msg, "rule 0 (") {
			t.Errorf("%s: %q", name, msg)
		}
	}

	// With width: 64 it is expressible.
	c = compileText(t, strings.Replace(notEqual32, "values: [AF_UNIX, AF_INET]", "values: [AF_UNIX, AF_INET]\n          width: 64", 1), Target{Architectures: []string{"x86_64"}})
	if _, err := c.OCI(); err != nil {
		t.Errorf("width 64: %v", err)
	}
}

func TestSystemdMessagesAndBadArch(t *testing.T) {
	// A deny of a call systemd's libseccomp lacks at the target kernel.
	c := compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: [openat2]
      action: Errno
      argError: EPERM
`, Target{Architectures: []string{"x86_64"}, Kernel: "5.0"})

	_, _, err := c.Systemd(SystemdOptions{})
	if err == nil {
		t.Fatal("no error")
	}

	if msg := err.Error(); strings.Contains(msg, "SystemdOptions") || !strings.Contains(msg, "target kernel") {
		t.Errorf("message: %q", msg)
	}

	// KillProcess is refused with and without architectures.
	for _, target := range []Target{{}, {Architectures: []string{"x86_64"}}, {Architectures: []string{"x86_64", "x86", "x32"}}} {
		c = compileText(t, strings.Replace(plainBody, "  rules:", "  badArchAction: KillProcess\n  rules:", 1), target)

		_, _, err = c.Systemd(SystemdOptions{})
		ds := DiagnosticsOf(err)

		if len(ds) != 1 || ds[0].Code != CodeSystemdUnrepresentable || !strings.Contains(ds[0].Msg, "bad-architecture action") {
			t.Errorf("%v: %v", target.Architectures, err)
		}
	}
}

func TestKernelMinimum(t *testing.T) {
	f, err := Parse([]byte(header+plainBody), ParseOptions{Filename: "t.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	for _, k := range []string{"4.4", "4.18"} {
		ds := codes(f.Validate(Target{Kernel: k}), CodeKernel)
		if len(ds) != 1 || !strings.Contains(ds[0].Msg, "older than 4.19") {
			t.Errorf("%s: %v", k, ds)
		}
	}

	for _, k := range []string{"4.19", "5.10", "latest"} {
		if ds := f.Validate(Target{Kernel: k}); ds.HasErrors() {
			t.Errorf("%s: %v", k, ds)
		}
	}
}

func TestManifestCompilerIsStable(t *testing.T) {
	// The test binary is a build from a checkout, so never a release.
	if got := libraryVersion(); got != "bpf-seccomp (devel)" {
		t.Errorf("libraryVersion() = %q", got)
	}

	for v, want := range map[string]bool{"v1.2.3": true, "v0.0.0-20261216154736-27c9663985e8+dirty": false, "v1.2.3-rc1": false, "(devel)": false, "": false} {
		if got := releaseRE.MatchString(v); got != want {
			t.Errorf("release %q: %v", v, got)
		}
	}
}

// TestSPOOnBaseArchesMustMatch pins that SPOOnBase refuses a base compiled
// for other architectures than the policy: the difference it writes would
// otherwise repeat the rules of the base.
func TestSPOOnBaseArchesMustMatch(t *testing.T) {
	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	two := Target{Architectures: []string{"x86_64", "aarch64"}}

	c, err := f.Documents[0].Compile(two)
	if err != nil {
		t.Fatal(err)
	}

	all, err := f.Documents[0].Compile(Target{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.SPOOnBase("web", "internet-facing-daemon", all); err == nil || !strings.Contains(err.Error(), "same architectures") {
		t.Errorf("mismatched base: %v", err)
	}

	same, err := f.Documents[0].Compile(two)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.SPOOnBase("web", "internet-facing-daemon", same); err != nil {
		t.Errorf("matching base: %v", err)
	}
}
