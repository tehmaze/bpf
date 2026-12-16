package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

const good = `apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: cli
spec:
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: ["@read", "@write", exit_group]
      action: Allow
`

const bad = `apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: cli
spec:
  defaultAction: Allow
  rules:
    - syscalls: [wirte]
      action: Allow
`

func write(t *testing.T, name, text string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}

	return path
}

func exec(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()

	var out, errb bytes.Buffer

	code = run(args, strings.NewReader(stdin), &out, &errb)

	return code, out.String(), errb.String()
}

func TestValidate(t *testing.T) {
	ok := write(t, "ok.yaml", good)
	nok := write(t, "bad.yaml", bad)

	if code, out, errs := exec(t, "", "validate", ok); code != exitOK || out != "" {
		t.Errorf("valid file: %d %q %q", code, out, errs)
	}

	code, out, _ := exec(t, "", "validate", nok)
	if code != exitError || !strings.Contains(out, "bad.yaml:8:18: error SP1010: unknown syscall \"wirte\" (did you mean write?)") {
		t.Errorf("bad file: %d %q", code, out)
	}

	if code, out, _ := exec(t, good, "validate", "-"); code != exitOK || out != "" {
		t.Errorf("stdin: %d %q", code, out)
	}

	if code, out, _ := exec(t, bad, "validate", "-"); code != exitError || !strings.Contains(out, "<stdin>:8:18") {
		t.Errorf("bad stdin: %d %q", code, out)
	}

	if code, out, errs := exec(t, "", "validate", "-arch", "vax", ok); code != exitUsage || out != "" || !strings.HasPrefix(errs, "bpf-seccomp: -arch: unknown architecture \"vax\"") {
		t.Errorf("bad -arch: %d %q %q", code, out, errs)
	}

	if code, _, errs := exec(t, "", "validate", "-kernel", "x.y", ok); code != exitUsage || !strings.HasPrefix(errs, "bpf-seccomp: -kernel: ") {
		t.Errorf("bad -kernel: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "validate", "-kernel", "4.4", ok); code != exitUsage || !strings.Contains(errs, "-kernel: kernel \"4.4\" is older than 4.19") {
		t.Errorf("-kernel below the minimum: %d %q", code, errs)
	}

	if code, out, _ := exec(t, "", "validate", "-builtin", "internet-facing-daemon"); code != exitOK || out != "" {
		t.Errorf("builtin: %d %q", code, out)
	}
}

func TestLint(t *testing.T) {
	code, out, _ := exec(t, "", "lint", write(t, "ok.yaml", good))
	if code != exitOK || !strings.Contains(out, "info SP2007") || strings.Contains(out, "SP2005") {
		t.Errorf("lint: %d %q", code, out)
	}
}

func TestCompile(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	code, out, _ := exec(t, "", "compile", "-to", "oci", "-arch", "x86_64", ok)
	if code != exitOK || !strings.Contains(out, `"defaultAction": "SCMP_ACT_ERRNO"`) || !strings.Contains(out, `"exit_group"`) {
		t.Errorf("oci: %d %q", code, out)
	}

	if code, out, _ := exec(t, "", "compile", "-to", "docker", ok); code != exitOK || !strings.Contains(out, `"syscalls"`) {
		t.Errorf("docker: %d %q", code, out)
	}

	path := filepath.Join(t.TempDir(), "filter.bin")

	if code, _, errs := exec(t, "", "compile", "-to", "bpf", "-arch", "x86_64", "-o", path, ok); code != exitOK {
		t.Fatalf("bpf: %d %q", code, errs)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	prog, err := cbpf.Decode(raw, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	for nr, want := range map[int32]seccomp.Action{0: seccomp.ActAllow, 1: seccomp.ActAllow, 231: seccomp.ActAllow, 2: seccomp.ActErrno(1)} {
		if got, _ := f.Run(&seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}); got != want {
			t.Errorf("nr %d: %v, want %v", nr, got, want)
		}
	}

	// bpf to standard output, and a baseline with a warning on stderr.
	if code, out, errs := exec(t, "", "compile", "-to", "bpf", "-builtin", "internet-facing-daemon"); code != exitOK || out == "" || !strings.Contains(errs, "SP2005") {
		t.Errorf("builtin bpf: %d %d bytes %q", code, len(out), errs)
	}

	// Per-architecture rules cannot go to OCI.
	multi := strings.Replace(good, "      action: Allow\n", "      action: Allow\n      architectures: [x86_64]\n", 1)
	if code, _, errs := exec(t, "", "compile", "-to", "oci", write(t, "multi.yaml", multi)); code != exitError || !strings.Contains(errs, "differ between architectures") {
		t.Errorf("per-arch oci: %d %q", code, errs)
	}

	// Errors stop the compile.
	if code, out, _ := exec(t, "", "compile", "-to", "oci", write(t, "bad.yaml", bad)); code != exitError || !strings.Contains(out, "SP1010") {
		t.Errorf("bad compile: %d %q", code, out)
	}
}

func TestCompileManifest(t *testing.T) {
	layered := strings.Replace(good, "spec:\n", "spec:\n  extends:\n    - builtin: internet-facing-daemon\n", 1)
	path := write(t, "layered.yaml", layered)
	manifest := filepath.Join(t.TempDir(), "out.manifest.json")

	if code, _, errs := exec(t, "", "compile", "-to", "docker", "-manifest", manifest, path); code != exitOK {
		t.Fatalf("compile: %d %q", code, errs)
	}

	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}

	var m policy.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}

	if m.Policy != "cli" || len(m.Layers) != 1 || m.Layers[0].Name != "builtin:internet-facing-daemon" || !strings.HasPrefix(m.Layers[0].Digest, "sha256:") {
		t.Errorf("manifest: %+v", m)
	}

	if got := m.Syscalls["x86_64"]["ALLOW"]; !slices.Contains(got, "read") {
		t.Errorf("x86_64 ALLOW lacks read: %v", got)
	}

	// A manifest that cannot be written fails the compile.
	bad := filepath.Join(t.TempDir(), "missing", "out.json")
	if code, _, errs := exec(t, "", "compile", "-to", "docker", "-manifest", bad, path); code != exitError || !strings.Contains(errs, "missing") {
		t.Errorf("unwritable manifest: %d %q", code, errs)
	}
}

func TestCompileSelectsDocument(t *testing.T) {
	two := good + "---\n" + strings.Replace(good, "name: cli", "name: second", 1)
	path := write(t, "two.yaml", two)

	if code, _, errs := exec(t, "", "compile", "-to", "oci", path); code != exitUsage || !strings.Contains(errs, "-name") {
		t.Errorf("two documents: %d %q", code, errs)
	}

	if code, out, _ := exec(t, "", "compile", "-to", "oci", "-name", "second", path); code != exitOK || out == "" {
		t.Errorf("-name: %d", code)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "oci", "-name", "third", path); code != exitUsage || !strings.Contains(errs, "third") {
		t.Errorf("unknown -name: %d %q", code, errs)
	}
}

func TestUsage(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"validate"},
		{"validate", "-builtin", "no-such"},
		{"validate", "-builtin", "internet-facing-daemon", ok},
		{"validate", "/no/such/file.yaml"},
		{"validate", "-no-such-flag", ok},
		{"compile", ok},
		{"compile", "-to", "yaml", ok},
		{"groups", "a", "b"},
	} {
		if code, _, _ := exec(t, "", args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}

	if code, out, _ := exec(t, "", "help"); code != exitOK || !strings.Contains(out, "usage:") {
		t.Errorf("help: %d", code)
	}

	// A file with a syntax error is a diagnostic like any other: file, line,
	// column, code, and the exit status of a policy with errors.
	code, out, errs := exec(t, "", "validate", write(t, "syntax.yaml", "a: [1\n"))
	if code != exitError || errs != "" || !strings.Contains(out, "syntax.yaml:1:1: error SP1001: ") || strings.HasPrefix(out, "bpf-seccomp:") {
		t.Errorf("syntax: %d %q %q", code, out, errs)
	}
}

func TestGroups(t *testing.T) {
	code, out, _ := exec(t, "", "groups")
	if code != exitOK || !strings.Contains(out, "@mount") || !strings.Contains(out, "groups version 1") {
		t.Errorf("groups: %d %q", code, out)
	}

	code, out, _ = exec(t, "", "groups", "@swap")
	if code != exitOK || out != "swapoff\nswapon\n" {
		t.Errorf("groups @swap: %d %q", code, out)
	}

	if code, _, errs := exec(t, "", "groups", "nope"); code != exitError || errs == "" {
		t.Errorf("groups nope: %d %q", code, errs)
	}

	if code, _, _ := exec(t, "", "groups", "a", "b"); code != exitUsage {
		t.Errorf("groups a b: %d", code)
	}
}

const unrepresentable = `apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: cli
spec:
  defaultAction: Allow
  target:
    architectures: [x86_64]
  rules:
    - name: nuke
      syscalls: [reboot]
      action: KillThread
`

func TestCompileSystemd(t *testing.T) {
	code, out, errs := exec(t, "", "compile", "-to", "systemd", "-systemd", "257", "-arch", "x86_64,x86,x32", "-groups", "-builtin", "internet-facing-daemon")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}

	for _, want := range []string{"[Service]\n", "SystemCallFilter=\n", "SystemCallFilter=~@clock ", "SystemCallErrorNumber=EPERM\n", "SystemCallLog=\n", "systemd 257 on x86_64"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// The dialect picks the directives: no SystemCallLog before 249, no
	// groups without -groups.
	_, old, _ := exec(t, "", "compile", "-to", "systemd", "-systemd", "245", "-arch", "x86_64", "-builtin", "internet-facing-daemon", "-no-reset")
	if strings.Contains(old, "SystemCallLog") || strings.Contains(old, "@") || strings.Contains(old, "SystemCallFilter=\n") {
		t.Errorf("systemd 245 without groups and reset:\n%s", old)
	}

	if code, out, _ := exec(t, "", "compile", "-to", "systemd", "-systemd", "253", "-builtin", "internet-facing-daemon"); code != exitError || !strings.Contains(out, "SP1026") {
		t.Errorf("unpinned release: %d %q", code, out)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "systemd", "-lossy", "loose", "-builtin", "internet-facing-daemon"); code != exitError || !strings.Contains(errs, "-lossy") {
		t.Errorf("bad -lossy: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "systemd", "-native", "vax", "-builtin", "internet-facing-daemon"); code != exitError || errs == "" {
		t.Errorf("bad -native: %d %q", code, errs)
	}
}

func TestCompileSystemdNotRepresentable(t *testing.T) {
	path := write(t, "kill.yaml", unrepresentable)

	code, out, errs := exec(t, "", "compile", "-to", "systemd", path)
	if code != exitError || out != "" || !strings.Contains(errs, "kill.yaml:10:7: error SP1040: systemd cannot express kill-thread") || !strings.Contains(errs, "(rule nuke)") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}

	code, out, errs = exec(t, "", "compile", "-to", "systemd", "-lossy", "Strict", path)
	if code != exitOK || !strings.Contains(out, "SystemCallFilter=~reboot\n") || !strings.Contains(out, "SystemCallErrorNumber=kill\n") ||
		!strings.Contains(errs, "kill.yaml:10:7: info SP2010") {
		t.Errorf("strict: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestCompileNoOptimize(t *testing.T) {
	_, opt, _ := exec(t, "", "compile", "-to", "bpf", "-builtin", "internet-facing-daemon")
	code, raw, errs := exec(t, "", "compile", "-to", "bpf", "-no-optimize", "-builtin", "internet-facing-daemon")

	if code != exitOK {
		t.Fatalf("-no-optimize: %d %q", code, errs)
	}

	if len(opt) == 0 || len(opt) >= len(raw) {
		t.Errorf("optimized program %d bytes, unoptimized %d", len(opt), len(raw))
	}
}

// SP2005 is advice for raw BPF output: OCI cannot express KillProcess and
// systemd refuses it.
func TestBadArchAdviceOnlyForBPF(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	if _, _, errs := exec(t, "", "compile", "-to", "bpf", "-arch", "x86_64", ok); !strings.Contains(errs, "warning SP2005") {
		t.Errorf("-to bpf: %q", errs)
	}

	for _, to := range []string{"oci", "docker", "spo", "systemd"} {
		if _, out, errs := exec(t, "", "compile", "-to", to, "-arch", "x86_64", ok); strings.Contains(errs, "SP2005") || strings.Contains(out, "SP2005") {
			t.Errorf("-to %s: %q", to, errs)
		}
	}
}

func TestCompileFlagsFitFormat(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	for _, args := range [][]string{
		{"compile", "-to", "oci", "-no-optimize", ok},
		{"compile", "-to", "docker", "-no-optimize", ok},
		{"compile", "-to", "systemd", "-no-optimize", ok},
		{"compile", "-to", "spo", "-no-optimize", ok},
		{"compile", "-to", "oci", "-spo-name", "x", ok},
		{"compile", "-to", "bpf", "-spo-base", "x", ok},
	} {
		code, out, errs := exec(t, "", args...)
		if code != exitUsage || out != "" || !strings.Contains(errs, "only") {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}

	if code, _, errs := exec(t, "", "compile", "-to", "oci", "-no-optimize", ok); !strings.Contains(errs, "-no-optimize applies to -to bpf only") {
		t.Errorf("message: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "bpf", "-no-optimize", "-arch", "x86_64", ok); code != exitOK {
		t.Errorf("-to bpf -no-optimize: %d %q", code, errs)
	}
}

func TestCompileTextEndsWithNewline(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	for _, to := range []string{"oci", "docker", "spo"} {
		code, out, errs := exec(t, "", "compile", "-to", to, "-arch", "x86_64", ok)
		if code != exitOK || !strings.HasSuffix(out, "\n") || strings.HasSuffix(out, "\n\n") {
			t.Errorf("-to %s: %d %q %q", to, code, out, errs)
		}
	}
}

func TestCompileSystemdRefusesKillProcess(t *testing.T) {
	kp := write(t, "kp.yaml", strings.Replace(good, "  rules:", "  badArchAction: KillProcess\n  rules:", 1))

	for _, extra := range [][]string{nil, {"-arch", "x86_64"}, {"-arch", "x86_64,x86,x32"}} {
		args := append([]string{"compile", "-to", "systemd"}, extra...)

		code, out, errs := exec(t, "", append(args, kp)...)
		if code != exitError || out != "" || !strings.Contains(errs, "kp.yaml:8:18: error SP1040: systemd cannot express bad-architecture action") {
			t.Errorf("%v: %d %q %q", extra, code, out, errs)
		}
	}
}

func TestCompileOCIErrorNamesRule(t *testing.T) {
	policyText := strings.Replace(good, "      action: Allow\n", `      action: Allow
    - name: families
      syscalls: [socket]
      action: Allow
      matchArgs:
        - {index: 0, operator: NotEqual, values: [AF_UNIX, AF_INET]}
`, 1)

	for _, to := range []string{"oci", "docker", "spo"} {
		code, _, errs := exec(t, "", "compile", "-to", to, "-arch", "x86_64", write(t, "f.yaml", policyText))
		if code != exitError || !strings.Contains(errs, "rule families (spec.rules[1])") || !strings.Contains(errs, "NotEqual") || !strings.Contains(errs, "width: 64") {
			t.Errorf("-to %s: %d %q", to, code, errs)
		}
	}
}

func TestCompileSPO(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	code, out, errs := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", ok)
	if code != exitOK || errs != "" {
		t.Fatalf("spo: %d %q", code, errs)
	}

	prof, err := yamlprofile.ParseSPO([]byte(out), yamlprofile.SPOOptions{})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}

	if prof.Name != "cli" || prof.Namespace != "" {
		t.Errorf("name %q, namespace %q", prof.Name, prof.Namespace)
	}

	f, err := policy.Parse([]byte(good), policy.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	for name, nr := range seccomp.ArchX86_64.Syscalls() {
		d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}
		if want, got := c.Policy.Evaluate(seccomp.ArchX86_64, d), prof.Policy.Evaluate(seccomp.ArchX86_64, d); want != got {
			t.Errorf("%s: policy %v, profile %v", name, want, got)
		}
	}

	_, named, _ := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", "-spo-name", "other", ok)
	if !strings.Contains(named, "name: other\n") {
		t.Errorf("-spo-name:\n%s", named)
	}

	// Rules for some of the architectures cannot be written, as for OCI.
	multi := strings.Replace(good, "      action: Allow\n", "      action: Allow\n      architectures: [x86_64]\n", 1)
	if code, _, errs := exec(t, "", "compile", "-to", "spo", write(t, "multi.yaml", multi)); code != exitError || !strings.Contains(errs, "differ between architectures") {
		t.Errorf("per-arch spo: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "spo", "-spo-name", "Bad_Name", "-arch", "x86_64", ok); code != exitError || !strings.Contains(errs, "Kubernetes object name") {
		t.Errorf("bad name: %d %q", code, errs)
	}
}

// TestCompileSPONoNamespace pins that -spo-namespace is gone: the
// SeccompProfile resource is cluster scoped.
func TestCompileSPONoNamespace(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	code, out, _ := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", "-spo-namespace", "x", ok)
	if code != exitUsage || out != "" {
		t.Errorf("-spo-namespace: %d %q", code, out)
	}
}

// TestCompileSPOBaseFileArches compiles the base for the architectures the
// policy file names when no -arch is given, so that only the rules beyond
// the base are written.
func TestCompileSPOBaseFileArches(t *testing.T) {
	const extended = `apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: web
spec:
  target:
    architectures: [x86_64, aarch64]
  extends:
    - builtin: internet-facing-daemon
  defaultAction: Allow
  rules:
    - name: no-chmod
      syscalls: [chmod]
      action: Errno
      argError: EPERM
`

	path := write(t, "web.yaml", extended)

	code, fromFile, errs := exec(t, "", "compile", "-to", "spo", "-spo-base", "internet-facing-daemon", path)
	if code != exitOK {
		t.Fatalf("spo-base: %d %q", code, errs)
	}

	if strings.Contains(fromFile, "- socket") || !strings.Contains(fromFile, "- chmod") {
		t.Errorf("rules of the base were written again:\n%s", fromFile)
	}

	code, fromFlag, errs := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64,aarch64", "-spo-base", "internet-facing-daemon", path)
	if code != exitOK {
		t.Fatalf("spo-base -arch: %d %q", code, errs)
	}

	if fromFile != fromFlag {
		t.Errorf("file target and -arch differ:\n%s\n---\n%s", fromFile, fromFlag)
	}
}

func TestCompileSPOBase(t *testing.T) {
	const extended = `apiVersion: seccomp.tehmaze.github.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: web
spec:
  extends:
    - builtin: internet-facing-daemon
  defaultAction: Allow
  rules:
    - name: no-chmod
      syscalls: [chmod]
      action: Errno
      argError: EPERM
`

	path := write(t, "web.yaml", extended)

	code, out, errs := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", "-spo-base", "internet-facing-daemon", path)
	if code != exitOK {
		t.Fatalf("spo-base: %d %q", code, errs)
	}

	if !strings.Contains(out, "baseProfileName: internet-facing-daemon\n") || !strings.Contains(out, "- chmod") || strings.Contains(out, "- ptrace") {
		t.Errorf("only the rules beyond the base are written:\n%s", out)
	}

	// The base resolved by the operator's merge gives the policy back.
	_, baseOut, _ := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", "-builtin", "internet-facing-daemon", "-spo-name", "internet-facing-daemon")

	prof, err := yamlprofile.ParseSPO([]byte(out), yamlprofile.SPOOptions{
		Resolve: func(string) ([]byte, error) { return []byte(baseOut), nil },
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	f, err := policy.Parse([]byte(extended), policy.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	for name, nr := range seccomp.ArchX86_64.Syscalls() {
		d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}
		if want, got := c.Policy.Evaluate(seccomp.ArchX86_64, d), prof.Policy.Evaluate(seccomp.ArchX86_64, d); want != got {
			t.Errorf("%s: policy %v, merged %v", name, want, got)
		}
	}

	// A policy that is not the base with rules added is refused.
	if code, _, errs := exec(t, "", "compile", "-to", "spo", "-arch", "x86_64", "-spo-base", "internet-facing-daemon", write(t, "ok.yaml", good)); code != exitError || !strings.Contains(errs, "not the base profile") {
		t.Errorf("not on the base: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "spo", "-spo-base", "no-such", path); code != exitError || !strings.Contains(errs, "unknown baseline") {
		t.Errorf("unknown base: %d %q", code, errs)
	}

	if code, _, errs := exec(t, "", "compile", "-to", "oci", "-spo-base", "x", path); code != exitUsage || !strings.Contains(errs, "only") {
		t.Errorf("-spo-base with oci: %d %q", code, errs)
	}
}
