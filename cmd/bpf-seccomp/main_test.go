package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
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

const good = `apiVersion: seccomp.maze.io/v1alpha1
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

const bad = `apiVersion: seccomp.maze.io/v1alpha1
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

const unrepresentable = `apiVersion: seccomp.maze.io/v1alpha1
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

	if code, out, _ := exec(t, "", "compile", "-to", "systemd", "-systemd", "244", "-builtin", "internet-facing-daemon"); code != exitError || !strings.Contains(out, "SP1026") {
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
	const extended = `apiVersion: seccomp.maze.io/v1alpha1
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
	const extended = `apiVersion: seccomp.maze.io/v1alpha1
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

// dropIn drops the comment lines, which name the build or the listing.
func dropIn(s string) string {
	var keep []string

	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "#") {
			keep = append(keep, l)
		}
	}

	return strings.Join(keep, "\n")
}

func TestCompileSystemdGroups(t *testing.T) {
	const listing = "../../seccomp/testdata/systemd/v252-almalinux9/x86_64/syscall-filter.txt"

	base := []string{"compile", "-to", "systemd", "-arch", "x86_64", "-groups", "-builtin", "internet-facing-daemon"}

	code, viaBuild, errs := exec(t, "", append(base, "-systemd-build", "el9")...)
	if code != exitOK {
		t.Fatalf("-systemd-build: exit %d: %s", code, errs)
	}

	// Without -systemd the release is the newest that has the build.
	if !strings.Contains(viaBuild, "systemd 252 (el9) on x86_64") {
		t.Errorf("-systemd-build header:\n%s", viaBuild)
	}

	code, viaFile, errs := exec(t, "", append(base, "-systemd", "252", "-systemd-groups", listing)...)
	if code != exitOK {
		t.Fatalf("-systemd-groups: exit %d: %s", code, errs)
	}

	if !strings.Contains(viaFile, "systemd 252 (groups of the host) on x86_64") {
		t.Errorf("-systemd-groups header:\n%s", viaFile)
	}

	if dropIn(viaBuild) != dropIn(viaFile) {
		t.Errorf("the el9 listing and -systemd-build el9 differ:\n%s\n---\n%s", viaFile, viaBuild)
	}

	if !strings.Contains(viaFile, "@") {
		t.Errorf("-groups wrote no group:\n%s", viaFile)
	}

	// The listing of a host stands in for the release without a table of its own.
	if code, _, errs := exec(t, "", append(base, "-systemd", "255", "-systemd-groups", "../../seccomp/testdata/systemd/v255-ubuntu2404/x86_64/syscall-filter.txt")...); code != exitOK {
		t.Errorf("ubuntu listing: exit %d: %s", code, errs)
	}

	// "host" asks the systemd of this machine; the note about the built-in
	// groups is for a compile that names no groups.
	raw, err := os.ReadFile(listing)
	if err != nil {
		t.Fatal(err)
	}

	analyze := systemdAnalyze

	t.Cleanup(func() { systemdAnalyze = analyze })

	systemdAnalyze = func() ([]byte, error) { return raw, nil }

	code, viaHost, errs := exec(t, "", append(base, "-systemd", "252", "-systemd-groups", "host")...)
	if code != exitOK {
		t.Fatalf("-systemd-groups host: exit %d: %s", code, errs)
	}

	if dropIn(viaHost) != dropIn(viaFile) {
		t.Errorf("-systemd-groups host and the file differ:\n%s\n---\n%s", viaHost, viaFile)
	}

	if strings.Contains(errs, "built-in systemd groups") {
		t.Errorf("note with -systemd-groups host:\n%s", errs)
	}

	systemdAnalyze = func() ([]byte, error) { return nil, errors.New("no systemd-analyze") }

	if code, _, errs := exec(t, "", append(base, "-systemd-groups", "host")...); code == exitOK || !strings.Contains(errs, "no systemd-analyze") {
		t.Errorf("-systemd-groups host without systemd: exit %d: %s", code, errs)
	}

	if _, _, errs := exec(t, "", append(base, "-systemd", "252")...); !strings.Contains(errs, "built-in systemd groups") {
		t.Errorf("no note without -systemd-groups:\n%s", errs)
	}

	if _, _, errs := exec(t, "", append(base, "-systemd-build", "el9")...); strings.Contains(errs, "built-in systemd groups") {
		t.Errorf("note with -systemd-build:\n%s", errs)
	}

	empty := write(t, "empty.txt", "# nothing\n")
	noKnown := write(t, "small.txt", "@default\n    execve\n")

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"both", []string{"-systemd-build", "el9", "-systemd-groups", listing}, "exclude each other"},
		{"other format", []string{"-systemd-build", "el9", "-to", "oci"}, "-to systemd only"},
		{"unknown build", []string{"-systemd-build", "el8"}, "unknown systemd build"},
		{"build of another release", []string{"-systemd-build", "el9", "-systemd", "257"}, "unknown systemd build"},
		{"missing file", []string{"-systemd-groups", filepath.Join(t.TempDir(), "none")}, "-systemd-groups"},
		{"bad listing", []string{"-systemd-groups", empty}, "no groups"},
		{"release needs @known", []string{"-systemd-groups", noKnown}, "@known"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"compile", "-to", "systemd", "-builtin", "internet-facing-daemon"}, tt.args...)
			if tt.name == "other format" {
				args = append([]string{"compile", "-builtin", "internet-facing-daemon"}, tt.args...)
			}

			code, out, errs := exec(t, "", args...)
			if code == exitOK || !strings.Contains(errs+out, tt.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want an error with %q", code, out, errs, tt.want)
			}
		})
	}
}

func TestProfileFlag(t *testing.T) {
	ok := write(t, "ok.yaml", good)

	code, out, errs := exec(t, "", "compile", "-to", "systemd", "-profile", "rhel-9.4", "-arch", "x86_64", ok)
	if code != exitOK || !strings.Contains(out, "systemd 252 (el9) on") {
		t.Errorf("compile -profile: %d %q %q", code, out, errs)
	}

	for _, args := range [][]string{
		{"compile", "-to", "bpf", "-kernel", "6.1", "-profile", "rhel-9.4", ok},
		{"lint", "-profile", "no-such", ok},
	} {
		code, out, errs := exec(t, "", args...)
		if code != exitUsage || out != "" || !strings.Contains(errs, "-profile") {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
}
