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

	if code, _, errs := exec(t, "", "validate", "-arch", "vax", ok); code != exitError || errs != "" {
		t.Errorf("bad -arch: %d %q", code, errs)
	}

	if code, out, _ := exec(t, "", "validate", "-builtin", "internet-facing-daemon"); code != exitOK || out != "" {
		t.Errorf("builtin: %d %q", code, out)
	}
}

func TestLint(t *testing.T) {
	code, out, _ := exec(t, "", "lint", write(t, "ok.yaml", good))
	if code != exitOK || !strings.Contains(out, "info SP2007") || !strings.Contains(out, "warning SP2005") {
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

	// A file with a syntax error is reported with its line and no stack.
	if code, _, errs := exec(t, "", "validate", write(t, "syntax.yaml", "a: [1\n")); code != exitUsage || !strings.Contains(errs, "syntax.yaml") {
		t.Errorf("syntax: %d %q", code, errs)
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
