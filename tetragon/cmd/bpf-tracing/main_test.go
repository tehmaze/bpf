package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/tetragon"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata/golden")

const (
	lib   = "../../testdata"
	smoke = "../../../internal/tetragon/testdata/smoke"
)

func exec(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()

	var out, errb bytes.Buffer

	code = run(args, strings.NewReader(stdin), &out, &errb)

	return code, out.String(), errb.String()
}

// TestGolden runs the commands on the real fixtures and compares what they
// print with the files of testdata/golden.
func TestGolden(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"validate-smoke", []string{"validate", "-W", smoke + "/policy.yaml"}, exitOK},
		{"validate-broken", []string{"validate", "testdata/broken.yaml"}, exitError},
		{"validate-unsupported", []string{"validate", "testdata/unsupported.yaml"}, exitError},
		{"validate-unsupported-allowed", []string{"validate", "-W", "-allow-unsupported", "testdata/unsupported.yaml"}, exitOK},
		{"test-smoke", []string{"test", "-v", "-policy", smoke + "/policy.yaml", smoke + "/recorded/export.json"}, exitOK},
		{"test-pass", []string{"test", "-v", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}, exitOK},
		{"test-fail", []string{"test", "-policy", "testdata/deny-shadow.yaml", "testdata/fail.yaml"}, exitError},
		{"test-fail-explain", []string{"test", "-explain", "-policy", "testdata/deny-shadow.yaml", "testdata/fail.yaml"}, exitError},
		{"test-export-two-policies", []string{"test", "-v", "-policy", "testdata/deny-shadow.yaml", "-policy", "testdata/deny-openat.yaml", lib + "/export/enforcement.jsonl"}, exitOK},
		{"test-export-one-policy", []string{"test", "-v", "-policy", "testdata/deny-shadow.yaml", lib + "/export/enforcement.jsonl"}, exitOK},
		{"test-export-all-policies", []string{"test", "-v", "-all-policies", "-policy", "testdata/deny-openat.yaml", lib + "/export/enforcement.jsonl"}, exitOK},
		{"test-unknown", []string{"test", "-explain", "-allow-unsupported", "-policy", "testdata/unknown.yaml", "testdata/unknown-events.yaml"}, exitError},
		{"diff-unknown", []string{"diff", "-allow-unsupported", "testdata/unknown.yaml", "testdata/unknown.yaml"}, exitError},
		{"explain-smoke", []string{"explain", "-policy", smoke + "/policy.yaml", "-event", "2", smoke + "/recorded/export.json"}, exitOK},
		{"explain-name", []string{"explain", "-policy", "testdata/deny-shadow.yaml", "-name", "less reads shadow", "testdata/pass.yaml"}, exitOK},
		{"explain-no-hook", []string{"explain", "-policy", "testdata/deny-openat.yaml", "-event", "1", "testdata/pass.yaml"}, exitOK},
		{"coverage-smoke", []string{"coverage", "-policy", smoke + "/policy.yaml", smoke + "/recorded/export.json"}, exitOK},
		{"coverage-partial", []string{"coverage", "-policy", "testdata/deny-shadow.yaml", "testdata/one.yaml"}, exitOK},
		{"coverage-process", []string{"coverage", "-policy", "testdata/process-filters.yaml", "testdata/process.yaml"}, exitOK},
		{"coverage-below", []string{"coverage", "-min", "0.9", "-policy", "testdata/deny-shadow.yaml", "testdata/one.yaml"}, exitError},
		{"coverage-kind-ok", []string{"coverage", "-min-kind", "hook=1,selector=1", "-policy", "testdata/deny-shadow.yaml", "testdata/fail.yaml"}, exitOK},
		{"coverage-kind-below", []string{"coverage", "-min-kind", "value=1", "-policy", "testdata/deny-shadow.yaml", "testdata/one.yaml"}, exitError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := exec(t, "", tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d\nstdout: %s\nstderr: %s", code, tt.code, out, errs)
			}

			got := out
			if errs != "" {
				got += "--- stderr ---\n" + errs
			}

			path := filepath.Join("testdata", "golden", tt.name+".txt")

			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}

				return
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if got != string(want) {
				t.Errorf("output differs from %s (go test -run TestGolden -update ./cmd/bpf-tracing rewrites it):\n--- want\n%s\n--- got\n%s", path, want, got)
			}
		})
	}
}

func TestSmokeRecordingPasses(t *testing.T) {
	code, out, errs := exec(t, "", "test", "-policy", smoke+"/policy.yaml", smoke+"/recorded/export.json")
	if code != exitOK || out != "2 events, 2 passed, 0 failed, 0 skipped\n" || errs != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errs)
	}
}

// TestNoUprobeMulti checks that the commands take the flag: the arm64 agent
// attached the two USDT probes of the recording one by one.
func TestNoUprobeMulti(t *testing.T) {
	const (
		arm64 = lib + "/oracle-arm64/v1.8.0/usdt-two-inmap"
		multi = lib + "/oracle/v1.8.0/usdt-two-inmap/policy.yaml"
		alone = lib + "/oracle/v1.8.0/usdt-two-inmap-no-multi/policy.yaml"
	)

	for _, args := range [][]string{
		{"test", "-policy", arm64 + "/policy.yaml", arm64 + "/export.json"},
		{"diff", multi, alone},
	} {
		if code, out, _ := exec(t, "", args...); code != exitError {
			t.Errorf("%s: code %d, stdout %q", args[0], code, out)
		}

		args = append([]string{args[0], "-no-uprobe-multi"}, args[1:]...)
		if code, out, errs := exec(t, "", args...); code != exitOK {
			t.Errorf("%s with the flag: code %d, stdout %q, stderr %q", args[0], code, out, errs)
		}
	}
}

// A recorded event of the other release's policy or a changed action must
// fail the test command: tamper with the recording.
func TestExportMismatchFails(t *testing.T) {
	data, err := os.ReadFile(smoke + "/recorded/export.json")
	if err != nil {
		t.Fatal(err)
	}

	tampered := strings.ReplaceAll(string(data), "KPROBE_ACTION_SIGKILL", "KPROBE_ACTION_OVERRIDE")

	code, out, _ := exec(t, tampered, "test", "-policy", smoke+"/policy.yaml", "-")
	if code != exitError || !strings.Contains(out, "action: want Override, got Sigkill") || !strings.Contains(out, "2 events, 1 passed, 1 failed, 0 skipped") {
		t.Errorf("code %d, stdout %q", code, out)
	}
}

func TestLibraryFixtures(t *testing.T) {
	// The library fixtures are written for no particular policy: they
	// parse, and an event that no hook matches is reported when it expects
	// more.
	code, out, errs := exec(t, "", "test", "-policy", "testdata/deny-shadow.yaml", lib+"/fixtures/shadow.yaml", lib+"/fixtures/network.yaml")
	if code != exitError || errs != "" {
		t.Fatalf("code %d, stderr %q", code, errs)
	}

	if !strings.Contains(out, "network.yaml:4: curl connects out") || !strings.Contains(out, "shadow.yaml:49: no-post action") {
		t.Errorf("stdout %q", out)
	}
}

func TestEventFormats(t *testing.T) {
	policy := []string{"-policy", "testdata/deny-shadow.yaml"}

	// A fixture file read as an export is a parse problem, and so is an
	// unknown extension.
	if code, _, _ := exec(t, "", append(append([]string{"test", "-format", "export"}, policy...), "testdata/pass.yaml")...); code != exitUsage {
		t.Errorf("fixtures as export: exit %d", code)
	}

	if code, _, errs := exec(t, "", append(append([]string{"test"}, policy...), "testdata/pass.txt")...); code != exitUsage || !strings.Contains(errs, "-format") {
		t.Errorf("unknown extension: exit %d, %q", code, errs)
	}

	// Standard input is an export unless told otherwise.
	data, err := os.ReadFile("testdata/pass.yaml")
	if err != nil {
		t.Fatal(err)
	}

	code, out, _ := exec(t, string(data), append(append([]string{"test", "-format", "fixtures"}, policy...), "-")...)
	if code != exitOK || !strings.Contains(out, "5 events, 3 passed, 0 failed, 2 skipped") {
		t.Errorf("fixtures on stdin: exit %d, %q", code, out)
	}
}

func TestCoverageJSON(t *testing.T) {
	code, out, _ := exec(t, "", "coverage", "-json", "-policy", smoke+"/policy.yaml", smoke+"/recorded/export.json")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}

	if doc["policy"] != "tvm-smoke" {
		t.Errorf("document = %v", doc)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no command", nil},
		{"unknown command", []string{"frobnicate"}},
		{"unknown flag", []string{"validate", "-nope", "x.yaml"}},
		{"validate without files", []string{"validate"}},
		{"unknown release", []string{"validate", "-release", "v0.1", "testdata/deny-shadow.yaml"}},
		{"test without policy", []string{"test", "testdata/pass.yaml"}},
		{"test without events", []string{"test", "-policy", "testdata/deny-shadow.yaml"}},
		{"missing policy file", []string{"test", "-policy", "testdata/none.yaml", "testdata/pass.yaml"}},
		{"broken policy", []string{"test", "-policy", "testdata/broken.yaml", "testdata/pass.yaml"}},
		{"missing events file", []string{"test", "-policy", "testdata/deny-shadow.yaml", "testdata/none.yaml"}},
		{"bad format", []string{"test", "-format", "xml", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}},
		{"bad min-kind", []string{"coverage", "-min-kind", "selector", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}},
		{"unknown min-kind kind", []string{"coverage", "-min-kind", "line=1", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}},
		{"min out of range", []string{"coverage", "-min", "80", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}},
		{"explain no match", []string{"explain", "-event", "99", "-policy", "testdata/deny-shadow.yaml", "testdata/pass.yaml"}},
		{"validate missing file", []string{"validate", "testdata/none.yaml"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, errs := exec(t, "", tt.args...); code != exitUsage || errs == "" {
				t.Errorf("exit %d, stderr %q", code, errs)
			}
		})
	}
}

func TestHelpAndVersion(t *testing.T) {
	for _, arg := range []string{"-h", "help", "--help"} {
		if code, out, _ := exec(t, "", arg); code != exitOK || out != usage {
			t.Errorf("%s: exit %d", arg, code)
		}
	}

	if code, _, _ := exec(t, "", "test", "-h"); code != exitOK {
		t.Errorf("test -h: exit %d", code)
	}

	if code, out, _ := exec(t, "", "version"); code != exitOK || !strings.HasPrefix(out, "bpf-tracing ") {
		t.Errorf("version: exit %d, %q", code, out)
	}
}

func TestExportAction(t *testing.T) {
	tests := map[string]string{
		"KPROBE_ACTION_SIGKILL":        "Sigkill",
		"KPROBE_ACTION_UPDATE_STATE":   "UpdateState",
		"KPROBE_ACTION_NOPOST":         "NoPost",
		"TRACEPOINT_ACTION_OVERRIDE":   "Override",
		"KPROBE_ACTION_DNSLOOKUP":      "DnsLookup",
		"KPROBE_ACTION_GETURL":         "GetUrl",
		"KPROBE_ACTION_UNKNOWN":        "",
		"":                             "",
		"TRACEPOINT_ACTION_NOT_ONE_OF": "",
	}

	for in, want := range tests {
		got, ok := tetragon.ExportAction(in)
		if string(got) != want || ok != (want != "") {
			t.Errorf("ExportAction(%q) = %q, %t; want %q", in, got, ok, want)
		}
	}
}
