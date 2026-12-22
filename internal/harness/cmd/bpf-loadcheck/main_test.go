package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/rootdir"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

func cli(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = realMain(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestUsage(t *testing.T) {
	tests := []struct {
		args []string
		code int
		in   string // substring of stdout+stderr
	}{
		{nil, exitUsage, "usage:"},
		{[]string{"help"}, exitOK, "commands:"},
		{[]string{"frobnicate"}, exitUsage, `unknown command "frobnicate"`},
		{[]string{"run"}, exitUsage, "-test-binary is required"},
		{[]string{"run", "-test-binary", "x"}, exitUsage, "-all or at least one -kernel"},
		{[]string{"run", "-test-binary", "x", "-all", "-kernel", "6.1"}, exitUsage, "not both"},
		{[]string{"run", "-test-binary", "x", "-kernel", "6.1", "-j", "0"}, exitUsage, "-j"},
		{[]string{"run", "-test-binary", "x", "-kernel", "1.0"}, exitUsage, `no pinned kernel "1.0"`},
		{[]string{"run", "-nosuchflag"}, exitUsage, "flag provided but not defined"},
		{[]string{"matrix", "-results", t.TempDir()}, exitUsage, "no results"},
		{[]string{"list", "-kernels", "/nonexistent"}, exitUsage, "no such file"},
	}
	for _, tt := range tests {
		code, o, e := cli(t, tt.args...)
		if code != tt.code || !strings.Contains(o+e, tt.in) {
			t.Errorf("%v: exit %d, output %q; want exit %d containing %q", tt.args, code, o+e, tt.code, tt.in)
		}
	}
}

func TestList(t *testing.T) {
	code, out, _ := cli(t, "list")
	if code != exitOK || !strings.Contains(out, "6.1 ") || !strings.Contains(out, "sha256:") {
		t.Errorf("list: exit %d, %q", code, out)
	}

	code, out, _ = cli(t, "list", "-profiles")
	if names := strings.Fields(out); code != exitOK || !slices.Contains(names, "mainline-6.1") || slices.Contains(names, "mainline-6.1-arm64") ||
		!slices.Contains(names, "mainline-6.12") || !slices.Contains(names, "mainline-6.12-arm64") {
		t.Errorf("list -profiles: exit %d, %q", code, out)
	}
}

func writeResults(t *testing.T, dir, series, release, jsonl string, exit int) {
	t.Helper()
	sum := vmrun.RunSummary{Series: series, Release: release, Started: true, Exited: true, ExitCode: exit}
	raw, _ := vmrun.MarshalSummary(sum)
	if err := os.WriteFile(filepath.Join(dir, series+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, series+".jsonl"), []byte(jsonl), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMatrixExitCodes(t *testing.T) {
	good := t.TempDir()
	writeResults(t, good, "4.19", "4.19.322", `{"suite":"s","feature":"jmp32","since":"5.1","loaded":false}`+"\n", 0)
	writeResults(t, good, "6.1", "6.1.194", `{"suite":"s","feature":"jmp32","since":"5.1","loaded":true}`+"\n", 0)
	if code, out, e := cli(t, "matrix", "-results", good); code != exitOK || !strings.Contains(out, "jmp32") {
		t.Errorf("consistent matrix: exit %d\n%s%s", code, out, e)
	}

	dis := t.TempDir()
	writeResults(t, dis, "4.19", "4.19.322", `{"suite":"s","feature":"jmp32","since":"5.1","loaded":true}`+"\n", 0)
	code, out, _ := cli(t, "matrix", "-results", dis)
	if code != exitFindings || !strings.Contains(out, "DISAGREEMENT") {
		t.Errorf("disagreeing matrix: exit %d\n%s", code, out)
	}
	if code, _, _ := cli(t, "matrix", "-results", dis, "-fail-disagreements=false"); code != exitOK {
		t.Errorf("-fail-disagreements=false: exit %d", code)
	}

	bad := t.TempDir()
	writeResults(t, bad, "6.1", "6.1.194", `{"suite":"s","feature":"a","loaded":true}`+"\n", 1)
	if code, _, _ := cli(t, "matrix", "-results", bad); code != exitFindings {
		t.Errorf("failed test binary: exit %d", code)
	}
	if code, _, _ := cli(t, "matrix", "-results", bad, "-fail-tests=false"); code != exitOK {
		t.Errorf("-fail-tests=false: exit %d", code)
	}
}

func TestMatrixFormat(t *testing.T) {
	dir := t.TempDir()
	writeResults(t, dir, "6.18", "6.18.2",
		`{"suite":"isa","feature":"jmp32","since":"5.1","loaded":true}`+"\n"+
			`{"suite":"selftests","feature":"a.o:f","kernel":"6.18","loaded":true,"verdict":"present","expected":"absent","agree":false,"selftest":{"file":"a.o","func":"f"}}`+"\n", 0)
	code, out, _ := cli(t, "matrix", "-results", dir, "-format", "markdown")
	if code != exitOK || !strings.Contains(out, "| check | since | 6.18 |") || !strings.Contains(out, "### Selftest corpus") ||
		!strings.Contains(out, "- `a.o:f` [verdict]") {
		t.Errorf("markdown: exit %d\n%s", code, out)
	}
	// Disagreements with the corpus are data: the exit status stays 0.
	code, out, _ = cli(t, "matrix", "-results", dir)
	if code != exitOK || !strings.Contains(out, "SELFTEST CORPUS") || strings.Contains(out, "###") {
		t.Errorf("text: exit %d\n%s", code, out)
	}
	if code, _, e := cli(t, "matrix", "-results", dir, "-format", "html"); code != exitUsage || !strings.Contains(e, "-format") {
		t.Errorf("bad format: exit %d, %s", code, e)
	}
}

// TestRunEndToEnd drives "run" with a fake qemu and a pre-seeded kernel
// cache, so no network and no virtual machine are involved.
func TestRunEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	kfile := write("kernels.txt", "9.9 9.9.1 "+digest+"\n", 0o644)
	cache := filepath.Join(dir, "cache", "0123456789abcdef-amd64")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "vmlinuz"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}

	var console bytes.Buffer
	console.WriteString(vmrun.Marker + " START 9.9.1\n=== RUN TestX\n--- PASS: TestX (0s)\n--- SKIP: TestY (0s)\n")
	_ = vmrun.Frame(&console, guestResults, []byte(`{"suite":"s","feature":"x","since":"1.0","loaded":true}`+"\n"))
	console.WriteString(vmrun.Marker + " EXIT 0 \n")
	cfile := write("console", console.String(), 0o644)
	qemu := write("qemu", "#!/bin/sh\ncat "+cfile+"\n", 0o755)

	out := filepath.Join(dir, "out")
	args := []string{"run", "-kernels", kfile, "-kernel", "9.9", "-cache", filepath.Join(dir, "cache"),
		"-qemu", qemu, "-init-binary", write("init", "i", 0o755), "-test-binary", write("test", "t", 0o755),
		"-out", out, "-accel", "tcg", "--", "-test.v", "-test.run=X"}
	code, stdout, stderr := cli(t, args...)
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"9.9", "9.9.1", "pass 1 fail 0 skip 1", "ok"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary lacks %q: %s", want, stdout)
		}
	}
	for _, want := range []string{"9.9| fetching ci-kernels:9.9.1\n", "9.9| booting under TCG (software emulation", "9.9| === RUN TestX\n", "9.9| --- PASS: TestX (0s)\n", "9.9| --- SKIP: TestY (0s)\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("progress lacks %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, vmrun.Marker) {
		t.Errorf("progress shows the console framing: %s", stdout)
	}
	if code, o, e := cli(t, append([]string{"run", "-q"}, args[1:]...)...); code != exitOK || strings.Contains(o, "9.9|") {
		t.Errorf("run -q: exit %d\n%s%s", code, o, e)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "9.9.jsonl")); !strings.Contains(string(b), `"feature":"x"`) {
		t.Errorf("results file = %q", b)
	}
	if code, o, e := cli(t, "matrix", "-results", out); code != exitOK || !strings.Contains(o, "9.9") {
		t.Errorf("matrix over the run: exit %d\n%s%s", code, o, e)
	}

	// A guest that reports a failing exit status makes run fail.
	console.Reset()
	console.WriteString(vmrun.Marker + " START 9.9.1\n" + vmrun.Marker + " EXIT 1 exit status 1\n")
	write("console", console.String(), 0o644)
	code, stdout, _ = cli(t, args...)
	if code != exitFindings || !strings.Contains(stdout, "FAIL: exit 1") {
		t.Errorf("failing guest: exit %d\n%s", code, stdout)
	}
}

func TestRunCmdlineFlag(t *testing.T) {
	var stderr bytes.Buffer
	o, code := parseRun([]string{"-all", "-test-binary", "t", "-cmdline", "lsm=lockdown,bpf", "-cmdline", "foo=1"}, &stderr)
	if code != -1 {
		t.Fatalf("parseRun exit %d: %s", code, stderr.String())
	}
	if got, want := strings.Join(o.cmdline, "|"), "lsm=lockdown,bpf|foo=1"; got != want {
		t.Errorf("cmdline = %q, want %q", got, want)
	}
	o, code = parseRun([]string{"-all", "-test-binary", "t"}, &stderr)
	if code != -1 || len(o.cmdline) != 0 {
		t.Errorf("default cmdline = %v (exit %d), want none", o.cmdline, code)
	}
}

func TestListFlag(t *testing.T) {
	var l listFlag
	_ = l.Set("6.1,5.4")
	_ = l.Set("4.19")
	if l.String() != "6.1,5.4,4.19" {
		t.Errorf("listFlag = %v", l)
	}
}

func TestPrefixWriter(t *testing.T) {
	var b bytes.Buffer
	n, err := prefixWriter{w: &b, prefix: "6.1| "}.Write([]byte("a\nb\n"))
	if err != nil || n != 4 || b.String() != "6.1| a\n6.1| b\n" {
		t.Errorf("got %q, %d, %v", b.String(), n, err)
	}
}

func TestProgressWriter(t *testing.T) {
	var (
		b  bytes.Buffer
		mu sync.Mutex
	)
	p := &progressWriter{mu: &mu, w: &b, prefix: "6.1| "}
	console := "boot noise\n=== RUN   TestA\n=== RUN   TestA/sub\n    --- PASS: TestA/sub (0.00s)\n" +
		"    a_test.go:1: log line\n--- PASS: TestA (1.50s)\n=== RUN   TestB\n--- FAIL: TestB (0.10s)\n" +
		"--- SKIP: TestC (0.00s)\n=== RUN   \nPASS\n"
	// Split the writes inside lines, as a console delivers them.
	for i := 0; i < len(console); i += 7 {
		chunk := console[i:min(i+7, len(console))]
		if n, err := p.Write([]byte(chunk)); err != nil || n != len(chunk) {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	p.say("booting with accel %s", "kvm")
	want := "6.1| === RUN   TestA\n6.1| --- PASS: TestA (1.50s)\n6.1| === RUN   TestB\n" +
		"6.1| --- FAIL: TestB (0.10s)\n6.1| --- SKIP: TestC (0.00s)\n6.1| booting with accel kvm\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestRefresh(t *testing.T) {
	manifests := map[string]string{"6.1.5": `{"a":1}`, "6.1.7": `{"a":2}`, "6.2": `{"a":3}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"token":"T"}`)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			_, _ = io.WriteString(w, `{"tags":["6.1","6.1.5","6.1.7","6.1.7-debug","6.2"]}`)
		case strings.Contains(r.URL.Path, "/manifests/"):
			if b, ok := manifests[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]; ok {
				_, _ = io.WriteString(w, b)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := newRegistry
	newRegistry = func() *vmrun.Registry { return &vmrun.Registry{BaseURL: srv.URL, Repo: "cilium/ci-kernels"} }
	defer func() { newRegistry = old }()

	file := filepath.Join(t.TempDir(), "kernels.txt")
	zero := "sha256:" + strings.Repeat("0", 64)
	if err := os.WriteFile(file, []byte("6.1 6.1.1 "+zero+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := cli(t, "refresh", "-root", fakeRoot(t), "-file", file, "-add", "6.2")
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "6.1.1 -> 6.1.7") || !strings.Contains(out, "new") {
		t.Errorf("output = %q", out)
	}
	ks, err := loadKernels(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 2 || ks[0].Tag != "6.1.7" || ks[1].Tag != "6.2" || ks[0].Digest == zero {
		t.Errorf("rewritten kernels = %+v", ks)
	}
	if code, _, e := cli(t, "refresh", "-root", fakeRoot(t), "-file", file, "-add", "9.9"); code != exitUsage || !strings.Contains(e, "9.9") {
		t.Errorf("refresh of a missing series: exit %d %q", code, e)
	}
}

func TestParseMounts(t *testing.T) {
	got, err := parseMounts([]string{"testdata", "seccomp/../seccomp/testdata", "/abs/dir:/guest/dir"})
	if err != nil {
		t.Fatal(err)
	}
	want := []vmrun.Mount{{Host: "testdata", Guest: "/src/testdata"}, {Host: "seccomp/../seccomp/testdata", Guest: "/src/seccomp/testdata"}, {Host: "/abs/dir", Guest: "/guest/dir"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mount %d = %v, want %v", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"/abs/only", ":/g", "h:"} {
		if _, err := parseMounts([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if code, _, e := cli(t, "run", "-test-binary", "x", "-kernel", "6.1", "-data", "/abs"); code != exitUsage || !strings.Contains(e, "-data") {
		t.Errorf("bad -data: exit %d %q", code, e)
	}
}

func TestSaveDump(t *testing.T) {
	c := &vmrun.Console{Files: map[string][]byte{
		guestDump + "/a.log":     []byte("A"),
		guestDump + "/sub/b.log": []byte("B"),
		guestDump + "/../escape": []byte("X"),
		guestResults:             []byte("results are not logs"),
	}}
	dir := filepath.Join(t.TempDir(), "6.1")
	if err := saveDump(dir, c); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"a.log": "A", "sub/b.log": "B"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); string(b) != want {
			t.Errorf("%s = %q", name, b)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "escape")); err == nil {
		t.Error("a path escaping the dump directory was written")
	}
	if _, err := os.Stat(filepath.Join(dir, "loadcheck-results.jsonl")); err == nil {
		t.Error("the results file was saved as a log")
	}
}

func TestGuestEnv(t *testing.T) {
	env := guestEnv([]string{"A=b"})
	want := []string{"LOADCHECK_RESULTS=" + guestResults, "LOADCHECK_DISPOSABLE_KERNEL=1", "A=b"}
	if strings.Join(env, " ") != strings.Join(want, " ") {
		t.Errorf("guestEnv = %v, want %v", env, want)
	}
}

// repoRoot is the root of the checkout, from this package's directory.
var repoRoot = filepath.Join("..", "..", "..", "..")

// fakeRoot returns a directory that passes checkRoot: a go.mod of the root
// module and nothing else.
func fakeRoot(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module "+rootdir.Module+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestCheckRoot(t *testing.T) {
	if err := rootdir.Check(repoRoot); err != nil {
		t.Errorf("the checkout: %v", err)
	}

	if err := rootdir.Check(""); err == nil || !strings.Contains(err.Error(), "required") {
		t.Errorf("empty: %v, want -root is required", err)
	}

	if err := rootdir.Check(filepath.Join(repoRoot, "internal", "harness")); err == nil {
		t.Error("the harness module passed as the root")
	}

	if err := rootdir.Check(t.TempDir()); err == nil {
		t.Error("a directory without go.mod passed as the root")
	}
}

// TestRootRequired checks that every command that writes into the repository
// refuses to start without a valid -root, and writes nothing.
func TestRootRequired(t *testing.T) {
	out := t.TempDir()
	wrong := t.TempDir()

	if err := os.WriteFile(filepath.Join(wrong, "go.mod"), []byte("module example.com/other\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"refresh", "-file", filepath.Join(out, "kernels.txt")},
		{"profile", "generate", "-out", out, "-cross-out", out, "-work", out},
		{"profile", "aliases", "-dir", out},
		{"profile", "table", "-write", filepath.Join(out, "profiles.md")},
	} {
		for _, root := range [][]string{nil, {"-root", wrong}} {
			a := append(append([]string{args[0]}, root...), args[1:]...)
			if args[0] == "profile" {
				a = append(append([]string{"profile", args[1]}, root...), args[2:]...)
			}

			code, _, e := cli(t, a...)
			if code != exitUsage || !strings.Contains(e, "-root") {
				t.Errorf("%v: exit %d, stderr %q; want %d naming -root", a, code, e, exitUsage)
			}
		}
	}

	if ents, _ := os.ReadDir(out); len(ents) != 0 {
		t.Errorf("wrote %d files without a valid -root", len(ents))
	}
}

// TestBuildGuestFromRoot builds the guest init as profile generate does with
// -root, from the checkout's root: the go command must run in the harness
// module, which holds the package.
func TestBuildGuestFromRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}

	dest := filepath.Join(t.TempDir(), "bpf-loadcheck-init")
	err := buildGuest(t.Context(), rootdir.Harness(repoRoot), "amd64", dest, "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(dest); err != nil {
		t.Fatal(err)
	}
}
