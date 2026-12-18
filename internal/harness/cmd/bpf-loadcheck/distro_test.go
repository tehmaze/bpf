package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

func TestSplitProfileFlag(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		names []string
		rest  []string
		help  bool
	}{
		{nil, nil, nil, false},
		{[]string{"-test-binary", "t"}, nil, []string{"-test-binary", "t"}, false},
		{[]string{"-profile", "rhel-9.4", "-test-binary", "t"}, []string{"rhel-9.4"}, []string{"-test-binary", "t"}, false},
		{[]string{"--profile=rhel-9.4,rhel-9.5", "-v"}, []string{"rhel-9.4", "rhel-9.5"}, []string{"-v"}, false},
		{[]string{"-profile", "a", "-profile", "b/rocky"}, []string{"a", "b/rocky"}, nil, false},
		// What follows "--" belongs to the test binary, whatever it looks like.
		{[]string{"-profile", "a", "--", "-profile", "x", "-h"}, []string{"a"}, []string{"--", "-profile", "x", "-h"}, false},
		{[]string{"-h"}, nil, nil, true},
		{[]string{"-profile"}, nil, nil, false},
	} {
		names, rest, help := splitProfileFlag(tc.args)
		if !reflect.DeepEqual(names, tc.names) || !reflect.DeepEqual(rest, tc.rest) || help != tc.help {
			t.Errorf("%v: got %v, %v, %v; want %v, %v, %v", tc.args, names, rest, help, tc.names, tc.rest, tc.help)
		}
	}
}

// profileRun sets up a manifest with two profiles, a cache with the kernel of
// the first, a fake qemu and dummy binaries.
type profileRun struct {
	t       *testing.T
	cache   string
	out     string
	console *bytes.Buffer
	cfile   string
	args    []string
}

const (
	profileSum  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	crossSum    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	stubRelease = "5.14.0-1.stub.el9.x86_64"
)

func newProfileRun(t *testing.T) *profileRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	m := &distro.Manifest{}
	for name, sum := range map[string]string{"stub-9": profileSum, "stub-9/rocky": crossSum, "stub-10": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"} {
		m.Replace(name, []distro.Entry{{Profile: name, Source: "almalinux", Package: "kernel-core-1-1.x86_64", SHA256: sum, URL: "https://example.org/k.rpm"}}, nil)
	}
	old := distroManifest
	distroManifest = func() (*distro.Manifest, error) { return m, nil }
	t.Cleanup(func() { distroManifest = old })

	r := &profileRun{t: t, cache: t.TempDir(), out: filepath.Join(t.TempDir(), "out"), console: &bytes.Buffer{}}
	// stub-9 and its cross-check are extracted, stub-10 is not.
	for _, sum := range []string{profileSum, crossSum} {
		dir := distro.KernelDir(r.cache, sum)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, distro.KernelImageFile), "kernel", 0o644)
		write(t, filepath.Join(dir, distro.KernelReleaseFile), stubRelease+"\n", 0o644)
	}
	dir := t.TempDir()
	r.cfile = filepath.Join(dir, "console")
	write(t, filepath.Join(dir, "qemu"), "#!/bin/sh\ncat "+r.cfile+"\n", 0o755)
	r.console.WriteString(vmrun.Marker + " START " + stubRelease + "\n--- PASS: TestX (0s)\n" + vmrun.Marker + " EXIT 0 \n")
	r.flush()
	r.args = []string{"-cache", r.cache, "-out", r.out, "-qemu", filepath.Join(dir, "qemu"), "-accel", "tcg",
		"-init-binary", write(t, filepath.Join(dir, "init"), "i", 0o755), "-test-binary", write(t, filepath.Join(dir, "test"), "t", 0o755)}
	return r
}

func write(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func (r *profileRun) flush() { write(r.t, r.cfile, r.console.String(), 0o644) }

func (r *profileRun) run(extra ...string) (code int, handled bool, stdout, stderr string) {
	var o, e bytes.Buffer
	code, handled = runProfiles(context.Background(), append(append([]string(nil), r.args...), extra...), &o, &e)
	return code, handled, o.String(), e.String()
}

func TestRunProfilesBootsTheExtractedKernel(t *testing.T) {
	r := newProfileRun(t)
	code, handled, stdout, stderr := r.run("-profile", "stub-9,stub-9/rocky", "--", "-test.v")
	if !handled || code != exitOK {
		t.Fatalf("handled %v, exit %d\n%s%s", handled, code, stdout, stderr)
	}
	for _, want := range []string{"stub-9 ", "stub-9-rocky", stubRelease, "pass 1 fail 0", "ok"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary lacks %q:\n%s", want, stdout)
		}
	}
	// Results are named after the profile, with the "/" turned into "-".
	for _, f := range []string{"stub-9.json", "stub-9.console.log", "stub-9-rocky.json"} {
		if _, err := os.Stat(filepath.Join(r.out, f)); err != nil {
			t.Errorf("no %s in the output directory: %v", f, err)
		}
	}
}

func TestRunProfilesReportsAFailingGuest(t *testing.T) {
	r := newProfileRun(t)
	r.console.Reset()
	r.console.WriteString(vmrun.Marker + " START " + stubRelease + "\n" + vmrun.Marker + " EXIT 1 exit status 1\n")
	r.flush()
	code, handled, stdout, stderr := r.run("-profile", "stub-9")
	if !handled || code != exitFindings || !strings.Contains(stdout, "FAIL: exit 1") || !strings.Contains(stderr, "failed on 1 of 1 profile") {
		t.Errorf("handled %v, exit %d\n%s%s", handled, code, stdout, stderr)
	}
}

func TestRunProfilesLeavesOtherRunsAlone(t *testing.T) {
	r := newProfileRun(t)
	code, handled, stdout, stderr := r.run("-kernel", "6.1")
	if handled || code != exitOK || stdout != "" || stderr != "" {
		t.Errorf("a run without -profile: handled %v, exit %d, output %q %q", handled, code, stdout, stderr)
	}
}

func TestRunProfilesErrors(t *testing.T) {
	r := newProfileRun(t)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"with -kernel":  {[]string{"-profile", "stub-9", "-kernel", "6.1"}, "replaces -kernel and -all"},
		"with -all":     {[]string{"-profile", "stub-9", "-all"}, "replaces -kernel and -all"},
		"unknown":       {[]string{"-profile", "rhel-1"}, `no profile "rhel-1" (have `},
		"not extracted": {[]string{"-profile", "stub-10"}, "bpf-distro fetch stub-10"},
		"bad flag":      {[]string{"-profile", "stub-9", "-nosuchflag"}, "flag provided but not defined"},
	} {
		t.Run(name, func(t *testing.T) {
			code, handled, stdout, stderr := r.run(tc.args...)
			if !handled || code != exitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("handled %v, exit %d\n%s%s\nwant %q", handled, code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestRunProfilesHelpListsTheProfileFlag(t *testing.T) {
	var o, e bytes.Buffer
	code, handled := runProfiles(context.Background(), []string{"-h"}, &o, &e)
	if !handled || code != exitOK || !strings.Contains(e.String(), "-profile name") || !strings.Contains(e.String(), "-test-binary") {
		t.Errorf("handled %v, exit %d\n%s", handled, code, e.String())
	}
}

// The compiled-in manifest is what -profile reads by default: every profile in
// it must be nameable and have a first package whose hash keys the cache.
func TestRunProfilesKnowsTheEmbeddedProfiles(t *testing.T) {
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	_, err = profileKernels(m, m.Profiles(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "bpf-distro fetch") {
		t.Errorf("an empty cache must name the command to run, got %v", err)
	}
}
