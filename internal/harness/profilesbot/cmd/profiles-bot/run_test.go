package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/profilesbot"
)

type fakeClient struct {
	pulls  []profilesbot.Pull
	ciok   string
	merged int
}

func (f *fakeClient) OpenPulls(context.Context, string, string) ([]profilesbot.Pull, error) {
	return f.pulls, nil
}

func (f *fakeClient) CheckRun(context.Context, string, string, string) (string, error) {
	return f.ciok, nil
}

func (f *fakeClient) Merge(context.Context, string, int, string) error {
	f.merged++
	return nil
}

func file(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRefresh(t *testing.T) {
	good := file(t, "internal/harness/distro/kernels.txt\nsupport/kernel/profiles/rhel-9.4.json\n\n")
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"upsert":   {[]string{"-changed", good, "-verified"}, 0, "action=upsert\nreason=2 file(s) differ; opening a pull request\nprofiles=rhel-9.4\n"},
		"update":   {[]string{"-changed", good, "-verified", "-pr", "7"}, 0, "action=upsert\nreason=2 file(s) differ; updating pull request #7"},
		"close":    {[]string{"-changed", file(t, ""), "-verified", "-pr", "7"}, 0, "action=close"},
		"none":     {[]string{"-changed", file(t, ""), "-verified"}, 0, "action=none"},
		"unverify": {[]string{"-changed", good}, 1, "action=fail"},
		"stray":    {[]string{"-changed", file(t, "go.mod\n"), "-verified"}, 1, "action=fail"},
		"no file":  {[]string{"-changed", filepath.Join(t.TempDir(), "none")}, 2, ""},
		"bad flag": {[]string{"-nope"}, 2, ""},
	} {
		var o, e bytes.Buffer
		code := run(context.Background(), append([]string{"refresh"}, tc.args...), &o, &e, &fakeClient{})
		if code != tc.code || !strings.Contains(o.String(), tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %d with %q", name, code, o.String(), e.String(), tc.code, tc.want)
		}
	}
}

const runJSON = `{"conclusion":"success","head_branch":"chore/profiles-refresh","head_sha":"abc","event":"pull_request","head_repository":{"full_name":"tehmaze/bpf"}}`

func green() *fakeClient {
	return &fakeClient{ciok: "success", pulls: []profilesbot.Pull{{
		Number: 12, Author: "bpf-profiles[bot]", HeadSHA: "abc", HeadRepo: "tehmaze/bpf", HeadRef: profilesbot.Branch, Base: "main",
		Files: []string{"support/kernel/profiles/rhel-9.4.json"},
	}}}
}

func TestMerge(t *testing.T) {
	base := func(runFile string, extra ...string) []string {
		return append([]string{"merge", "-repo", "tehmaze/bpf", "-app", "bpf-profiles", "-run", runFile}, extra...)
	}
	summary := filepath.Join(t.TempDir(), "summary")
	f := green()
	var o, e bytes.Buffer
	if code := run(context.Background(), base(file(t, runJSON), "-summary", summary), &o, &e, f); code != 0 || f.merged != 1 || !strings.Contains(o.String(), "merged") {
		t.Fatalf("green: exit %d merged %d\n%s%s", code, f.merged, o.String(), e.String())
	}
	if got, _ := os.ReadFile(summary); !strings.Contains(string(got), "pull request #12 is the app's") {
		t.Errorf("summary %q", got)
	}

	// A red run, a stranger's pull request and a changed head leave it open.
	red := strings.Replace(runJSON, `"success"`, `"failure"`, 1)
	moved := strings.Replace(runJSON, `"abc"`, `"def"`, 1)
	stranger := green()
	stranger.pulls[0].Author = "mallory"
	for name, tc := range map[string]struct {
		run    string
		client *fakeClient
	}{"red": {red, green()}, "moved": {moved, green()}, "stranger": {runJSON, stranger}} {
		o.Reset()
		e.Reset()
		if code := run(context.Background(), base(file(t, tc.run)), &o, &e, tc.client); code != 0 || tc.client.merged != 0 || !strings.Contains(o.String(), "left open") {
			t.Errorf("%s: exit %d merged %d\n%s%s", name, code, tc.client.merged, o.String(), e.String())
		}
	}

	// Usage errors.
	for name, args := range map[string][]string{
		"no flags": {"merge"},
		"no file":  base(filepath.Join(t.TempDir(), "none")),
		"bad json": base(file(t, "{")),
	} {
		if code := run(context.Background(), args, &o, &e, green()); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if code := run(context.Background(), nil, &o, &e, green()); code != 2 {
		t.Errorf("no command: exit %d", code)
	}
	if code := run(context.Background(), []string{"bogus"}, &o, &e, green()); code != 2 {
		t.Errorf("bogus command: exit %d", code)
	}
}

func TestChanged(t *testing.T) {
	sum := func(c string) string { return strings.Repeat(c, 64) }
	manifest := func(a, b string) string {
		return "rhel-9.4 almalinux kernel-core-1 " + sum(a) + " https://example.org/1.rpm\ndebian-12 debian linux-image-1 " + sum(b) + " https://example.org/2.deb\n"
	}
	oldFile, newFile := file(t, manifest("a", "b")), file(t, manifest("a", "c"))
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"one":      {[]string{"-old", oldFile, "-new", newFile}, 0, "changed=true\nprofiles=[\"debian-12\"]\n"},
		"none":     {[]string{"-old", oldFile, "-new", oldFile}, 0, "changed=false\nprofiles=[]\n"},
		"all":      {[]string{"-old", oldFile, "-new", oldFile, "-all"}, 0, "profiles=[\"debian-12\",\"rhel-9.4\"]"},
		"names":    {[]string{"-old", oldFile, "-new", oldFile, "-all", "-names"}, 0, "debian-12\nrhel-9.4\n"},
		"no file":  {[]string{"-old", oldFile, "-new", filepath.Join(t.TempDir(), "none")}, 2, ""},
		"broken":   {[]string{"-old", oldFile, "-new", file(t, "nonsense")}, 2, ""},
		"bad flag": {[]string{"-x"}, 2, ""},
	} {
		var o, e bytes.Buffer
		code := run(context.Background(), append([]string{"changed"}, tc.args...), &o, &e, &fakeClient{})
		if code != tc.code || !strings.Contains(o.String(), tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, o.String(), e.String())
		}
	}
}
