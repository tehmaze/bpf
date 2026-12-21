package profilesbot_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/profilesbot"
)

func TestAllowed(t *testing.T) {
	for file, want := range map[string]bool{
		"internal/harness/distro/kernels.txt":                    true,
		"support/kernel/profiles/rhel-9.4.json":                  true,
		"support/kernel/testdata/profile_exceptions.txt":         true,
		"support/kernel/testdata/mainline_exceptions.txt":        false,
		"support/kernel/profiles/mainline-6.1.json":              true,
		"support/kernel/testdata/crosscheck/rhel-9.4-rocky.json": true,
		"support/kernel/testdata/crosscheck/x/y.json":            false,
		"support/kernel/testdata/mainline-6.1.json":              false,
		"support/kernel/testdata/backports.txt":                  true,
		"docs/profiles.md":                                       true,
		"internal/harness/vmrun/kernels.txt":                     false,
		"support/kernel/profiles/.json":                          false,
		"support/kernel/profiles/x/y.json":                       false,
		"support/kernel/profiles/rhel-9.4.txt":                   false,
		"support/kernel/profile.go":                              false,
		".github/workflows/ci.yml":                               false,
		"support/kernel/profiles/../../go.mod":                   false,
		"go.mod":                                                 false,
	} {
		if got := profilesbot.Allowed(file); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", file, got, want)
		}
	}
	got := profilesbot.Disallowed([]string{"docs/profiles.md", "go.mod", "Makefile"})
	if want := []string{"go.mod", "Makefile"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Disallowed = %v, want %v", got, want)
	}
}

func TestDecideRefresh(t *testing.T) {
	changed := []string{"internal/harness/distro/kernels.txt", "support/kernel/profiles/rhel-9.4.json"}
	for _, tc := range []struct {
		name string
		in   profilesbot.RefreshInput
		want profilesbot.Action
	}{
		{"change, no PR", profilesbot.RefreshInput{Changed: changed, Verified: true}, profilesbot.ActionUpsert},
		{"change, open PR", profilesbot.RefreshInput{Changed: changed, Verified: true, OpenPR: 7}, profilesbot.ActionUpsert},
		{"no change, no PR", profilesbot.RefreshInput{Verified: true}, profilesbot.ActionNone},
		{"no change, open PR", profilesbot.RefreshInput{Verified: true, OpenPR: 7}, profilesbot.ActionClose},
		{"verify failed", profilesbot.RefreshInput{Changed: changed, OpenPR: 7}, profilesbot.ActionFail},
		{"verify failed, nothing changed", profilesbot.RefreshInput{}, profilesbot.ActionFail},
		{"stray file", profilesbot.RefreshInput{Changed: append([]string{"go.mod"}, changed...), Verified: true}, profilesbot.ActionFail},
	} {
		d := profilesbot.DecideRefresh(tc.in)
		if d.Action != tc.want || d.Reason == "" {
			t.Errorf("%s: got %q (%s), want %q", tc.name, d.Action, d.Reason, tc.want)
		}
	}
}

func TestProfiles(t *testing.T) {
	got := profilesbot.Profiles([]string{"internal/harness/distro/kernels.txt", "support/kernel/profiles/rhel-9.4.json", "support/kernel/profiles/debian-12.json", "support/kernel/testdata/crosscheck/rhel-9.4-rocky.json", "docs/profiles.md"})
	if want := []string{"debian-12", "rhel-9.4", "rhel-9.4-rocky"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Profiles = %v, want %v", got, want)
	}
}

const (
	repo   = "tehmaze/bpf"
	app    = "bpf-profiles[bot]"
	sha    = "0123456789abcdef0123456789abcdef01234567"
	newSHA = "fedcba9876543210fedcba9876543210fedcba98"
)

// green is a merge input that passes every guard.
func green() profilesbot.MergeInput {
	return profilesbot.MergeInput{
		App:     app,
		Repo:    repo,
		Default: "main",
		Run:     profilesbot.Run{Conclusion: "success", HeadBranch: profilesbot.Branch, HeadSHA: sha, HeadRepo: repo, Event: "pull_request"},
		Pulls: []profilesbot.Pull{{
			Number: 12, Title: "chore(features): refresh distro profiles", Author: app, HeadSHA: sha, HeadRepo: repo,
			HeadRef: profilesbot.Branch, Base: "main",
			Files: []string{"internal/harness/distro/kernels.txt", "support/kernel/profiles/rhel-9.4.json"},
		}},
		CIOK: "success",
	}
}

func TestDecideMerge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*profilesbot.MergeInput)
		merge  bool
		pull   int
		why    string
	}{
		{"green", func(*profilesbot.MergeInput) {}, true, 12, "only profile files"},
		{"CI failed", func(in *profilesbot.MergeInput) { in.Run.Conclusion = "failure" }, false, 0, "not success"},
		{"CI cancelled", func(in *profilesbot.MergeInput) { in.Run.Conclusion = "cancelled" }, false, 0, "not success"},
		{"other branch", func(in *profilesbot.MergeInput) { in.Run.HeadBranch = "feature/x" }, false, 0, "feature/x"},
		{"push event", func(in *profilesbot.MergeInput) { in.Run.Event = "push" }, false, 0, "not a pull request"},
		{"fork run", func(in *profilesbot.MergeInput) { in.Run.HeadRepo = "mallory/bpf" }, false, 0, "mallory/bpf"},
		{"no pull request", func(in *profilesbot.MergeInput) { in.Pulls = nil }, false, 0, "no open pull request"},
		{"pull request of anyone else", func(in *profilesbot.MergeInput) { in.Pulls[0].Author = "mallory" }, false, 12, "not the bot's"},
		{"app lookalike", func(in *profilesbot.MergeInput) { in.Pulls[0].Author = "bpf-profiles" }, false, 12, "not the bot's"},
		{"fork pull request", func(in *profilesbot.MergeInput) { in.Pulls[0].HeadRepo = "mallory/bpf" }, false, 0, "no open pull request"},
		{"two pull requests", func(in *profilesbot.MergeInput) { in.Pulls = append(in.Pulls, in.Pulls[0]) }, false, 0, "2 open pull requests"},
		{"other base", func(in *profilesbot.MergeInput) { in.Pulls[0].Base = "release" }, false, 12, "release"},
		{"draft", func(in *profilesbot.MergeInput) { in.Pulls[0].Draft = true }, false, 12, "draft"},
		{"new head SHA", func(in *profilesbot.MergeInput) { in.Pulls[0].HeadSHA = newSHA }, false, 12, "newer push"},
		{"no ci-ok", func(in *profilesbot.MergeInput) { in.CIOK = "" }, false, 12, "no ci-ok"},
		{"ci-ok failed", func(in *profilesbot.MergeInput) { in.CIOK = "failure" }, false, 12, "failure"},
		{"extra file", func(in *profilesbot.MergeInput) {
			in.Pulls[0].Files = append(in.Pulls[0].Files, ".github/workflows/ci.yml")
		}, false, 12, ".github/workflows/ci.yml"},
		{"vmrun manifest", func(in *profilesbot.MergeInput) { in.Pulls[0].Files = []string{"internal/harness/vmrun/kernels.txt"} }, false, 12, "internal/harness/vmrun/kernels.txt"},
		{"no files", func(in *profilesbot.MergeInput) { in.Pulls[0].Files = nil }, false, 12, "no files"},
	} {
		in := green()
		tc.mutate(&in)
		d := profilesbot.DecideMerge(in)
		if d.Merge != tc.merge || d.Pull != tc.pull || !strings.Contains(d.Reason, tc.why) {
			t.Errorf("%s: got merge %v pull %d %q; want merge %v pull %d containing %q", tc.name, d.Merge, d.Pull, d.Reason, tc.merge, tc.pull, tc.why)
		}
	}
}

// fakeClient records the calls the merge makes.
type fakeClient struct {
	pulls    []profilesbot.Pull
	ciok     string
	pullsErr error
	checkErr error
	mergeErr error

	calls  []string
	merged []string
}

func (f *fakeClient) OpenPulls(_ context.Context, repo, branch string) ([]profilesbot.Pull, error) {
	f.calls = append(f.calls, "pulls "+repo+" "+branch)
	return f.pulls, f.pullsErr
}

func (f *fakeClient) CheckRun(_ context.Context, repo, sha, name string) (string, error) {
	f.calls = append(f.calls, "check "+name+" "+sha)
	return f.ciok, f.checkErr
}

func (f *fakeClient) Merge(_ context.Context, repo string, pull int, sha string) error {
	f.merged = append(f.merged, sha)
	return f.mergeErr
}

func TestMerge(t *testing.T) {
	in := green()
	in.Pulls, in.CIOK = nil, ""

	t.Run("merges a green pull request at the tested commit", func(t *testing.T) {
		f := &fakeClient{pulls: green().Pulls, ciok: "success"}
		d, err := profilesbot.Merge(context.Background(), f, in)
		if err != nil || !d.Merge || !reflect.DeepEqual(f.merged, []string{sha}) {
			t.Fatalf("merge: %+v, %v, merged %v", d, err, f.merged)
		}
	})
	t.Run("leaves a pull request with a new head", func(t *testing.T) {
		p := green().Pulls
		p[0].HeadSHA = newSHA
		f := &fakeClient{pulls: p, ciok: "success"}
		d, err := profilesbot.Merge(context.Background(), f, in)
		if err != nil || d.Merge || len(f.merged) != 0 {
			t.Fatalf("merge: %+v, %v, merged %v", d, err, f.merged)
		}
	})
	t.Run("leaves a red pull request without asking GitHub", func(t *testing.T) {
		red := in
		red.Run.Conclusion = "failure"
		f := &fakeClient{pulls: green().Pulls, ciok: "success"}
		d, err := profilesbot.Merge(context.Background(), f, red)
		if err != nil || d.Merge || len(f.calls) != 0 || len(f.merged) != 0 {
			t.Fatalf("merge: %+v, %v, calls %v", d, err, f.calls)
		}
	})
	t.Run("ignores the pull request of anyone else", func(t *testing.T) {
		p := green().Pulls
		p[0].Author = "mallory"
		f := &fakeClient{pulls: p, ciok: "success"}
		d, err := profilesbot.Merge(context.Background(), f, in)
		if err != nil || d.Merge || len(f.merged) != 0 {
			t.Fatalf("merge: %+v, %v, merged %v", d, err, f.merged)
		}
	})
	t.Run("reports API errors", func(t *testing.T) {
		boom := errors.New("boom")
		for name, f := range map[string]*fakeClient{
			"pulls": {pullsErr: boom},
			"check": {pulls: green().Pulls, checkErr: boom},
			"merge": {pulls: green().Pulls, ciok: "success", mergeErr: boom},
		} {
			if _, err := profilesbot.Merge(context.Background(), f, in); !errors.Is(err, boom) {
				t.Errorf("%s: err = %v, want boom", name, err)
			}
		}
	})
}

func TestChangedProfiles(t *testing.T) {
	const manifest = `
rhel-9.4   almalinux  kernel-core-1  %s  https://example.org/1.rpm
userspace  rhel-9.4   almalinux  https://example.org/repomd.xml  %s
rhel-9.5   almalinux  kernel-core-2  %s  https://example.org/2.rpm
userspace  rhel-9.5   almalinux  https://example.org/repomd5.xml  %s
debian-12  debian     linux-image-1  %s  https://example.org/3.deb
`
	sum := func(c string) string { return strings.Repeat(c, 64) }
	parse := func(a, b, c, d, e string) *distro.Manifest {
		m, err := distro.ParseManifest(fmt.Sprintf(manifest, sum(a), sum(b), sum(c), sum(d), sum(e)))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	old := parse("a", "b", "c", "d", "e")
	for name, tc := range map[string]struct {
		cur  *distro.Manifest
		all  bool
		want []string
	}{
		"same":       {parse("a", "b", "c", "d", "e"), false, nil},
		"new kernel": {parse("f", "b", "c", "d", "e"), false, []string{"rhel-9.4"}},
		"new index":  {parse("a", "b", "c", "f", "e"), false, []string{"rhel-9.5"}},
		"two":        {parse("a", "b", "c", "d", "f"), false, []string{"debian-12"}},
		"everything": {parse("a", "b", "c", "d", "e"), true, []string{"rhel-9.4", "rhel-9.5", "debian-12"}},
	} {
		got := profilesbot.ChangedProfiles(old, tc.cur, tc.all)
		slices.Sort(got)
		want := slices.Sorted(slices.Values(tc.want))
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
	// A profile the old manifest lacks is changed.
	empty, _ := distro.ParseManifest("")
	if got := profilesbot.ChangedProfiles(empty, old, false); len(got) != 3 {
		t.Errorf("against an empty manifest: %v", got)
	}
}
