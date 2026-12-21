package profilesbot_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/profilesbot"
)

// ghScript answers the gh calls of GH by their API path, and records them.
type ghScript struct {
	answers map[string]string
	calls   []string
	fail    string
}

func (g *ghScript) run(_ context.Context, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	g.calls = append(g.calls, line)
	if g.fail != "" && strings.Contains(line, g.fail) {
		return nil, errors.New("gh failed")
	}
	// The longest matching path answers.
	best := ""
	found := false
	for path := range g.answers {
		if strings.Contains(line, path) && (!found || len(path) > len(best)) {
			best, found = path, true
		}
	}
	if !found {
		return nil, errors.New("unexpected gh call: " + line)
	}
	return []byte(g.answers[best]), nil
}

const pullsJSON = `[{"number":12,"title":"chore(features): refresh distro profiles","draft":false,
 "user":{"login":"bpf-profiles[bot]"},
 "head":{"ref":"chore/profiles-refresh","sha":"abc","repo":{"full_name":"tehmaze/bpf"}},
 "base":{"ref":"main"}},
 {"number":13,"title":"fork","user":{"login":"x"},"head":{"ref":"chore/profiles-refresh","sha":"def","repo":null},"base":{"ref":"main"}}]`

func TestGHOpenPulls(t *testing.T) {
	g := &ghScript{answers: map[string]string{
		"repos/tehmaze/bpf/pulls -f":   pullsJSON,
		"pulls/12/files":               "internal/harness/distro/kernels.txt\n\nsupport/kernel/profiles/rhel-9.4.json\n",
		"repos/tehmaze/bpf/pulls/13/f": "go.mod\n",
	}}
	got, err := profilesbot.GH{Run: g.run}.OpenPulls(context.Background(), "tehmaze/bpf", profilesbot.Branch)
	if err != nil {
		t.Fatal(err)
	}
	want := []profilesbot.Pull{
		{Number: 12, Title: "chore(features): refresh distro profiles", Author: "bpf-profiles[bot]", HeadSHA: "abc", HeadRepo: "tehmaze/bpf", HeadRef: profilesbot.Branch, Base: "main",
			Files: []string{"internal/harness/distro/kernels.txt", "support/kernel/profiles/rhel-9.4.json"}},
		{Number: 13, Title: "fork", Author: "x", HeadSHA: "def", HeadRef: profilesbot.Branch, Base: "main", Files: []string{"go.mod"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// The branch is asked for by owner:branch, which keeps forks out.
	if !strings.Contains(g.calls[0], "head=tehmaze:"+profilesbot.Branch) || !strings.Contains(g.calls[0], "state=open") {
		t.Errorf("first call %q", g.calls[0])
	}
}

func TestGHOpenPullsErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (profilesbot.GH{Run: (&ghScript{fail: "pulls"}).run}).OpenPulls(ctx, "tehmaze/bpf", "b"); err == nil {
		t.Error("a failed list was not reported")
	}
	if _, err := (profilesbot.GH{Run: (&ghScript{answers: map[string]string{"pulls": "{"}}).run}).OpenPulls(ctx, "tehmaze/bpf", "b"); err == nil {
		t.Error("broken JSON was not reported")
	}
	g := &ghScript{answers: map[string]string{"repos/tehmaze/bpf/pulls -f": pullsJSON, "files": ""}, fail: "files"}
	if _, err := (profilesbot.GH{Run: g.run}).OpenPulls(ctx, "tehmaze/bpf", "b"); err == nil {
		t.Error("a failed file list was not reported")
	}
}

func TestGHCheckRun(t *testing.T) {
	check := func(name, status, conclusion, app string) string {
		return `{"name":"` + name + `","status":"` + status + `","conclusion":"` + conclusion + `","app":{"slug":"` + app + `"}}`
	}
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"success":        {`{"check_runs":[` + check("ci-ok", "completed", "success", "github-actions") + `]}`, "success"},
		"newest first":   {`{"check_runs":[` + check("ci-ok", "completed", "failure", "github-actions") + `,` + check("ci-ok", "completed", "success", "github-actions") + `]}`, "failure"},
		"still running":  {`{"check_runs":[` + check("ci-ok", "in_progress", "", "github-actions") + `]}`, ""},
		"another app":    {`{"check_runs":[` + check("ci-ok", "completed", "success", "evil-app") + `]}`, ""},
		"skips the fake": {`{"check_runs":[` + check("ci-ok", "completed", "success", "evil-app") + `,` + check("ci-ok", "completed", "failure", "github-actions") + `]}`, "failure"},
		"none":           {`{"check_runs":[]}`, ""},
	} {
		g := &ghScript{answers: map[string]string{"commits/abc/check-runs": tc.body}}
		got, err := profilesbot.GH{Run: g.run}.CheckRun(context.Background(), "tehmaze/bpf", "abc", "ci-ok")
		if err != nil || got != tc.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, tc.want)
		}
		if !strings.Contains(g.calls[0], "check_name=ci-ok") {
			t.Errorf("%s: call %q", name, g.calls[0])
		}
	}
	for _, g := range []*ghScript{{fail: "check-runs"}, {answers: map[string]string{"check-runs": "["}}} {
		if _, err := (profilesbot.GH{Run: g.run}).CheckRun(context.Background(), "tehmaze/bpf", "abc", "ci-ok"); err == nil {
			t.Error("a bad answer was not reported")
		}
	}
}

func TestGHMerge(t *testing.T) {
	g := &ghScript{answers: map[string]string{
		"api repos/tehmaze/bpf/pulls/12": `{"number":12,"title":"chore(features): refresh distro profiles","head":{"ref":"chore/profiles-refresh"}}`,
		"pulls/12/merge":                 `{"merged":true}`,
		"git/refs/heads":                 ``,
	}}
	if err := (profilesbot.GH{Run: g.run}).Merge(context.Background(), "tehmaze/bpf", 12, "abc"); err != nil {
		t.Fatal(err)
	}
	if len(g.calls) != 3 {
		t.Fatalf("calls: %q", g.calls)
	}
	merge := g.calls[1]
	for _, want := range []string{"-X PUT", "pulls/12/merge", "merge_method=squash", "sha=abc", "commit_title=chore(features): refresh distro profiles (#12)", "commit_message="} {
		if !strings.Contains(merge, want) {
			t.Errorf("merge call lacks %q: %s", want, merge)
		}
	}
	if del := g.calls[2]; !strings.Contains(del, "-X DELETE") || !strings.HasSuffix(del, "git/refs/heads/chore/profiles-refresh") {
		t.Errorf("delete call %q", del)
	}

	// A merge GitHub refuses (the branch moved) deletes nothing.
	g = &ghScript{answers: map[string]string{"api repos/tehmaze/bpf/pulls/12": `{"head":{"ref":"b"}}`}, fail: "merge"}
	if err := (profilesbot.GH{Run: g.run}).Merge(context.Background(), "tehmaze/bpf", 12, "abc"); err == nil {
		t.Error("a refused merge was not reported")
	}
	for _, c := range g.calls {
		if strings.Contains(c, "DELETE") {
			t.Errorf("the branch was deleted after a refused merge: %q", c)
		}
	}
	if err := (profilesbot.GH{Run: (&ghScript{fail: "pulls"}).run}).Merge(context.Background(), "tehmaze/bpf", 12, "abc"); err == nil {
		t.Error("a failed lookup was not reported")
	}
	if err := (profilesbot.GH{Run: (&ghScript{answers: map[string]string{"pulls": "["}}).run}).Merge(context.Background(), "tehmaze/bpf", 12, "abc"); err == nil {
		t.Error("broken JSON was not reported")
	}
}

func TestGHRunsTheCLI(t *testing.T) {
	// With no Run set, GH runs the gh in PATH; with PATH empty it cannot.
	t.Setenv("PATH", t.TempDir())
	if _, err := (profilesbot.GH{}).CheckRun(context.Background(), "tehmaze/bpf", "abc", "ci-ok"); err == nil {
		t.Error("expected an error without gh")
	}
}
