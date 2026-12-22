package profilesbot_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/internal/harness/profilesbot"
)

// workflow is the part of a workflow file the tests look at.
type workflow struct {
	Name        string            `yaml:"name"`
	On          map[string]any    `yaml:"on"`
	Permissions any               `yaml:"permissions"`
	Jobs        map[string]*wfJob `yaml:"jobs"`
}

type wfJob struct {
	Needs       any            `yaml:"needs"`
	If          string         `yaml:"if"`
	Permissions map[string]any `yaml:"permissions"`
	Steps       []wfStep       `yaml:"steps"`
}

type wfStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	If   string            `yaml:"if"`
}

func loadWorkflow(t *testing.T, name string) (workflow, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return w, string(raw)
}

var pinned = regexp.MustCompile(`^[\w.-]+/[\w./-]+@v\d+\.\d+\.\d+$`)

// needs lists the jobs a job waits for.
func needs(j *wfJob) []string {
	switch n := j.Needs.(type) {
	case string:
		return []string{n}
	case []any:
		var out []string
		for _, x := range n {
			out = append(out, x.(string))
		}
		return out
	}
	return nil
}

func TestWorkflowsAreWellFormed(t *testing.T) {
	for _, name := range []string{"profiles.yml", "profiles-merge.yml"} {
		w, _ := loadWorkflow(t, name)
		if len(w.Jobs) == 0 {
			t.Errorf("%s: no jobs", name)
		}
		// Neither runs for a pull request or a push: they hold write tokens.
		for _, trigger := range []string{"pull_request", "pull_request_target", "push"} {
			if _, ok := w.On[trigger]; ok {
				t.Errorf("%s is triggered by %s", name, trigger)
			}
		}
		// Every action names a full release tag, such as v7.0.1.
		for job, j := range w.Jobs {
			for _, s := range j.Steps {
				if s.Uses == "" || strings.HasPrefix(s.Uses, "./") {
					continue
				}
				if !pinned.MatchString(s.Uses) {
					t.Errorf("%s: job %s uses %q, which does not name a release tag such as v1.2.3", name, job, s.Uses)
				}
			}
			// needs must name jobs that exist.
			for _, n := range needs(j) {
				if w.Jobs[n] == nil {
					t.Errorf("%s: job %s needs %q, which does not exist", name, job, n)
				}
			}
		}
		// The GitHub token is least-privilege: contents read, at most.
		switch p := w.Permissions.(type) {
		case map[string]any:
			if len(p) > 1 || p["contents"] != "read" && len(p) == 1 {
				t.Errorf("%s: top-level permissions %v", name, p)
			}
		case nil:
			t.Errorf("%s: no top-level permissions", name)
		}
		for job, j := range w.Jobs {
			for scope, level := range j.Permissions {
				if level != "read" {
					t.Errorf("%s: job %s asks the GITHUB_TOKEN for %s: %v", name, job, scope, level)
				}
			}
			if j.Permissions == nil {
				t.Errorf("%s: job %s has no permissions of its own", name, job)
			}
		}
	}
}

// usesAppToken reports whether a job reads the app's token or private key.
func usesAppToken(j *wfJob) bool {
	for _, s := range j.Steps {
		if strings.Contains(s.Uses, "create-github-app-token") {
			return true
		}
	}
	return false
}

func TestProfilesWorkflow(t *testing.T) {
	w, raw := loadWorkflow(t, "profiles.yml")
	for _, job := range []string{"resolve", "probe", "verify", "pull-request"} {
		if w.Jobs[job] == nil {
			t.Fatalf("no job %s", job)
		}
	}
	if len(w.Jobs) != 4 {
		t.Errorf("%d jobs, want 4", len(w.Jobs))
	}
	for _, trigger := range []string{"schedule", "workflow_dispatch"} {
		if _, ok := w.On[trigger]; !ok {
			t.Errorf("not triggered by %s", trigger)
		}
	}
	// The app token goes to the pull-request job and no other; the secret is
	// read in exactly that step.
	for job, j := range w.Jobs {
		if got, want := usesAppToken(j), job == "pull-request"; got != want {
			t.Errorf("job %s: uses the app token: %v, want %v", job, got, want)
		}
	}
	if n := strings.Count(raw, "secrets.PROFILES_APP_PRIVATE_KEY"); n != 1 {
		t.Errorf("the private key is read %d times, want once", n)
	}
	if !strings.Contains(raw, "vars.PROFILES_APP_ID") {
		t.Error("the app ID is not read from vars.PROFILES_APP_ID")
	}
	// The order of the pipeline.
	for job, want := range map[string][]string{
		"probe":        {"resolve"},
		"verify":       {"probe", "resolve"},
		"pull-request": {"probe", "resolve", "verify"},
	} {
		got := needs(w.Jobs[job])
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("job %s needs %v, want %v", job, got, want)
		}
	}
	// The branch is the one the decisions know, and only main pushes it.
	if !strings.Contains(raw, "chore/profiles-refresh") || profilesbot.Branch != "chore/profiles-refresh" {
		t.Errorf("the workflow and profilesbot.Branch (%s) disagree", profilesbot.Branch)
	}
	if !strings.Contains(w.Jobs["pull-request"].If, "refs/heads/main") {
		t.Errorf("pull-request does not require main: %q", w.Jobs["pull-request"].If)
	}
	// Every probe is in the VM: the profile generator, never the probe binary.
	if strings.Contains(raw, "bpf-loadcheck-probe") {
		t.Error("the workflow runs the probe binary itself")
	}
	if !strings.Contains(raw, "accel=kvm\n") || strings.Count(raw, "-accel \"$accel\"") != strings.Count(raw, "accel=kvm\n") {
		t.Error("the probe job does not ask for KVM")
	}
	if strings.Count(raw, "*-arm64) accel=tcg ;;") != strings.Count(raw, "accel=kvm\n") {
		t.Error("the probe job does not emulate the arm64 kernels")
	}
	// The pull request body is cut for GitHub's limit.
	if !strings.Contains(raw, "-max 60000") {
		t.Error("the body is not cut at 60,000 characters")
	}
}

func TestMergeWorkflow(t *testing.T) {
	w, raw := loadWorkflow(t, "profiles-merge.yml")
	if len(w.Jobs) != 1 || w.Jobs["merge"] == nil {
		t.Fatalf("jobs: %v", w.Jobs)
	}
	wr, ok := w.On["workflow_run"].(map[string]any)
	if !ok {
		t.Fatalf("on: %v", w.On)
	}
	if !reflectEqual(wr["workflows"], []any{"ci"}) || !reflectEqual(wr["types"], []any{"completed"}) || !reflectEqual(wr["branches"], []any{profilesbot.Branch}) {
		t.Errorf("workflow_run: %v", wr)
	}
	j := w.Jobs["merge"]
	if !usesAppToken(j) {
		t.Error("the merge job does not use the app token")
	}
	// It must not run code of the pull request: it checks out the default
	// branch, with no credentials left behind.
	for _, s := range j.Steps {
		if strings.HasPrefix(s.Uses, "actions/checkout@") {
			if s.With["ref"] != "${{ github.event.repository.default_branch }}" || s.With["persist-credentials"] != false {
				t.Errorf("checkout: %v", s.With)
			}
		}
	}
	// The event JSON reaches the helper through the environment, never
	// interpolated into a script.
	for _, s := range j.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %q interpolates an expression into a script: %s", s.Name, s.Run)
		}
	}
	if !strings.Contains(raw, "profiles-bot merge") {
		t.Error("the merge is not decided by profiles-bot")
	}
}

func TestProfilesWorkflowScriptsDoNotInterpolate(t *testing.T) {
	// Expressions in a run script are a code injection when they carry data
	// someone else wrote (a branch name, a pull request title); the workflow
	// passes everything through env instead. Run URLs and numbers from the
	// workflow context are the allowed exception.
	w, _ := loadWorkflow(t, "profiles.yml")
	for job, j := range w.Jobs {
		for _, s := range j.Steps {
			if strings.Contains(s.Run, "${{") {
				t.Errorf("job %s, step %q interpolates an expression into a script", job, s.Name)
			}
		}
	}
}

func reflectEqual(a any, b []any) bool {
	got, ok := a.([]any)
	return ok && slices.Equal(got, b)
}
