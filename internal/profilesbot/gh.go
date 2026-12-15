package profilesbot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// GH is a [Client] that talks to GitHub through the gh CLI. The CLI takes its
// token from GH_TOKEN; the merge job gives it the token of the GitHub App.
type GH struct {
	// Run runs "gh" with the arguments and returns its standard output. The
	// zero value runs the gh in PATH.
	Run func(ctx context.Context, args ...string) ([]byte, error)
}

func (g GH) run(ctx context.Context, args ...string) ([]byte, error) {
	if g.Run != nil {
		return g.Run(ctx, args...)
	}
	cmd := exec.CommandContext(ctx, "gh", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// restPull is the part of a pull request of the REST API that is read.
type restPull struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	Draft  bool   `json:"draft"`
	User   struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// OpenPulls implements [Client].
func (g GH) OpenPulls(ctx context.Context, repo, branch string) ([]Pull, error) {
	owner, _, _ := strings.Cut(repo, "/")
	raw, err := g.run(ctx, "api", "-X", "GET", "repos/"+repo+"/pulls",
		"-f", "state=open", "-f", "head="+owner+":"+branch, "-f", "per_page=100")
	if err != nil {
		return nil, err
	}
	var rest []restPull
	if err := json.Unmarshal(raw, &rest); err != nil {
		return nil, fmt.Errorf("pull requests: %w", err)
	}
	var out []Pull
	for _, r := range rest {
		p := Pull{
			Number:  r.Number,
			Title:   r.Title,
			Author:  r.User.Login,
			HeadSHA: r.Head.SHA,
			HeadRef: r.Head.Ref,
			Base:    r.Base.Ref,
			Draft:   r.Draft,
		}
		if r.Head.Repo != nil {
			p.HeadRepo = r.Head.Repo.FullName
		}
		files, err := g.run(ctx, "api", "--paginate", fmt.Sprintf("repos/%s/pulls/%d/files", repo, r.Number), "--jq", ".[].filename")
		if err != nil {
			return nil, err
		}
		for f := range strings.SplitSeq(string(files), "\n") {
			if f = strings.TrimSpace(f); f != "" {
				p.Files = append(p.Files, f)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ActionsApp is the slug of the GitHub App behind the checks of workflows.
// CheckRun ignores a check run of that name from anyone else.
const ActionsApp = "github-actions"

// CheckRun implements [Client]: the newest completed check run of that name
// that GitHub Actions made.
func (g GH) CheckRun(ctx context.Context, repo, sha, name string) (string, error) {
	raw, err := g.run(ctx, "api", "-X", "GET", fmt.Sprintf("repos/%s/commits/%s/check-runs", repo, sha),
		"-f", "check_name="+name, "-f", "per_page=100")
	if err != nil {
		return "", err
	}
	var resp struct {
		CheckRuns []struct {
			Name       string `json:"name"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			App        struct {
				Slug string `json:"slug"`
			} `json:"app"`
		} `json:"check_runs"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("check runs: %w", err)
	}
	// The newest comes first.
	for _, c := range resp.CheckRuns {
		if c.Name == name && c.App.Slug == ActionsApp {
			if c.Status != "completed" {
				return "", nil
			}
			return c.Conclusion, nil
		}
	}
	return "", nil
}

// Merge implements [Client]. The sha parameter makes GitHub refuse the merge
// when the branch moved after CI ran.
func (g GH) Merge(ctx context.Context, repo string, pull int, sha string) error {
	raw, err := g.run(ctx, "api", fmt.Sprintf("repos/%s/pulls/%d", repo, pull))
	if err != nil {
		return err
	}
	var rp restPull
	if err := json.Unmarshal(raw, &rp); err != nil {
		return fmt.Errorf("pull request: %w", err)
	}
	if _, err := g.run(ctx, "api", "-X", "PUT", fmt.Sprintf("repos/%s/pulls/%d/merge", repo, pull),
		"-f", "merge_method=squash", "-f", "sha="+sha,
		"-f", fmt.Sprintf("commit_title=%s (#%d)", rp.Title, pull), "-f", "commit_message="); err != nil {
		return err
	}
	_, err = g.run(ctx, "api", "-X", "DELETE", fmt.Sprintf("repos/%s/git/refs/heads/%s", repo, rp.Head.Ref))
	return err
}
