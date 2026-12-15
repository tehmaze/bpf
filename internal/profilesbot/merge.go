package profilesbot

import (
	"context"
	"fmt"
	"strings"
)

// CIOKCheck is the name of the check run that stands for the whole of ci.yml.
const CIOKCheck = "ci-ok"

// Run is the part of a workflow_run event the decision reads.
type Run struct {
	// Conclusion is the conclusion of the finished run.
	Conclusion string

	// HeadBranch is the branch the run was for.
	HeadBranch string

	// HeadSHA is the commit the run tested.
	HeadSHA string

	// HeadRepo is the repository the run's branch lives in, "owner/name".
	HeadRepo string

	// Event is the event that started the run: "pull_request".
	Event string
}

// Pull is an open pull request, as far as the decision looks at it.
type Pull struct {
	Number int

	// Title is the title of the pull request.
	Title string

	// Author is the login of the user that opened it. For a GitHub App it
	// is "<slug>[bot]".
	Author string

	// HeadSHA is the tip of the branch now.
	HeadSHA string

	// HeadRepo is where the branch lives, "owner/name".
	HeadRepo string

	// HeadRef is the branch name; Base is the branch it merges into.
	HeadRef, Base string

	// Draft says the pull request is a draft.
	Draft bool

	// Files are the paths the pull request changes.
	Files []string
}

// MergeInput is everything the merge decision knows.
type MergeInput struct {
	// App is the login of the bot user of the GitHub App, "<slug>[bot]".
	App string

	// Repo is the repository, "owner/name", and Default its default branch.
	Repo, Default string

	// Run is the CI run that just completed.
	Run Run

	// Pulls are the open pull requests whose head branch is [Branch].
	Pulls []Pull

	// CIOK is the conclusion of the ci-ok check run on Run.HeadSHA, ""
	// when there is none.
	CIOK string
}

// MergeDecision is the answer of [DecideMerge].
type MergeDecision struct {
	// Merge says the pull request may be merged.
	Merge bool

	// Pull is the pull request the answer is about, 0 when none was found.
	Pull int

	// Reason says why, in a sentence for the job summary. A decision that
	// does not merge leaves the pull request for a person.
	Reason string
}

// DecideMerge says whether the refresh pull request may be merged. It is the
// guard of profiles-merge.yml: every one of these must hold.
//
//   - the CI run succeeded, for the refresh branch of this repository;
//   - exactly one open pull request comes from the branch, into the default
//     branch, from this repository, not a draft, and opened by the app's bot
//     user (a pull request of anyone else is ignored);
//   - the pull request's head is the commit CI tested: nothing was pushed
//     since;
//   - the ci-ok check run of that commit succeeded;
//   - the pull request changes only files [Allowed] lists.
func DecideMerge(in MergeInput) MergeDecision {
	no := func(pull int, format string, args ...any) MergeDecision {
		return MergeDecision{Pull: pull, Reason: fmt.Sprintf(format, args...)}
	}
	r := in.Run
	if why := runRejected(in); why != "" {
		return no(0, "%s", why)
	}
	var mine []Pull
	for _, p := range in.Pulls {
		if p.HeadRef == Branch && p.HeadRepo == in.Repo {
			mine = append(mine, p)
		}
	}
	switch len(mine) {
	case 0:
		return no(0, "no open pull request from %s in %s", Branch, in.Repo)
	case 1:
	default:
		return no(0, "%d open pull requests from %s; a person must look at them", len(mine), Branch)
	}
	p := mine[0]
	switch {
	case p.Author != in.App:
		return no(p.Number, "pull request #%d was opened by %q, not by the app %q; it is not the bot's", p.Number, p.Author, in.App)
	case p.Base != in.Default:
		return no(p.Number, "pull request #%d merges into %q, not %q", p.Number, p.Base, in.Default)
	case p.Draft:
		return no(p.Number, "pull request #%d is a draft", p.Number)
	case p.HeadSHA != r.HeadSHA:
		return no(p.Number, "pull request #%d is at %.12s, CI tested %.12s: a newer push is waiting for its own run", p.Number, p.HeadSHA, r.HeadSHA)
	case in.CIOK != "success":
		if in.CIOK == "" {
			return no(p.Number, "no %s check run on %.12s", CIOKCheck, r.HeadSHA)
		}
		return no(p.Number, "the %s check of %.12s is %q, not success", CIOKCheck, r.HeadSHA, in.CIOK)
	}
	if bad := Disallowed(p.Files); len(bad) > 0 {
		return no(p.Number, "pull request #%d changes files the bot may not change: %s", p.Number, strings.Join(bad, ", "))
	}
	if len(p.Files) == 0 {
		return no(p.Number, "pull request #%d changes no files", p.Number)
	}
	return MergeDecision{Merge: true, Pull: p.Number, Reason: fmt.Sprintf("pull request #%d is the app's, CI is green at %.12s and it changes only profile files", p.Number, p.HeadSHA)}
}

// runRejected says why the CI run cannot lead to a merge, "" if it can.
func runRejected(in MergeInput) string {
	r := in.Run
	switch {
	case r.Conclusion != "success":
		return fmt.Sprintf("CI concluded %q, not success", r.Conclusion)
	case r.HeadBranch != Branch:
		return fmt.Sprintf("the CI run is for branch %q, not %s", r.HeadBranch, Branch)
	case r.Event != "pull_request":
		return fmt.Sprintf("the CI run was started by a %q event, not a pull request", r.Event)
	case r.HeadRepo != in.Repo:
		return fmt.Sprintf("the CI run is for a branch of %q, not of %s", r.HeadRepo, in.Repo)
	}
	return ""
}

// Client is what the merge job needs from GitHub. The command implements it
// with the gh CLI.
type Client interface {
	// OpenPulls lists the open pull requests of the repository whose head
	// branch is branch, with the files each changes.
	OpenPulls(ctx context.Context, repo, branch string) ([]Pull, error)

	// CheckRun returns the conclusion of the named check run of a commit,
	// "" when there is none, or while it has not completed.
	CheckRun(ctx context.Context, repo, sha, name string) (string, error)

	// Merge squash-merges a pull request, but only if its head is still
	// sha, and deletes its branch.
	Merge(ctx context.Context, repo string, pull int, sha string) error
}

// Merge gathers the facts for a finished CI run, decides and, when the
// decision allows it, merges. It returns the decision either way; an error
// means GitHub could not be asked or the merge was refused.
func Merge(ctx context.Context, c Client, in MergeInput) (MergeDecision, error) {
	// A run that cannot lead to a merge needs no API calls.
	if why := runRejected(in); why != "" {
		return MergeDecision{Reason: why}, nil
	}
	pulls, err := c.OpenPulls(ctx, in.Repo, Branch)
	if err != nil {
		return MergeDecision{}, fmt.Errorf("list pull requests: %w", err)
	}
	in.Pulls = pulls
	in.CIOK, err = c.CheckRun(ctx, in.Repo, in.Run.HeadSHA, CIOKCheck)
	if err != nil {
		return MergeDecision{}, fmt.Errorf("read the %s check: %w", CIOKCheck, err)
	}
	d := DecideMerge(in)
	if !d.Merge {
		return d, nil
	}
	if err := c.Merge(ctx, in.Repo, d.Pull, in.Run.HeadSHA); err != nil {
		return d, fmt.Errorf("merge pull request #%d: %w", d.Pull, err)
	}
	return d, nil
}
