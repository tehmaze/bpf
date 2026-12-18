package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/profilesbot"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, profilesbot.GH{}))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, client profilesbot.Client) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: profiles-bot changed|refresh|merge [flags]")
		return 2
	}
	switch args[0] {
	case "refresh":
		return refresh(args[1:], stdout, stderr)
	case "changed":
		return listChanged(args[1:], stdout, stderr)
	case "merge":
		return merge(ctx, args[1:], stdout, stderr, client)
	}
	_, _ = fmt.Fprintf(stderr, "profiles-bot: unknown command %q\n", args[0])
	return 2
}

func listChanged(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("profiles-bot changed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldFile := fs.String("old", "", "the manifest before the refresh")
	newFile := fs.String("new", "", "the manifest after it")
	all := fs.Bool("all", false, "name every profile, changed or not")
	names := fs.Bool("names", false, "print the names one per line instead of the lines for $GITHUB_OUTPUT")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var ms [2]*distro.Manifest
	for i, f := range []string{*oldFile, *newFile} {
		raw, err := os.ReadFile(f)
		if err == nil {
			ms[i], err = distro.ParseManifest(string(raw))
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "profiles-bot:", err)
			return 2
		}
	}
	changed := profilesbot.ChangedProfiles(ms[0], ms[1], *all)
	if *names {
		for _, n := range changed {
			_, _ = fmt.Fprintln(stdout, n)
		}
		return 0
	}
	if changed == nil {
		changed = []string{}
	}
	list, _ := json.Marshal(changed)
	_, _ = fmt.Fprintf(stdout, "changed=%t\nprofiles=%s\n", len(changed) > 0, list)
	return 0
}

func refresh(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("profiles-bot refresh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	changed := fs.String("changed", "", "file with the changed paths, one per line")
	verified := fs.Bool("verified", false, "the verify job succeeded")
	pr := fs.Int("pr", 0, "number of the open pull request, 0 for none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := os.ReadFile(*changed)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "profiles-bot:", err)
		return 2
	}
	var files []string
	for l := range strings.SplitSeq(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			files = append(files, l)
		}
	}
	d := profilesbot.DecideRefresh(profilesbot.RefreshInput{Changed: files, Verified: *verified, OpenPR: *pr})
	_, _ = fmt.Fprintf(stdout, "action=%s\nreason=%s\nprofiles=%s\n", d.Action, d.Reason, strings.Join(profilesbot.Profiles(files), ","))
	if d.Action == profilesbot.ActionFail {
		_, _ = fmt.Fprintln(stderr, "profiles-bot:", d.Reason)
		return 1
	}
	return 0
}

func merge(ctx context.Context, args []string, stdout, stderr io.Writer, client profilesbot.Client) int {
	fs := flag.NewFlagSet("profiles-bot merge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", "", "repository, owner/name")
	def := fs.String("default", "main", "default branch")
	app := fs.String("app", "", "slug of the GitHub App; its bot user is <slug>[bot]")
	runFile := fs.String("run", "", "file with the workflow_run object of the event")
	summary := fs.String("summary", os.Getenv("GITHUB_STEP_SUMMARY"), "file the reason is appended to")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *repo == "" || *app == "" || *runFile == "" {
		_, _ = fmt.Fprintln(stderr, "profiles-bot merge: -repo, -app and -run are required")
		return 2
	}
	raw, err := os.ReadFile(*runFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "profiles-bot:", err)
		return 2
	}
	run, err := parseRun(raw)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "profiles-bot:", err)
		return 2
	}
	d, err := profilesbot.Merge(ctx, client, profilesbot.MergeInput{
		App:     *app + "[bot]",
		Repo:    *repo,
		Default: *def,
		Run:     run,
	})
	verdict := "left open"
	if d.Merge {
		verdict = "merged"
	}
	text := fmt.Sprintf("### Refresh pull request: %s\n\n%s\n", verdict, d.Reason)
	if err != nil {
		text = fmt.Sprintf("### Refresh pull request: failed\n\n%v\n", err)
	}
	_, _ = io.WriteString(stdout, text)
	if *summary != "" {
		if f, ferr := os.OpenFile(*summary, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); ferr == nil {
			_, _ = io.WriteString(f, text)
			_ = f.Close()
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "profiles-bot:", err)
		return 1
	}
	return 0
}

// parseRun reads the workflow_run object of the event payload.
func parseRun(raw []byte) (profilesbot.Run, error) {
	var in struct {
		Conclusion string `json:"conclusion"`
		HeadBranch string `json:"head_branch"`
		HeadSHA    string `json:"head_sha"`
		Event      string `json:"event"`
		HeadRepo   struct {
			FullName string `json:"full_name"`
		} `json:"head_repository"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return profilesbot.Run{}, fmt.Errorf("workflow_run: %w", err)
	}
	return profilesbot.Run{Conclusion: in.Conclusion, HeadBranch: in.HeadBranch, HeadSHA: in.HeadSHA, HeadRepo: in.HeadRepo.FullName, Event: in.Event}, nil
}
