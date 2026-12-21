package profilesbot

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// Branch is the fixed branch of the refresh pull request. It is force-updated
// from main on every run, so at most one pull request is ever open for it.
const Branch = "chore/profiles-refresh"

// Manifest is the file that pins the distro kernel packages.
const Manifest = "internal/harness/distro/kernels.txt"

// Generated files that follow from the profiles, which the tests regenerate
// when a profile changes: the backports list and the profile table.
const (
	BackportsFile = "support/kernel/testdata/backports.txt"
	TableFile     = "docs/profiles.md"
)

// ExceptionsFile explains the differences of the profiles from mainline. The
// refresh only removes from it the exceptions that no profile needs any more;
// a new one needs a person to write its reason.
const ExceptionsFile = "support/kernel/testdata/profile_exceptions.txt"

// The directories of the profile files: the published profiles, and the
// cross-check builds (the same release built by another project) that the
// oracles compare them with.
const (
	ProfilesDir   = "support/kernel/profiles/"
	CrossCheckDir = "support/kernel/testdata/crosscheck/"
)

// Allowed reports whether the refresh may change the file: the manifest, the
// profiles, the cross-check builds, the two files generated from them and the
// exceptions. The paths are relative to the repository root with forward
// slashes.
func Allowed(file string) bool {
	switch file {
	case Manifest, BackportsFile, TableFile, ExceptionsFile:
		return true
	}
	dir, name := path.Split(file)
	return (dir == ProfilesDir || dir == CrossCheckDir) && strings.HasSuffix(name, ".json") && name != ".json"
}

// Disallowed returns the files of a list that the refresh may not change.
func Disallowed(files []string) []string {
	var out []string
	for _, f := range files {
		if !Allowed(f) {
			out = append(out, f)
		}
	}
	return out
}

// An Action is what the pull-request job does.
type Action string

// The actions of DecideRefresh.
const (
	// ActionNone does nothing: no change and no pull request.
	ActionNone Action = "none"

	// ActionClose closes the open pull request: nothing differs from main.
	ActionClose Action = "close"

	// ActionUpsert pushes the branch and creates the pull request, or
	// updates the open one.
	ActionUpsert Action = "upsert"

	// ActionFail stops the job with an error.
	ActionFail Action = "fail"
)

// RefreshInput is what the pull-request job knows.
type RefreshInput struct {
	// Changed lists the files that differ from main after the pipeline ran.
	Changed []string

	// Verified says the verify job succeeded.
	Verified bool

	// OpenPR is the number of the open pull request from [Branch], 0 if
	// there is none.
	OpenPR int
}

// RefreshDecision is the answer of [DecideRefresh].
type RefreshDecision struct {
	Action Action

	// Reason says why, for the job summary.
	Reason string
}

// DecideRefresh decides what the pull-request job does with the result of
// the pipeline. It never commits a file outside the allowed list, and never
// opens a pull request for a run whose checks did not pass.
func DecideRefresh(in RefreshInput) RefreshDecision {
	if !in.Verified {
		return RefreshDecision{ActionFail, "the verify job did not succeed; nothing is pushed"}
	}
	if bad := Disallowed(in.Changed); len(bad) > 0 {
		return RefreshDecision{ActionFail, fmt.Sprintf("the run changed files the refresh may not change: %s", strings.Join(bad, ", "))}
	}
	if len(in.Changed) == 0 {
		if in.OpenPR > 0 {
			return RefreshDecision{ActionClose, fmt.Sprintf("nothing differs from main; closing pull request #%d", in.OpenPR)}
		}
		return RefreshDecision{ActionNone, "nothing differs from main; no pull request"}
	}
	if in.OpenPR > 0 {
		return RefreshDecision{ActionUpsert, fmt.Sprintf("%d file(s) differ; updating pull request #%d", len(in.Changed), in.OpenPR)}
	}
	return RefreshDecision{ActionUpsert, fmt.Sprintf("%d file(s) differ; opening a pull request", len(in.Changed))}
}

// Profiles returns the names of the profiles among the changed files, sorted:
// "support/kernel/profiles/rhel-9.4.json" is "rhel-9.4", and a cross-check build
// "support/kernel/testdata/crosscheck/rhel-9.4-rocky.json" is "rhel-9.4-rocky".
func Profiles(changed []string) []string {
	var out []string
	for _, f := range changed {
		if dir, name := path.Split(f); dir == ProfilesDir || dir == CrossCheckDir {
			out = append(out, strings.TrimSuffix(name, ".json"))
		}
	}
	slices.Sort(out)
	return out
}

// ChangedProfiles returns the profiles of the new manifest whose package
// lines or package index pins differ from the old one, sorted by name. A
// profile the old manifest lacks is changed. With all set it returns every
// profile.
func ChangedProfiles(old, cur *distro.Manifest, all bool) []string {
	var out []string
	for _, name := range cur.Profiles() {
		if all || !slices.Equal(old.Profile(name), cur.Profile(name)) || !slices.Equal(old.PinsOf(name), cur.PinsOf(name)) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
