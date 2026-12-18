// Package profilesbot holds the decisions of the profile refresh workflows.
//
// The workflows .github/workflows/profiles.yml and profiles-merge.yml keep
// the committed feature profiles current without a person in the loop: a bot
// pushes a branch and opens one pull request, and a second workflow merges it
// when CI is green. What may be pushed, and when a pull request may be merged,
// is decided here, in plain functions that the tests run offline, not in shell
// conditions that only a workflow run could check.
//
// The decision functions are DecideRefresh, for the job that opens the pull
// request, and DecideMerge, for the job that merges it. The Merger gathers the
// facts DecideMerge needs from GitHub through the Client interface and acts on
// the answer; the command profiles-bot (internal/harness/profilesbot/cmd/profiles-bot)
// wires both to the gh CLI.
package profilesbot
