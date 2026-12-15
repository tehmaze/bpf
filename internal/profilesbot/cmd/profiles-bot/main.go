// Command profiles-bot makes the decisions of the profile refresh workflows.
//
// It is run by .github/workflows/profiles.yml and profiles-merge.yml, where
// it replaces shell conditions with code that has tests:
//
//	profiles-bot changed -old kernels.old -new kernels.txt [-all]
//	profiles-bot refresh -changed files.txt -verified true -pr 12
//	profiles-bot merge -repo owner/name -default main -app slug -run run.json
//
// The changed command compares two manifests and prints "changed=true|false"
// and "profiles=[...]", the profiles whose pins differ as a JSON array, the
// matrix of the probe job; with -all it names every profile.
//
// The refresh command reads the list of files the run changed (one path per
// line) and the number of the open pull request, 0 if none, and prints
// "action=none|close|upsert|fail", "reason=..." and "profiles=a,b" lines, for
// $GITHUB_OUTPUT. It exits with status 1 for the action fail.
//
// The merge command reads the workflow_run event (its workflow_run object, as
// JSON), asks GitHub through gh, decides, and merges a pull request that
// passes every guard. It writes the reason to $GITHUB_STEP_SUMMARY and exits
// with status 0 whether or not it merged; a pull request that does not pass
// stays open for a person. The gh CLI reads its token from GH_TOKEN.
package main
