// Package main is the modsize command: it builds the module zip of the repository and checks its size.
//
// The Go module proxy serves a zip of the repository at a tag. Directories
// that hold a go.mod file are left out of that zip, which keeps the test data
// out of the download. modsize builds the same zip and fails when it is larger
// than a limit, so test data that slips back into the root module is noticed.
//
//	go run -C tools ./cmd/modsize [-max MB] [-rev REV | -dir] [-o FILE] [-top N] [REPO]
//
// By default the zip is made from the files of the git revision HEAD,
// exported with git archive, as the proxy makes it from a revision: without
// untracked files. This also works in a git worktree. With -dir it is made
// from the working tree, which also sees uncommitted and untracked files. REPO is the repository root and defaults to the working directory.
// -o keeps the zip. -top lists the largest top-level directories.
package main
