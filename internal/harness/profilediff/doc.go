// Package profilediff turns the differences of two feature sets into text a
// person can read.
//
// A [features.Set] reports a difference per feature key: one for every helper
// of every program type, one for every system call of every architecture. The
// package groups those by feature, so that "helper bpf_loop: absent ->
// present (xdp, sched_cls)" is one line, and renders the groups for the
// pull request of the profile refresh and for the backport tables.
package profilediff
