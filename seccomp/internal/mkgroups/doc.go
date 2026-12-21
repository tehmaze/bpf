// Command mkgroups generates zgroups.go, the built-in system call groups of
// package seccomp, from policy/groups.yaml.
//
// The data file is the single source of the groups: package policy embeds it
// and package seccomp, which must not depend on a YAML parser, gets the
// flattened tables from this generator. A member written @name is expanded
// and a member written !name or !@name removes names, from left to right,
// as the policy language does.
//
// Run it from the seccomp directory with
//
//	go generate ./...
package main
