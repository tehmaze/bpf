// Package rootdir checks the -root flag of the harness commands that write into the root module.
//
// A command that writes tables, profiles or docs of github.com/tehmaze/bpf
// takes the checkout's directory as -root, and refuses to start unless that
// directory's go.mod is the root module. Its other repository paths are
// relative to that directory.
package rootdir
