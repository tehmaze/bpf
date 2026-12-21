package main

import "github.com/tehmaze/bpf/support/tetragon"

// sessions hands out one tetragon.Session per input file: the events of
// a file are one agent run, evaluated in order.
type sessions map[string]*tetragon.Session

// of returns the session of the file ev comes from, creating it on first
// use.
func (s *sessions) of(ev *tetragon.Event) *tetragon.Session {
	if *s == nil {
		*s = sessions{}
	}

	sess := (*s)[ev.Pos.File]
	if sess == nil {
		sess = tetragon.NewSession()
		(*s)[ev.Pos.File] = sess
	}

	return sess
}
