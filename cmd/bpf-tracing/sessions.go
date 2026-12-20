package main

import "github.com/tehmaze/bpf/tracingpolicy"

// sessions hands out one tracingpolicy.Session per input file: the events of
// a file are one agent run, evaluated in order.
type sessions map[string]*tracingpolicy.Session

// of returns the session of the file ev comes from, creating it on first
// use.
func (s *sessions) of(ev *tracingpolicy.Event) *tracingpolicy.Session {
	if *s == nil {
		*s = sessions{}
	}

	sess := (*s)[ev.Pos.File]
	if sess == nil {
		sess = tracingpolicy.NewSession()
		(*s)[ev.Pos.File] = sess
	}

	return sess
}
