// Package sdlisting reads the output of `systemd-analyze syscall-filter`.
//
// The command prints each system call group on a line of its own, followed by
// indented lines: a comment with the help text of the group, and its members,
// one per line, that are system call names or the names of nested groups.
// After the groups come comment lines that list the system calls no group
// has. The parser keeps the groups and their direct members and ignores
// everything else; it is shared by package seccomp, which reads the listing of
// a host, and the generator of its built-in tables.
package sdlisting

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Group is one group of a listing.
type Group struct {
	// Name is the group name with its @ prefix.
	Name string

	// Members are the system call names and the names of nested groups
	// (with their @ prefix) in listing order.
	Members []string
}

var (
	ansi        = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	groupHeader = regexp.MustCompile(`^@[A-Za-z0-9_.-]+$`)
	memberName  = regexp.MustCompile(`^@?[A-Za-z0-9_.-]+$`)
)

// Parse reads a listing. It fails on a line it does not understand and when
// it finds no group; it does not check that the nested groups exist.
func Parse(text []byte) ([]Group, error) {
	var groups []Group

	for n, l := range strings.Split(ansi.ReplaceAllString(string(text), ""), "\n") {
		l = strings.TrimRight(l, " \t\r")
		body := strings.TrimLeft(l, " \t")

		switch {
		case body == "":
		case body[0] == '#':
			// The trailer that lists the calls that no group has is made
			// of comment lines; stop at its heading to be safe.
			if h := strings.TrimSpace(body[1:]); strings.HasPrefix(h, "Unlisted System Calls") || strings.HasPrefix(h, "Ungrouped System Calls") {
				return finish(groups)
			}
		case l == body && groupHeader.MatchString(l):
			groups = append(groups, Group{Name: l})
		case l != body && memberName.MatchString(body):
			if len(groups) == 0 {
				return nil, fmt.Errorf("line %d: member %q before a group", n+1, body)
			}

			g := &groups[len(groups)-1]
			g.Members = append(g.Members, body)
		default:
			return nil, fmt.Errorf("line %d: unexpected %q", n+1, l)
		}
	}

	return finish(groups)
}

func finish(groups []Group) ([]Group, error) {
	if len(groups) == 0 {
		return nil, errors.New("no groups found")
	}

	return groups, nil
}
