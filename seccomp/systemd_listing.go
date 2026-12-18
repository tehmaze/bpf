package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/seccomp/internal/sdlisting"
)

// ErrSystemdGroups is wrapped by the errors for a group listing that
// [ParseSystemdGroups] cannot use, and by the errors for a [SystemdGroupTable]
// that does not fit the options it is used with.
var ErrSystemdGroups = errors.New("seccomp: unusable systemd group listing")

// SystemdGroupTable is the system call groups of one systemd installation:
// the groups that its `systemd-analyze syscall-filter` lists. The built-in
// tables cover the pinned upstream releases and a few distribution builds
// (see [SystemdReleases] and [SystemdBuilds]); a table read with
// [ParseSystemdGroups] covers any other systemd, including a patch level or a
// distribution that is not pinned, see [SystemdOptions.GroupTable].
//
// A SystemdGroupTable is immutable and safe for concurrent use. A nil table
// has no groups.
type SystemdGroupTable struct {
	rel *sdRelease
}

// ParseSystemdGroups reads the output of `systemd-analyze syscall-filter`
// without arguments. Each group is a line that starts with @ and is followed
// by indented lines: a # comment with the help text, and the members, system
// call names or the names of nested groups. Blank lines, comment lines,
// terminal colour sequences and the trailer that lists the calls no group has
// are ignored.
//
// It fails with an error wrapping [ErrSystemdGroups] when it finds no
// groups, no @default (every systemd has it, and every allow list starts with
// it), a group twice, a nested group that the listing does not define, or
// groups that contain each other.
//
// The listing says which groups the systemd that produced it has. Take it from
// the host that will read the drop-in, as the groups of a distribution
// differ from upstream and between patch levels.
func ParseSystemdGroups(listing []byte) (*SystemdGroupTable, error) {
	groups, err := sdlisting.Parse(listing)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSystemdGroups, err)
	}

	table := make([]systemdGroup, len(groups))
	direct := make(map[string][]string, len(groups))

	for i, g := range groups {
		if _, dup := direct[g.Name]; dup {
			return nil, fmt.Errorf("%w: %s is listed twice", ErrSystemdGroups, g.Name)
		}

		direct[g.Name] = g.Members
		table[i] = systemdGroup{name: g.Name, members: strings.Join(g.Members, " ")}
	}

	if _, ok := direct["@default"]; !ok {
		return nil, fmt.Errorf("%w: no @default group", ErrSystemdGroups)
	}

	for _, g := range groups {
		for _, m := range g.Members {
			if _, ok := direct[m]; strings.HasPrefix(m, "@") && !ok {
				return nil, fmt.Errorf("%w: %s refers to %s, which the listing does not define", ErrSystemdGroups, g.Name, m)
			}
		}
	}

	if cycle := sdGroupCycle(groups, direct); cycle != "" {
		return nil, fmt.Errorf("%w: groups contain each other: %s", ErrSystemdGroups, cycle)
	}

	return &SystemdGroupTable{rel: newSdRelease(table)}, nil
}

// sdGroupCycle returns a path through groups that contain each other, such as
// "@a -> @b -> @a", or "" if there is none.
func sdGroupCycle(groups []sdlisting.Group, direct map[string][]string) string {
	const (
		visiting = 1
		done     = 2
	)

	state := make(map[string]int, len(groups))

	var path []string

	var visit func(name string) string

	visit = func(name string) string {
		switch state[name] {
		case visiting:
			i := slices.Index(path, name)

			return strings.Join(append(slices.Clone(path[i:]), name), " -> ")
		case done:
			return ""
		}

		state[name] = visiting
		path = append(path, name)

		for _, m := range direct[name] {
			if !strings.HasPrefix(m, "@") {
				continue
			}

			if c := visit(m); c != "" {
				return c
			}
		}

		path = path[:len(path)-1]
		state[name] = done

		return ""
	}

	for _, g := range groups {
		if c := visit(g.Name); c != "" {
			return c
		}
	}

	return ""
}

// Groups lists the group names of the table, such as "@system-service", in
// the order of the listing; see [SystemdGroups].
func (t *SystemdGroupTable) Groups() []string {
	if t == nil {
		return nil
	}

	return slices.Clone(t.rel.order)
}

// Group returns the system call names in group (with its @ prefix), nested
// groups expanded, sorted, without duplicates; see [SystemdGroup]. A group
// the table does not have is an error wrapping [ErrSystemdGroup].
func (t *SystemdGroupTable) Group(name string) ([]string, error) {
	if t != nil {
		if names, ok := t.rel.flat[name]; ok {
			return slices.Clone(names), nil
		}
	}

	return nil, fmt.Errorf("%w: %s in the supplied listing", ErrSystemdGroup, name)
}

// sdResolve returns the group table that opts selects, with the behavior of
// opts.Release: the built-in table of the release and build, or, when
// opts.GroupTable is set, that table in place of the group tables of the release.
func sdResolve(opts SystemdOptions) (*sdRelease, error) {
	if opts.GroupTable == nil {
		return sdLookup(opts.Release, opts.Build)
	}

	if opts.Build != "" {
		return nil, fmt.Errorf("%w: GroupTable and Build (%q) are both set; use one", ErrSystemdGroups, opts.Build)
	}

	base, err := sdLookup(opts.Release, "")
	if err != nil {
		return nil, err
	}

	r := *opts.GroupTable.rel // shares the immutable maps
	r.number = base.number
	r.behavior = base.behavior

	// The rules of the release need these groups; changing the rules
	// because the listing lacks one would silently change what a filter
	// does.
	for _, g := range slices.Concat(r.behavior.DefaultGroups, []string{r.behavior.KnownGroup}) {
		if _, ok := r.direct[g]; g != "" && !ok {
			return nil, fmt.Errorf("%w: systemd %d needs %s, which the listing does not define", ErrSystemdGroups, r.number, g)
		}
	}

	return &r, nil
}
