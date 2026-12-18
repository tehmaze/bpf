package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// ErrSystemdRelease is wrapped by the errors for a systemd release that has
// no group table in this package; see [SystemdReleases].
var ErrSystemdRelease = errors.New("seccomp: unknown systemd release")

// ErrSystemdGroup is wrapped by the error for a system call group that the
// pinned systemd release does not have.
var ErrSystemdGroup = errors.New("seccomp: unknown systemd group")

// systemdTable is the group table of one pinned release (see zsystemd.go).
type systemdTable struct {
	release int
	tag     string
	commit  string
	groups  []systemdGroup
}

// systemdGroup is one syscall_filter_sets entry: members are system call
// names and the names of other groups, separated by spaces.
type systemdGroup struct {
	name    string
	members string
}

// sdRelease is a group table ready for use.
type sdRelease struct {
	number int

	// behavior is what the release does beyond its group table.
	behavior SystemdBehavior

	// order is the group names as the table lists them.
	order []string

	// direct is the members of each group, nested group names included.
	direct map[string][]string

	// flat is the system call names of each group with every nested group
	// expanded, sorted and without duplicates.
	flat map[string][]string

	// known is the system call names that @known lists itself, without its
	// nested groups (nil before v249, which has no such group).
	known map[string]bool
}

var sdReleases = sync.OnceValue(func() map[int]*sdRelease {
	out := make(map[int]*sdRelease, len(systemdTables))

	for _, t := range systemdTables {
		r := &sdRelease{
			number:   t.release,
			behavior: sdBehavior(t.release),
			direct:   make(map[string][]string, len(t.groups)),
			flat:     make(map[string][]string, len(t.groups)),
		}

		for _, g := range t.groups {
			r.order = append(r.order, g.name)
			r.direct[g.name] = strings.Fields(g.members)
		}

		for _, name := range r.order {
			seen := map[string]bool{}
			r.expand(name, seen, map[string]bool{})

			names := make([]string, 0, len(seen))
			for n := range seen {
				names = append(names, n)
			}

			slices.Sort(names)
			r.flat[name] = names
		}

		// systemd resolves the names of @known one by one and skips the
		// nested groups (@obsolete), so a call that only @obsolete lists is
		// not known to the ENOSYS rule of an allow list (see sdModel.policy).
		if k, ok := r.direct["@known"]; ok {
			r.known = make(map[string]bool, len(k))
			for _, n := range k {
				if !strings.HasPrefix(n, "@") {
					r.known[n] = true
				}
			}
		}

		out[t.release] = r
	}

	return out
})

// expand adds the system calls of group name to seen; active guards against
// a group that contains itself.
func (r *sdRelease) expand(name string, seen, active map[string]bool) {
	if active[name] {
		return
	}

	active[name] = true
	defer delete(active, name)

	for _, m := range r.direct[name] {
		if strings.HasPrefix(m, "@") {
			r.expand(m, seen, active)
		} else {
			seen[m] = true
		}
	}
}

// sdLookup returns the table of release; 0 means the newest.
func sdLookup(release int) (*sdRelease, error) {
	if release == 0 {
		release = systemdTables[len(systemdTables)-1].release
	}

	if r, ok := sdReleases()[release]; ok {
		return r, nil
	}

	return nil, fmt.Errorf("%w: %d (pinned: %v)", ErrSystemdRelease, release, SystemdReleases())
}

// SystemdReleases lists the systemd releases that have a group table, oldest
// first. The tables come from the sources of exactly those releases (see
// testdata/systemd/SOURCES.md), so an option naming another release, such as
// 253, is an error: a group may differ between releases.
func SystemdReleases() []int {
	out := make([]int, len(systemdTables))
	for i, t := range systemdTables {
		out[i] = t.release
	}

	return out
}

// SystemdGroups lists the system call groups of a systemd release, such as
// "@system-service", in the order systemd lists them. Release 0 means the
// newest pinned one.
func SystemdGroups(release int) ([]string, error) {
	r, err := sdLookup(release)
	if err != nil {
		return nil, err
	}

	return slices.Clone(r.order), nil
}

// SystemdGroup returns the system call names in group (with its @ prefix)
// of a systemd release, nested groups expanded, sorted, without duplicates.
// It is what `systemd-analyze syscall-filter GROUP` lists, except that
// systemd keeps nested groups as group references. Release 0 means the newest
// pinned one. The names are systemd's: some do not exist on every
// architecture, and a few are unknown to older libseccomp.
func SystemdGroup(release int, group string) ([]string, error) {
	r, err := sdLookup(release)
	if err != nil {
		return nil, err
	}

	names, ok := r.flat[group]
	if !ok {
		return nil, fmt.Errorf("%w: %s in systemd %d", ErrSystemdGroup, group, r.number)
	}

	return slices.Clone(names), nil
}
