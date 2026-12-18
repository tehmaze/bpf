package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ErrSystemdRelease is wrapped by the errors for a systemd release that has
// no group table in this package; see [SystemdReleases].
var ErrSystemdRelease = errors.New("seccomp: unknown systemd release")

// ErrSystemdBuild is wrapped by the errors for a build name that is not one of
// [SystemdBuilds] of the release, or that no release has.
var ErrSystemdBuild = errors.New("seccomp: unknown systemd build")

// ErrSystemdGroup is wrapped by the error for a system call group that the
// pinned systemd release does not have.
var ErrSystemdGroup = errors.New("seccomp: unknown systemd group")

// systemdTable is the group table of one pinned release (see zsystemd.go).
type systemdTable struct {
	release int

	// build is the distribution build the table is for, empty for the
	// upstream release (see zsystemd_builds.go).
	build  string
	tag    string
	commit string
	groups []systemdGroup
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
	build  string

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

// sdKey identifies a table: the release and the build, empty for upstream.
type sdKey struct {
	release int
	build   string
}

// sdAllTables is the upstream tables followed by the build tables.
func sdAllTables() []systemdTable {
	return append(slices.Clone(systemdTables), systemdBuildTables...)
}

var sdReleases = sync.OnceValue(func() map[sdKey]*sdRelease {
	all := sdAllTables()
	out := make(map[sdKey]*sdRelease, len(all))

	for _, t := range all {
		r := newSdRelease(t.groups)
		r.number = t.release
		r.build = t.build
		r.behavior = sdBehavior(t.release, t.build)

		out[sdKey{t.release, t.build}] = r
	}

	return out
})

// newSdRelease indexes a group table; the caller sets the release, build and
// behavior.
func newSdRelease(groups []systemdGroup) *sdRelease {
	r := &sdRelease{
		direct: make(map[string][]string, len(groups)),
		flat:   make(map[string][]string, len(groups)),
	}

	for _, g := range groups {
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

	return r
}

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

// sdLookup returns the table of release and build; release 0 means the newest
// release, or, for a build, the newest release that has it.
func sdLookup(release int, build string) (*sdRelease, error) {
	if release == 0 {
		release = systemdTables[len(systemdTables)-1].release

		if build != "" {
			release = 0

			for _, t := range systemdBuildTables {
				if t.build == build {
					release = max(release, t.release)
				}
			}

			if release == 0 {
				return nil, fmt.Errorf("%w: %q (builds: %v)", ErrSystemdBuild, build, sdBuildNames())
			}
		}
	}

	if r, ok := sdReleases()[sdKey{release, build}]; ok {
		return r, nil
	}

	if build != "" && slices.Contains(SystemdReleases(), release) {
		return nil, fmt.Errorf("%w: %q for systemd %d (builds: %v)", ErrSystemdBuild, build, release, SystemdBuilds(release))
	}

	return nil, fmt.Errorf("%w: %d (known: %v)", ErrSystemdRelease, release, SystemdReleases())
}

// sdBuildNames lists the names of all builds, sorted.
func sdBuildNames() []string {
	var out []string

	for _, t := range systemdBuildTables {
		if !slices.Contains(out, t.build) {
			out = append(out, t.build)
		}
	}

	slices.Sort(out)

	return out
}

// SystemdReleases lists the systemd releases that have a group table, oldest
// first: every release from 245 to the newest this package knows. The tables
// come from the sources of the newest patch release of each (see
// testdata/systemd/SOURCES.md), so an option naming another release, such as
// 244, is an error: a group may differ between releases. Every release was
// checked against the filters of a running systemd of that release (see
// testdata/systemd/SOURCES.md). Release 0, in every function that takes one,
// means the newest release. Distribution builds with tables of their own are listed by [SystemdBuilds].
func SystemdReleases() []int {
	out := make([]int, len(systemdTables))
	for i, t := range systemdTables {
		out[i] = t.release
	}

	return out
}

// SystemdBuilds lists the builds that have a group table of their own for a
// systemd release, sorted: a distribution's systemd of that release whose
// groups differ from the upstream release (see [SystemdOptions.Build]). It is
// nil for a release without one, including an unknown release. The tables
// come from the build's own systemd-analyze syscall-filter output.
func SystemdBuilds(release int) []string {
	var out []string

	for _, t := range systemdBuildTables {
		if t.release == release {
			out = append(out, t.build)
		}
	}

	slices.Sort(out)

	return out
}

// SystemdGroups lists the system call groups of a systemd release, such as
// "@system-service", in the order systemd lists them. Release 0 means the
// newest one.
func SystemdGroups(release int) ([]string, error) {
	return systemdBuildGroups(release, "")
}

// systemdBuildGroups is [SystemdGroups] for a build of the release, see
// [SystemdBuilds]; build "" is the upstream release. Release 0 with a build
// means the newest release that has the build. A build the release does not
// have is an error wrapping [ErrSystemdBuild].
func systemdBuildGroups(release int, build string) ([]string, error) {
	r, err := sdLookup(release, build)
	if err != nil {
		return nil, err
	}

	return slices.Clone(r.order), nil
}

// SystemdGroup returns the system call names in group (with its @ prefix)
// of a systemd release, nested groups expanded, sorted, without duplicates.
// It is what `systemd-analyze syscall-filter GROUP` lists, except that
// systemd keeps nested groups as group references. Release 0 means the newest
// one. The names are systemd's: some do not exist on every
// architecture, and a few are unknown to older libseccomp.
func SystemdGroup(release int, group string) ([]string, error) {
	return systemdBuildGroup(release, "", group)
}

// systemdBuildGroup is [SystemdGroup] for a build of the release, see
// [SystemdBuilds].
func systemdBuildGroup(release int, build, group string) ([]string, error) {
	r, err := sdLookup(release, build)
	if err != nil {
		return nil, err
	}

	names, ok := r.flat[group]
	if !ok {
		return nil, fmt.Errorf("%w: %s in systemd %s", ErrSystemdGroup, group, sdName(r))
	}

	return slices.Clone(names), nil
}

// sdName is the release of r with its build, for messages.
func sdName(r *sdRelease) string {
	if r.build == "" {
		return strconv.Itoa(r.number)
	}

	return fmt.Sprintf("%d (%s)", r.number, r.build)
}
