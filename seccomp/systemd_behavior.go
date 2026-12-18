package seccomp

import (
	"slices"
)

// SystemdBehavior describes what a systemd release does with the seccomp
// directives of a unit beyond what the directives say: which directives and
// suffixes it knows, how an allow list treats calls it does not list, and
// which calls it adds or leaves out on its own. [SystemdDirectives.Policy] and
// [Policy.MarshalSystemd] read their release-dependent rules from this value,
// so it is the rule set of this package as data. The facts were read from the
// sources of the newest patch release of each series (see [SystemdReleases];
// 256 is 256.17) and, for every release, checked against the filters
// of distro builds, see the model on [SystemdDirectives.Policy].
//
// The group tables are separate: see [SystemdGroup]. Facts that depend on the
// execution context of the unit, such as the calls a unit with ambient
// capabilities gets, are not modelled and not part of this value.
type SystemdBehavior struct {
	// Release is the systemd release the facts are for.
	Release int

	// SystemCallLog is whether SystemCallLog= exists. A release without it
	// ignores the directive with a warning.
	SystemCallLog bool

	// KillSuffix is whether a word of SystemCallFilter= and
	// SystemCallLog= may end in :kill.
	KillSuffix bool

	// KillErrorNumber is whether SystemCallErrorNumber= accepts kill as a
	// value. Before it, only the empty value selects killing the process.
	KillErrorNumber bool

	// RISCV64Architecture is whether riscv64 is a valid name in
	// SystemCallArchitectures=.
	RISCV64Architecture bool

	// AllowListErrorWords is whether a ~ word with an errno or :kill in an
	// allow list keeps the call and makes it fail with that error. Without
	// it the word removes the call from the list, and an allow list has a
	// single error for every call it does not list.
	AllowListErrorWords bool

	// AllowListSuffixSkipped is whether a plain word with an errno or :kill
	// suffix in an allow list is skipped with a warning. Without it the word
	// is read and the suffix has no effect.
	AllowListSuffixSkipped bool

	// DefaultGroups is the groups an allow list starts with, in front of the
	// words the unit gives (the calls systemd always needs, such as execve
	// and exit). Their calls come from the table of the release, see
	// [SystemdGroup].
	DefaultGroups []string

	// UnknownCallsENOSYS is whether an allow list fails the calls it
	// does not know with ENOSYS and not with the error of the list, so a
	// program can still probe for a call that did not exist when the unit was
	// written. The calls it knows are the ones of KnownGroup that exist on
	// the architecture; every other number gets ENOSYS.
	UnknownCallsENOSYS bool

	// KnownGroup is the group that defines the calls an allow list knows
	// when UnknownCallsENOSYS is set, and empty otherwise. Only the calls the
	// group lists itself count: systemd does not expand the groups nested in
	// it (@obsolete), so the calls that only a nested group has also get
	// ENOSYS.
	KnownGroup string

	// ExemptCalls is the calls systemd leaves out of the filter of
	// SystemCallFilter=: they are allowed whatever the list says (added to an
	// allow list, removed from a deny list), once the list is in use. SystemCallLog=
	// does not exempt them.
	ExemptCalls []string
}

// SystemdBehaviorOf returns the [SystemdBehavior] of a systemd release.
// Release 0 means the newest one. A release without a group table is an error wrapping [ErrSystemdRelease], as for [SystemdGroups].
func SystemdBehaviorOf(release int) (SystemdBehavior, error) {
	return systemdBuildBehaviorOf(release, "")
}

// systemdBuildBehaviorOf is [SystemdBehaviorOf] for a build of the release,
// see [SystemdBuilds]; build "" is the upstream release. Release 0 with a
// build means the newest release that has the build.
func systemdBuildBehaviorOf(release int, build string) (SystemdBehavior, error) {
	r, err := sdLookup(release, build)
	if err != nil {
		return SystemdBehavior{}, err
	}

	b := r.behavior
	b.DefaultGroups = slices.Clone(b.DefaultGroups)
	b.ExemptCalls = slices.Clone(b.ExemptCalls)

	return b, nil
}

// sdBehavior is the one place where the release numbers that change the
// rules are written down. Each threshold is the release that introduced the
// change, read from the sources of the release tags (v247.0, v248.0 and so
// on) and from upstream's NEWS; a change that only a patch release brought is
// said so, because the tables follow the newest patch release (see
// testdata/systemd/SOURCES.md).
func sdBehavior(release int, build string) SystemdBehavior {
	b := SystemdBehavior{
		Release:       release,
		DefaultGroups: []string{"@default"},
	}

	// v247 (NEWS, CHANGES WITH 247): SystemCallLog= is new, and
	// SystemCallErrorNumber= accepts "kill". The riscv64 name of
	// SystemCallArchitectures= comes with the architecture table of
	// seccomp-util.c, which has it from v247 and not in v246.
	if release >= 247 {
		b.SystemCallLog = true
		b.KillErrorNumber = true
		b.RISCV64Architecture = true
	}

	// v248: the :kill suffix (parse_syscall_and_errno moved to
	// seccomp-util.c and reads the "kill" action, absent in v247), the
	// errno and :kill words of an allow list (seccomp_parse_syscall_filter
	// keeps a ~ word with an error) and the warning for a plain word with a
	// suffix in an allow list (config_parse_syscall_filter). All three are
	// in v248 and not in v248-rc1.
	if release >= 248 {
		b.KillSuffix = true
		b.AllowListErrorWords = true
		b.AllowListSuffixSkipped = true
	}

	// v255: the ENOSYS default action for calls outside @known
	// (seccomp_load_syscall_filter_set_raw). The NEWS of v247 announces it
	// together with @known, but the sources of v247 to v254 have no such
	// action and the filters of v249 and v252 do not show it.
	if release >= 255 {
		b.UnknownCallsENOSYS = true
		b.KnownGroup = "@known"
	}

	// v256.2: apply_syscall_filter adds write for the exec_fd and
	// handoff_timestamp_fd of the service manager; v256 and v256.1 do not
	// have it and the pinned patch release of 256 does.
	if release >= 256 {
		b.ExemptCalls = []string{"write"}
	}

	return b
}
