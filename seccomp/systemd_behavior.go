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
// sources of the pinned patch releases (see [SystemdReleases]; 256 is
// 256.17) and checked against the filters of distro builds, see the model on
// [SystemdDirectives.Policy].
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
// Release 0 means the newest pinned one. A release without a group table
// is an error wrapping [ErrSystemdRelease], as for [SystemdGroups].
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
// rules are written down.
func sdBehavior(release int, build string) SystemdBehavior {
	b := SystemdBehavior{
		Release:       release,
		DefaultGroups: []string{"@default"},
	}

	if release >= 249 {
		b.SystemCallLog = true
		b.KillSuffix = true
		b.KillErrorNumber = true
		b.RISCV64Architecture = true
		b.AllowListErrorWords = true
		b.AllowListSuffixSkipped = true
	}

	if release >= 255 {
		b.UnknownCallsENOSYS = true
		b.KnownGroup = "@known"
	}

	if release >= 256 {
		b.ExemptCalls = []string{"write"}
	}

	return b
}
