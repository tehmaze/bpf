package seccomp

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tehmaze/bpf"
)

// SystemdOptions tunes ParseSystemd, MarshalSystemd and the
// SystemdDirectives conversions.
type SystemdOptions struct {
	// Release is the systemd release whose semantics and group tables
	// apply, one of [SystemdReleases]. 0 means the newest release.
	// Releases differ: SystemCallLog=
	// appears in v247, the :kill suffix in v248, and from v255 an allow list
	// fails system calls systemd does not know with ENOSYS whatever the
	// configured error. A release without a table is an error rather than
	// a guess.
	Release int

	// Build selects a distribution's build of Release whose group tables
	// differ from the upstream stable release: "el9" (RHEL 9 and clones,
	// systemd 252) or "el10" (RHEL 10 and clones, systemd 257). The empty
	// string is the upstream release. With Release 0 and a Build, the
	// release is the newest that has the build. A build the release does not
	// have is an error wrapping [ErrSystemdBuild]; see [SystemdBuilds].
	Build string

	// GroupTable replaces the group tables of the release with the groups of an
	// installed systemd, read from its `systemd-analyze syscall-filter` with
	// [ParseSystemdGroups]: it decides what an @group means in ParseSystemd
	// and what MarshalSystemd may compress into one. Release still selects
	// the rules (directives, error words, how an allow list treats calls
	// systemd does not know), so set it to the major version of that systemd,
	// or leave it 0 for the newest. Take the listing from the host that will
	// read the drop-in, as the groups differ between distributions and patch
	// levels. A release whose rules need a group that the listing lacks, such
	// as @known from v255, is an error wrapping [ErrSystemdGroups]; so is
	// setting Build as well.
	GroupTable *SystemdGroupTable

	// Native is the architecture of the machine the unit runs on. It
	// decides which architectures systemd installs a filter for (x86_64:
	// x86, x32 and x86_64; aarch64: arm and aarch64) and what
	// SystemCallArchitectures=native means. The zero value is [ArchX86_64],
	// so results do not depend on the machine of the caller.
	Native Arch

	// Kernel limits the system calls systemd's libseccomp knows to those
	// that exist in this Linux release (see [Arch.SyscallsAt]). systemd
	// ignores names its libseccomp lacks, which leaves such a call
	// unfiltered (or, in an allow list from v255, failing with ENOSYS). Set
	// it to the kernel the distro's libseccomp was built for when that is
	// older than the tables of this package (Linux v6.12). The zero value
	// means every call.
	Kernel bpf.KernelVersion

	// Strict makes ParseSystemd and the conversions fail on anything
	// systemd would only warn about and skip: an unknown group, system call
	// or architecture, a bad errno, an errno on an allow-listed call
	// (before v255 these were ignored too) and a directive the release does
	// not have. Without it such input is skipped as systemd skips it, and
	// reported to Warn.
	Strict bool

	// Warn receives what systemd would warn about, with the line number
	// (0 when the directives did not come from text).
	Warn func(line int, msg string)

	// Lossy lets MarshalSystemd write a drop-in for a policy systemd cannot
	// express, when the drop-in never allows more than the policy does:
	// conditions are dropped from allow rules and applied unconditionally
	// to deny rules, kill-thread, trap and a bad-architecture action other
	// than kill become kill-process or an errno, trace and notify become an
	// errno, and a rule limited to some architectures that systemd would
	// apply to all becomes a deny on all. Anything that would allow more
	// still fails with [ErrNotRepresentable].
	Lossy bool

	// Groups makes MarshalSystemd compress system call lists into the
	// @groups of the release (or of GroupTable), using every group whose calls the policy
	// treats alike. Without it only names are written, so the meaning of
	// the drop-in does not depend on the systemd that reads it.
	Groups bool

	// NoReset leaves out the empty assignments that MarshalSystemd writes
	// first, which reset what the vendor unit configured. Leave them in
	// unless the drop-in is meant to add to a unit.
	NoReset bool

	// Comment is written as comment lines at the top of a drop-in.
	Comment string
}

// SystemdAssignment is one Key=Value line: the text right of the equals
// sign and the line it came from.
type SystemdAssignment struct {
	// Line is the line number in the source text, 1 based; 0 when the
	// assignment was not parsed from text.
	Line int

	// Value is the text right of the equals sign.
	Value string
}

// SystemdDirectives holds the four seccomp directives of a unit as they were
// assigned, in order. systemd folds them one by one, and an empty
// assignment resets a directive, so the order is part of the meaning.
// [SystemdDirectives.Policy] applies the exact rules of the chosen release;
// [Policy.SystemdDirectives] goes the other way.
type SystemdDirectives struct {
	// Filter holds the SystemCallFilter= assignments.
	Filter []SystemdAssignment

	// ErrorNumber holds the SystemCallErrorNumber= assignments.
	ErrorNumber []SystemdAssignment

	// Architectures holds the SystemCallArchitectures= assignments.
	Architectures []SystemdAssignment

	// Log holds the SystemCallLog= assignments.
	Log []SystemdAssignment
}

// systemdSections are the unit sections that carry execution settings and
// that ParseSystemdDirectives reads.
var systemdSections = map[string]bool{"Service": true, "Socket": true, "Mount": true, "Swap": true}

// ParseSystemdDirectives reads the seccomp directives from the text of a
// unit file or drop-in. Only the [Service], [Socket], [Mount] and [Swap]
// sections count; text before the first section header is taken as part of
// one, so a bare list of directives works. Comment lines, a trailing
// backslash and the other directives of the unit are handled as systemd does:
// comments are skipped, a backslash joins the next line, and other keys are
// ignored.
func ParseSystemdDirectives(data []byte) (*SystemdDirectives, error) {
	d := &SystemdDirectives{}
	inSection := true

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := strings.TrimSpace(lines[i])

		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}

		// A trailing backslash joins the next line, after a space.
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i])
		}

		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("systemd: line %d: bad section header %q", start, line)
			}

			inSection = systemdSections[line[1:len(line)-1]]

			continue
		}

		if !inSection {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		a := SystemdAssignment{Line: start, Value: strings.TrimSpace(value)}

		switch strings.TrimSpace(key) {
		case "SystemCallFilter":
			d.Filter = append(d.Filter, a)
		case "SystemCallErrorNumber":
			d.ErrorNumber = append(d.ErrorNumber, a)
		case "SystemCallArchitectures":
			d.Architectures = append(d.Architectures, a)
		case "SystemCallLog":
			d.Log = append(d.Log, a)
		}
	}

	return d, nil
}

// ParseSystemd parses the seccomp directives of a unit or drop-in
// (SystemCallFilter=, SystemCallErrorNumber=, SystemCallArchitectures= and
// SystemCallLog=; see [ParseSystemdDirectives]) into a [Policy] that
// behaves as systemd's filters do: the policy evaluates, compiles and
// decompiles like the filters the release installs, which the oracle goldens
// in testdata/systemd show for every release.
//
// The semantics modelled, release by release, are on
// [SystemdDirectives.Policy].
func ParseSystemd(data []byte, opts SystemdOptions) (*Policy, error) {
	d, err := ParseSystemdDirectives(data)
	if err != nil {
		return nil, err
	}

	return d.Policy(opts)
}

// MarshalSystemd renders p as a drop-in: a [Service] section with the
// seccomp directives that make systemd install a filter that behaves as p.
// It fails with an error wrapping [ErrNotRepresentable] for what systemd
// cannot say (argument conditions, trap, trace and notify, a rule for some
// architectures only, and so on, see [Policy.SystemdDirectives]) unless
// opts.Lossy allows a drop-in that is never more permissive.
func (p *Policy) MarshalSystemd(opts SystemdOptions) ([]byte, error) {
	d, err := p.SystemdDirectives(opts)
	if err != nil {
		return nil, err
	}

	return d.Marshal(opts), nil
}

// Marshal renders d as a drop-in with a [Service] section, one line per
// assignment, in order (an assignment with an empty value is the reset that
// [Policy.SystemdDirectives] puts first unless opts.NoReset is set). Only
// opts.Comment is used.
func (d *SystemdDirectives) Marshal(opts SystemdOptions) []byte {
	var sb strings.Builder

	for _, l := range strings.Split(strings.TrimSpace(opts.Comment), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			sb.WriteString("# " + l + "\n")
		}
	}

	sb.WriteString("[Service]\n")

	write := func(key string, as []SystemdAssignment) {
		for _, a := range as {
			sb.WriteString(key + "=" + a.Value + "\n")
		}
	}

	write("SystemCallArchitectures", d.Architectures)
	write("SystemCallFilter", d.Filter)
	write("SystemCallErrorNumber", d.ErrorNumber)
	write("SystemCallLog", d.Log)

	return []byte(sb.String())
}

// sdWarner reports what systemd would warn about and, in strict mode,
// remembers the first such problem.
type sdWarner struct {
	opts SystemdOptions
	err  error
}

func (w *sdWarner) warnf(line int, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)

	if w.opts.Warn != nil {
		w.opts.Warn(line, msg)
	}

	if w.opts.Strict && w.err == nil {
		if line > 0 {
			w.err = fmt.Errorf("systemd: line %d: %s", line, msg)
		} else {
			w.err = fmt.Errorf("systemd: %s", msg)
		}
	}
}

// errSystemdNative is returned for a Native architecture without a systemd
// filter model.
var errSystemdNative = errors.New("seccomp: unsupported native architecture for systemd")

// SystemdDirectives converts p into the directives that make systemd
// install an equivalent filter, see [Policy.MarshalSystemd]. It fails with an
// error wrapping [ErrNotRepresentable] when systemd cannot express p.
func (p *Policy) SystemdDirectives(opts SystemdOptions) (*SystemdDirectives, error) {
	return p.encodeSystemd(opts)
}
