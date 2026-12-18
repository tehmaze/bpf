package seccomp

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
)

// Values of the error slot of a system call in systemd's filter map: plain
// (no error given, the call takes the mode's action), kill (the :kill
// suffix) or an errno.
const (
	sdErrPlain = -1
	sdErrKill  = math.MaxInt32
)

// sdArchNames are the names of the architectures systemd accepts, by
// architecture, for the six this package models.
var sdArchNames = map[Arch]string{
	ArchX86_64:  "x86-64",
	ArchX32:     "x32",
	ArchI386:    "x86",
	ArchAARCH64: "arm64",
	ArchARM:     "arm",
	ArchRISCV64: "riscv64",
}

// sdInertArchNames are architecture names systemd accepts that this package
// has no tables for. They count as a listed architecture but never match one
// of the architectures a supported machine runs.
var sdInertArchNames = map[string]bool{
	"loongarch64": true, "mips": true, "mips64": true, "mips64-n32": true, "mips-le": true,
	"mips64-le": true, "mips64-le-n32": true, "parisc": true, "parisc64": true, "ppc": true,
	"ppc64": true, "ppc64-le": true, "s390": true, "s390x": true,
}

// sdLocalArches returns the architectures systemd installs a filter for on a
// machine of the native architecture: the native one and the compatibility
// ABIs the kernel runs next to it.
func sdLocalArches(native Arch) ([]Arch, error) {
	var l []Arch

	switch native {
	case ArchX86_64:
		l = []Arch{ArchI386, ArchX32, ArchX86_64}
	case ArchX32:
		l = []Arch{ArchI386, ArchX86_64, ArchX32}
	case ArchI386:
		l = []Arch{ArchI386}
	case ArchAARCH64:
		l = []Arch{ArchARM, ArchAARCH64}
	case ArchARM:
		l = []Arch{ArchARM}
	case ArchRISCV64:
		l = []Arch{ArchRISCV64}
	default:
		return nil, fmt.Errorf("%w: %v", errSystemdNative, native)
	}

	return l, nil
}

// sdModel is the state systemd builds from the directives of a unit.
type sdModel struct {
	rel *sdRelease
	w   *sdWarner

	// filter is SystemCallFilter= as systemd keeps it: system call name to
	// error slot. filterOn is whether the map exists (an empty assignment
	// removes it), allow whether it is an allow list.
	filter   map[string]int
	filterOn bool
	allow    bool

	// errno is SystemCallErrorNumber=: sdErrKill or an errno.
	errno int

	// archs holds the architecture names assigned.
	archs map[string]bool

	// log is SystemCallLog= in the same form as filter.
	log      map[string]int
	logOn    bool
	logAllow bool
}

// Policy folds the directives the way the chosen systemd release does and
// returns the [Policy] that its filters amount to.
//
// # The model
//
// Each of the four directives is a fold over its assignments in order, and an
// empty assignment resets it. The semantics below were read from the systemd
// sources of every pinned release (src/core/load-fragment.c,
// src/core/execute.c or exec-invoke.c, src/shared/seccomp-util.c) and checked
// against the filters that distro builds of v245 to v259 install, dumped with
// PTRACE_SECCOMP_GET_FILTER (testdata/systemd).
//
// SystemCallFilter=: the first non-empty assignment after a reset decides the
// mode. A plain list is an allow list and starts with the @default group (the
// calls systemd always wants: execve, exit, the clock and sleep calls and so
// on; the table says which per release); a list starting with ~ is a deny
// list. Later assignments change the same set, and a ~ line removes calls
// from an allow list and a plain line removes them from a deny list. A word
// is a call or an @group, optionally followed by :errno (a name or number) or,
// from v249, :kill. The suffix is only for ~ words (an allow-listed call takes
// no errno; from v249 such a word is skipped, in v245 it is read and then has
// no effect). In an allow list a ~ word with an errno or :kill does not remove
// the call but makes it fail with that error (from v249; v245 removes it).
// Names that are unknown, and groups that are, are skipped with a warning.
//
// The action of everything the list names is either the call's own error or
// the one SystemCallErrorNumber= sets, which is kill-process by default
// (empty, or "kill" from v249) and otherwise an errno, never 0. The filter
// installed per architecture allows calls from other architectures.
//
//   - In an allow list the default action is that error. Before v255 it
//     covers every number. From v255 only the calls the @known group lists
//     itself do (not those of its nested @obsolete): the other numbers
//     fail with ENOSYS, so a program can still probe for calls that did not
//     exist when the unit was written.
//   - In a deny list the default is allow and the named calls get the error.
//
// Kill is always kill-process (thread kill is only a fallback for libseccomp
// and kernels that cannot do better).
//
// SystemCallLog= (from v249) works alike with its own set and has no
// @default: a plain list logs only the named calls, a ~ list logs everything
// but them. It is a second filter and the kernel takes the most restrictive
// verdict of all filters, so an errno or kill beats log, and log beats allow.
//
// SystemCallArchitectures=: with at least one valid name systemd installs a
// filter that kills (thread kill) every call from an architecture other than
// the native one and those named (names it knows but this package has no
// tables for count as named). Because that filter is installed first, the
// syscall filters are only installed for the architectures left. Without
// the directive nothing is restricted, and calls from architectures other than
// the ones systemd installs filters for are not filtered at all. The
// returned policy encodes that as [Policy.Arches] and [Policy.BadArchAction].
//
// # Not modelled
//
// The execution context can add calls on its own: @setuid in a unit that
// runs as a user with ambient capabilities (until v257). The model is that of
// a plain service as root. One such addition is modelled because every
// service gets it: from v256 (the pinned 256.17) write is exempted from the
// list, and the oracle goldens show it for v256 to v259 and not for v255.
// Other directives that install filters (RestrictAddressFamilies=,
// MemoryDenyWriteExecute= and so on) are not read. Kill-process needs
// libseccomp 2.4 and a 4.14 kernel; older ones kill the thread.
func (d *SystemdDirectives) Policy(opts SystemdOptions) (*Policy, error) {
	rel, err := sdLookup(opts.Release, opts.Build)
	if err != nil {
		return nil, err
	}

	native := opts.Native
	if native == 0 {
		native = ArchX86_64
	}

	local, err := sdLocalArches(native)
	if err != nil {
		return nil, err
	}

	opts.Release = rel.number
	opts.Build = rel.build
	m := &sdModel{rel: rel, w: &sdWarner{opts: opts}, errno: sdErrKill, archs: map[string]bool{}}

	m.apply(d)

	if m.w.err != nil {
		return nil, m.w.err
	}

	return m.policy(native, local, opts.Kernel), nil
}

// apply folds every directive.
func (m *sdModel) apply(d *SystemdDirectives) {
	for _, a := range d.Architectures {
		m.addArchs(a)
	}

	for _, a := range d.Filter {
		m.addFilter(a)
	}

	for _, a := range d.ErrorNumber {
		m.setErrno(a)
	}

	if !m.rel.behavior.SystemCallLog {
		if len(d.Log) > 0 {
			m.w.warnf(d.Log[0].Line, "SystemCallLog= is not known to systemd %d, ignored", m.rel.number)
		}

		return
	}

	for _, a := range d.Log {
		m.addLog(a)
	}
}

// sdWords splits the right side of an assignment into words.
func sdWords(s string) []string { return strings.Fields(s) }

// addFilter applies one SystemCallFilter= assignment.
func (m *sdModel) addFilter(a SystemdAssignment) {
	if a.Value == "" {
		m.filter, m.filterOn, m.allow = nil, false, false

		return
	}

	rest, invert := strings.CutPrefix(a.Value, "~")

	if !m.filterOn {
		m.filter = map[string]int{}
		m.filterOn = true
		m.allow = !invert

		if m.allow {
			// An allow list starts with the calls systemd always needs.
			for _, g := range m.rel.behavior.DefaultGroups {
				m.parse(m.filter, g, sdErrPlain, false, true, 0, false)
			}
		}
	}

	for _, word := range sdWords(rest) {
		name, errno, ok := m.splitErrno(word, a.Line)
		if !ok {
			continue
		}

		if m.rel.behavior.AllowListSuffixSkipped && !invert && errno != sdErrPlain {
			m.w.warnf(a.Line, "allow-listed system calls cannot take an error number, ignoring %q", word)

			continue
		}

		m.parse(m.filter, name, errno, invert, m.allow, a.Line, true)
	}
}

// splitErrno splits "name:errno" and parses the error.
func (m *sdModel) splitErrno(word string, line int) (string, int, bool) {
	name, suffix, hasErr := strings.Cut(word, ":")
	errno := sdErrPlain

	if hasErr {
		switch n, ok := parseSystemdErrno(suffix); {
		case m.rel.behavior.KillSuffix && suffix == "kill":
			errno = sdErrKill
		case ok:
			errno = n
		default:
			m.w.warnf(line, "failed to parse syscall:errno, ignoring %q", word)

			return "", 0, false
		}
	}

	if name == "" {
		m.w.warnf(line, "failed to parse syscall:errno, ignoring %q", word)

		return "", 0, false
	}

	return name, errno, true
}

// parse puts or removes a call, or the calls of a group, in dst. A call is
// put when the word agrees with the mode (a plain word in an allow list, a ~
// word in a deny list) and removed otherwise; from v249 a ~ word with an
// error in an allow list is put with that error. warn is false inside groups,
// where systemd does not complain about its own tables.
func (m *sdModel) parse(dst map[string]int, name string, errno int, invert, allow bool, line int, warn bool) {
	if strings.HasPrefix(name, "@") {
		members, ok := m.rel.direct[name]
		if !ok {
			if warn {
				m.w.warnf(line, "unknown system call group, ignoring %s", name)
			}

			return
		}

		for _, member := range members {
			m.parse(dst, member, errno, invert, allow, line, false)
		}

		return
	}

	if !sdKnownName(name, m.w.opts.Kernel) {
		if warn {
			m.w.warnf(line, "system call %s is not known, ignoring", name)
		}

		return
	}

	put := !invert == allow || (m.rel.behavior.AllowListErrorWords && invert && allow && errno != sdErrPlain)
	if put {
		dst[name] = errno
	} else {
		delete(dst, name)
	}
}

// sdKnownName reports whether systemd's libseccomp resolves name: whether any
// architecture has it at kernel k.
func sdKnownName(name string, k bpf.KernelVersion) bool {
	return sdOnAny(name, Arches(), k)
}

// sdOnAny reports whether a call exists on one of the architectures at k.
func sdOnAny(name string, arches []Arch, k bpf.KernelVersion) bool {
	for _, a := range arches {
		if since, ok := a.SyscallSince(name); ok && (k.IsZero() || since.Compare(k) <= 0) {
			return true
		}
	}

	return false
}

// setErrno applies one SystemCallErrorNumber= assignment.
func (m *sdModel) setErrno(a SystemdAssignment) {
	if a.Value == "" || (m.rel.behavior.KillErrorNumber && a.Value == "kill") {
		m.errno = sdErrKill

		return
	}

	n, ok := parseSystemdErrno(a.Value)

	switch {
	case !ok:
		m.w.warnf(a.Line, "failed to parse error number, ignoring %q", a.Value)
	case n == 0:
		m.w.warnf(a.Line, "invalid error number, ignoring %q", a.Value)
	default:
		m.errno = n
	}
}

// addArchs applies one SystemCallArchitectures= assignment.
func (m *sdModel) addArchs(a SystemdAssignment) {
	if a.Value == "" {
		m.archs = map[string]bool{}

		return
	}

	for _, word := range sdWords(a.Value) {
		word = strings.Trim(word, `"'`)

		switch {
		case word == "native", sdInertArchNames[word]:
			m.archs[word] = true
		case word == "riscv64" && !m.rel.behavior.RISCV64Architecture:
			m.w.warnf(a.Line, "failed to parse system call architecture %q, ignoring", word)
		default:
			known := false

			for _, n := range sdArchNames {
				known = known || n == word
			}

			if !known {
				m.w.warnf(a.Line, "failed to parse system call architecture %q, ignoring", word)

				continue
			}

			m.archs[word] = true
		}
	}
}

// addLog applies one SystemCallLog= assignment.
func (m *sdModel) addLog(a SystemdAssignment) {
	if a.Value == "" {
		m.log, m.logOn, m.logAllow = nil, false, false

		return
	}

	rest, invert := strings.CutPrefix(a.Value, "~")

	if !m.logOn {
		m.log = map[string]int{}
		m.logOn = true
		m.logAllow = !invert
	}

	for _, word := range sdWords(rest) {
		m.parse(m.log, word, sdErrPlain, invert, m.logAllow, a.Line, true)
	}
}

// sdAction turns the error slot of a listed call into an action; plain slots
// take plain.
func sdAction(errno int, plain Action) Action {
	switch {
	case errno == sdErrKill:
		return ActKillProcess
	case errno >= 0:
		return ActErrno(uint16(errno)) //nolint:gosec // at most errnoMax
	}

	return plain
}

// mostRestrictive returns the more restrictive of two actions as the kernel
// ranks the verdicts of stacked filters.
func mostRestrictive(a, b Action) Action {
	if moreRestrictive(a, b) <= 0 {
		return a
	}

	return b
}

// policy builds the policy the model amounts to.
func (m *sdModel) policy(native Arch, local []Arch, k bpf.KernelVersion) *Policy {
	p := &Policy{Arches: local, BadArchAction: ActAllow}

	if len(m.archs) > 0 {
		var allowed []Arch

		for _, a := range local {
			block := a != native && !m.archs[sdArchNames[a]]
			if block && a == ArchX86_64 && native == ArchX32 {
				block = !m.archs["x32"]
			}

			if !block {
				allowed = append(allowed, a)
			}
		}

		// A filter that blocks nothing is not installed.
		if len(allowed) < len(local) {
			p.Arches = allowed
			p.BadArchAction = ActKillThread
		}
	}

	// From v256.17 (the pinned v256) systemd keeps write(2) out of the way
	// of the list: a service needs it to hand over its start-up
	// notification, so write is allowed whatever the list says (put into an
	// allow list, taken out of a deny list), after the list was folded and
	// found to be in use.
	mainOn := m.filterOn && (m.allow || len(m.filter) > 0)

	if mainOn {
		for _, n := range m.rel.behavior.ExemptCalls {
			if m.allow {
				m.filter[n] = sdErrPlain
			} else {
				delete(m.filter, n)
			}
		}

		mainOn = m.allow || len(m.filter) > 0
	}

	logOn := m.logOn && (m.logAllow || len(m.log) > 0)

	neg := sdAction(m.errno, 0)
	if m.errno != sdErrKill {
		neg = ActErrno(uint16(m.errno)) //nolint:gosec // at most errnoMax
	}

	// The default of each filter and its verdict for a named call.
	defMain := ActAllow
	verdictMain := func(string) Action { return ActAllow }

	if mainOn {
		switch {
		case m.allow:
			defMain = neg
			if m.rel.behavior.UnknownCallsENOSYS {
				defMain = ActErrno(38) // ENOSYS for numbers @known does not list
			}

			verdictMain = func(n string) Action {
				if e, ok := m.filter[n]; ok {
					if !m.rel.behavior.AllowListErrorWords {
						e = sdErrPlain
					}

					return sdAction(e, ActAllow)
				}

				// From v255 only the calls of @known that the native
				// architecture's own table has get the error; the
				// others (such as open and fork on arm64, which exist
				// only for its arm compatibility ABI) keep ENOSYS. So
				// do the calls @known has only through @obsolete
				// (tuxcall, uselib and the like on x86_64): systemd
				// does not expand the nested group there.
				if m.rel.behavior.UnknownCallsENOSYS && (!m.rel.known[n] || !sdOnAny(n, []Arch{native}, k)) {
					return defMain
				}

				return neg
			}
		default:
			verdictMain = func(n string) Action {
				if e, ok := m.filter[n]; ok {
					return sdAction(e, neg)
				}

				return ActAllow
			}
		}
	}

	defLog := ActAllow
	verdictLog := func(string) Action { return ActAllow }

	if logOn {
		if m.logAllow {
			verdictLog = func(n string) Action {
				if _, ok := m.log[n]; ok {
					return ActLog
				}

				return ActAllow
			}
		} else {
			defLog = ActLog
			verdictLog = func(n string) Action {
				if _, ok := m.log[n]; ok {
					return ActAllow
				}

				return ActLog
			}
		}
	}

	p.DefaultAction = mostRestrictive(defMain, defLog)

	// The calls that can differ from the default: the ones the lists name
	// and, in an allow list from v255, the ones of @known.
	names := map[string]bool{}

	if mainOn {
		for n := range m.filter {
			names[n] = true
		}

		if m.allow && m.rel.behavior.UnknownCallsENOSYS {
			for n := range m.rel.known {
				names[n] = true
			}
		}
	}

	if logOn {
		for n := range m.log {
			names[n] = true
		}
	}

	for n := range names {
		if !sdOnAny(n, p.Arches, k) {
			continue
		}

		if v := mostRestrictive(verdictMain(n), verdictLog(n)); v != p.DefaultAction {
			p.Rules = append(p.Rules, Rule{Syscall: n, Action: v})
		}
	}

	slices.SortFunc(p.Rules, func(a, b Rule) int {
		return cmp.Compare(a.Syscall, b.Syscall)
	})

	return p
}
