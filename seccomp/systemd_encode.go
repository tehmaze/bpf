package seccomp

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
)

// permits ranks how much a verdict lets through: 0 for the verdicts that
// never run the call (kill, trap, errno), 1 for those that leave the decision
// to a supervisor (trace, notify) and 2 for allow and log.
func permits(a Action) int {
	switch a.Kind() {
	case ActAllow, ActLog:
		return 2
	case ActTraceBase, ActNotify:
		return 1
	}

	return 0
}

// ensosys reports whether a mismatch is the substitution systemd makes in an
// allow list from v255: a call that its @known group does not list for the
// native architecture fails with ENOSYS, whatever error the list names.
// Both verdicts deny the call; only the errno differs, and a policy with
// another default errno would otherwise need an explicit entry per such call
// (over a hundred, for the i386 and x32 calls on an x86_64 machine).
func (e *sdEncoder) ensosys(want, got Action) bool {
	return e.rel.behavior.UnknownCallsENOSYS && want.Kind() == ActErrnoBase && got == ActErrno(38) &&
		permits(e.p.DefaultAction) == 0
}

// sdEncoder holds what encodeSystemd works out.
type sdEncoder struct {
	opts   SystemdOptions
	rel    *sdRelease
	native Arch
	local  []Arch
	p      *Policy
}

func (e *sdEncoder) unrepresentable(format string, args ...any) error {
	return fmt.Errorf("%w: systemd cannot express %s", ErrNotRepresentable, fmt.Sprintf(format, args...))
}

// action maps an action of the policy to one systemd can write (allow, log,
// kill-process or an errno of 1 to 4095). Anything else is an error, or in
// lossy mode a verdict that lets no more through.
func (e *sdEncoder) action(a Action, what string) (Action, error) {
	switch a.Kind() {
	case ActAllow, ActLog, ActKillProcess:
		return a.Kind(), nil
	case ActErrnoBase:
		if d := a.Data(); d >= 1 && d <= errnoMax {
			return a, nil
		}

		if !e.opts.Lossy {
			return 0, e.unrepresentable("%s: errno %d (systemd takes 1 to %d)", what, a.Data(), errnoMax)
		}

		return ActErrno(1), nil
	case ActKillThread:
		if !e.opts.Lossy {
			return 0, e.unrepresentable("%s: kill-thread (systemd kills the whole process)", what)
		}

		return ActKillProcess, nil
	case ActTrap:
		if !e.opts.Lossy {
			return 0, e.unrepresentable("%s: trap", what)
		}

		return ActKillProcess, nil
	case ActTraceBase, ActNotify:
		if !e.opts.Lossy {
			return 0, e.unrepresentable("%s: %v", what, a.Kind())
		}

		return ActErrno(1), nil
	}

	return 0, e.unrepresentable("%s: action %v", what, a)
}

// sdArchSet is a set of architectures.
type sdArchSet map[Arch]bool

func (s sdArchSet) equal(l []Arch) bool {
	if len(l) != len(s) {
		return false
	}

	for _, a := range l {
		if !s[a] {
			return false
		}
	}

	return true
}

// SystemdDirectives converts p into the directives that make systemd
// install an equivalent filter, see [Policy.MarshalSystemd].
//
// The conversion is checked: the directives are folded back with
// [SystemdDirectives.Policy] and every system call of p's architectures must
// get the verdict p gives it. A policy is equivalent in this sense when it
// agrees on every call the tables of this package name (Linux v6.12, cut at
// opts.Kernel); numbers no table names get whatever systemd gives them (from
// v255 ENOSYS in an allow list), which never allows more than the policy.
// The same ENOSYS stands in for the errno of a policy whose default is an
// errno, on the calls the allow list does not know (see the model on
// [SystemdDirectives.Policy]): such a call is denied either way, and
// spelling out its errno would take an entry per call.
//
// It fails with an error wrapping [ErrNotRepresentable] when systemd cannot
// say what p says:
//
//   - argument conditions, and rules for only some of the architectures;
//   - kill-thread, trap, trace and notify (systemd kills processes, fails calls
//     with an errno, or allows and logs), and an errno systemd cannot write;
//   - architectures: native must be among them, systemd kills calls of
//     architectures it was not told about (kill-thread) and filters all the
//     architectures of the machine otherwise, so the architectures of the
//     policy are either all of them or a subset with BadArchAction
//     kill-thread;
//   - a system call that systemd leaves out of its filters: write from v256 on
//     (a service needs it to start), and calls its libseccomp does not know
//     (see SystemdOptions.Kernel);
//   - several errnos in an allow list before v249 (the suffix needs v249),
//     :kill before v249 other than as the common error, and logging all
//     calls (the empty ~ list logs nothing).
//
// SystemdOptions.Lossy turns the ones that can be made stricter into
// stricter directives, and fails on the rest.
func (p *Policy) encodeSystemd(opts SystemdOptions) (*SystemdDirectives, error) {
	rel, err := sdResolve(opts)
	if err != nil {
		return nil, err
	}

	opts.Release = rel.number
	opts.Build = rel.build

	native := opts.Native
	if native == 0 {
		native = ArchX86_64
	}

	local, err := sdLocalArches(native)
	if err != nil {
		return nil, err
	}

	if err := p.Validate(); err != nil {
		return nil, err
	}

	p, err = p.expandGroups(true)
	if err != nil {
		return nil, err
	}

	e := &sdEncoder{opts: opts, rel: rel, native: native, local: local, p: p}

	return e.encode()
}

// sdWant is what the policy says about each call, by name.
type sdWant struct {
	def    Action
	byName map[string]Action
}

func (w *sdWant) of(name string) Action {
	if a, ok := w.byName[name]; ok {
		return a
	}

	return w.def
}

func (e *sdEncoder) encode() (*SystemdDirectives, error) {
	archDir, bad, err := e.architectures()
	if err != nil {
		return nil, err
	}

	want, err := e.verdicts()
	if err != nil {
		return nil, err
	}

	// The first directives follow the policy; where the fold of them differs
	// for a call the policy denies, systemd's own defaults are at work (an
	// allow list from v255 fails calls it does not know with ENOSYS), and the
	// call gets an explicit entry. That takes a round or two.
	forced := map[string]Action{}

	var d *SystemdDirectives

	for round := 0; ; round++ {
		d = &SystemdDirectives{}

		e.reset(d)
		d.Architectures = append(d.Architectures, archDir...)

		if err := e.filters(d, want, forced); err != nil {
			return nil, err
		}

		if round == 2 || !e.fix(d, want, forced) {
			break
		}
	}

	if err := e.check(d, want, bad); err != nil {
		return nil, err
	}

	return d, nil
}

// fix adds an explicit verdict for every call the policy denies and the
// directives do not, when an entry can do it (a ~ word with an error in an
// allow list, from v249, or in a deny list). It reports whether it added any.
func (e *sdEncoder) fix(d *SystemdDirectives, want *sdWant, forced map[string]Action) bool {
	if !e.rel.behavior.AllowListErrorWords {
		return false
	}

	opts := e.opts
	opts.Strict, opts.Warn = false, nil

	q, err := d.Policy(opts)
	if err != nil {
		return false
	}

	got := &sdWant{def: q.DefaultAction, byName: map[string]Action{}}
	for _, r := range q.Rules {
		got.byName[r.Syscall] = r.Action
	}

	added := false

	for _, n := range e.names() {
		w := want.of(n)
		if permits(w) != 0 || got.of(n) == w || e.ensosys(w, got.of(n)) {
			continue
		}

		if _, ok := forced[n]; !ok {
			forced[n] = w
			added = true
		}
	}

	return added
}

// reset adds the empty assignments that start each directive, unless asked
// not to.
func (e *sdEncoder) reset(d *SystemdDirectives) {
	if e.opts.NoReset {
		return
	}

	d.Architectures = append(d.Architectures, SystemdAssignment{})
	d.Filter = append(d.Filter, SystemdAssignment{})

	if e.rel.behavior.SystemCallLog {
		d.Log = append(d.Log, SystemdAssignment{})
	}
}

// architectures works out the SystemCallArchitectures= assignments and the
// BadArchAction the filters will have.
func (e *sdEncoder) architectures() ([]SystemdAssignment, Action, error) {
	set := sdArchSet{}

	for _, a := range e.p.Arches {
		if !slices.Contains(e.local, a) {
			return nil, 0, e.unrepresentable("architecture %v on a %v machine (SystemdOptions.Native)", a, e.native)
		}

		set[a] = true
	}

	// systemd kills the thread of a call of another architecture. Killing
	// the process is stricter and not the same, whichever architectures
	// the policy lists, so it is refused when they are all of the machine
	// as well.
	if e.p.BadArchAction.Kind() == ActKillProcess {
		return nil, 0, e.unrepresentable("bad-architecture action %v (systemd kills the thread)", e.p.BadArchAction)
	}

	if set.equal(e.local) {
		// Every architecture the machine runs is covered; any other
		// cannot make a call.
		return nil, e.p.BadArchAction, nil
	}

	bad := e.p.BadArchAction

	switch bad {
	case ActKillThread:
	case ActAllow:
		// The policy lets the other architectures of the machine through
		// unfiltered, which systemd cannot: it filters all of them (and
		// that is stricter).
		if !e.opts.Lossy {
			return nil, 0, e.unrepresentable("an unfiltered architecture (%v) next to filtered ones", e.p.BadArchAction)
		}

		return nil, bad, nil
	default:
		// Lossy may turn an errno, trap, trace or notify into systemd's
		// kill-thread, which is stricter. Killing only the thread where the
		// policy kills the whole process is not, so kill-process stays an
		// error even then.
		if !e.opts.Lossy || permits(bad) == 2 || bad.Kind() == ActKillProcess {
			return nil, 0, e.unrepresentable("bad-architecture action %v (systemd kills the thread)", bad)
		}

		bad = ActKillThread
	}

	if !set[e.native] {
		return nil, 0, e.unrepresentable("a policy that kills the native architecture %v", e.native)
	}

	var words []string

	for _, a := range e.local {
		if set[a] {
			words = append(words, sdArchNames[a])
		}
	}

	if len(words) == 1 {
		words = []string{"native"}
	}

	return []SystemdAssignment{{Value: strings.Join(words, " ")}}, bad, nil
}

// verdicts reduces the rules of the policy to one action per call name.
func (e *sdEncoder) verdicts() (*sdWant, error) {
	def, err := e.action(e.p.DefaultAction, "the default action")
	if err != nil {
		return nil, err
	}

	w := &sdWant{def: def, byName: map[string]Action{}}

	set := sdArchSet{}
	for _, a := range e.p.Arches {
		set[a] = true
	}

	for i, r := range e.p.Rules {
		what := e.p.ruleLabel(i)

		a, err := e.action(r.Action, what)
		if err != nil {
			return nil, err
		}

		scoped := len(r.Conds) > 0 || (len(r.Arches) > 0 && !set.equal(r.Arches) && !sdSameArches(r.Arches, e.p.Arches))
		if scoped {
			if !e.opts.Lossy {
				return nil, e.unrepresentable("%s: conditions or a subset of the architectures", what)
			}

			// A rule that does not always apply can only be dropped when
			// it allows; a deny applies everywhere.
			if permits(a) == 2 {
				continue
			}
		}

		if !sdOnAny(r.Syscall, e.p.Arches, e.opts.Kernel) {
			// Unknown to systemd's libseccomp, or to no architecture: a
			// deny of it cannot be enforced.
			if sdOnAny(r.Syscall, e.p.Arches, bpf.KernelVersion{}) && permits(a) < 2 && !e.p.fromGroup(i) {
				return nil, e.unrepresentable("%s: a call systemd's libseccomp does not know at the target kernel", what)
			}

			continue
		}

		if old, ok := w.byName[r.Syscall]; !ok || moreRestrictive(a, old) < 0 {
			w.byName[r.Syscall] = a
		}
	}

	return w, nil
}

// sdSameArches reports whether two lists hold the same architectures.
func sdSameArches(a, b []Arch) bool {
	s := sdArchSet{}
	for _, x := range b {
		s[x] = true
	}

	return s.equal(a) && len(a) == len(s)
}

// names returns the names of every call of the policy's architectures that
// exist at the kernel option, sorted.
func (e *sdEncoder) names() []string {
	seen := map[string]bool{}

	for _, a := range e.p.Arches {
		for n := range a.SyscallsAt(e.opts.Kernel) {
			seen[n] = true
		}
	}

	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}

	slices.Sort(out)

	return out
}

// sdClassName writes a deny verdict as the suffix of a word: an errno name or
// number, or kill.
func sdClassName(a Action) string {
	if a.Kind() == ActKillProcess {
		return "kill"
	}

	return formatSystemdErrno(int(a.Data()))
}

// filters fills the SystemCallFilter=, SystemCallErrorNumber= and
// SystemCallLog= assignments. forced are calls that need an entry with an
// explicit error.
func (e *sdEncoder) filters(d *SystemdDirectives, want *sdWant, forced map[string]Action) error {
	names := e.names()

	denyDefault := permits(want.def) == 0
	logAll := want.def.Kind() == ActLog

	var main []string

	deny := map[string]Action{} // call -> verdict, for the calls the ~ lines name

	if denyDefault {
		// An allow list: whatever it does not allow gets the default
		// verdict.
		allowed := map[string]bool{}

		for _, n := range names {
			if permits(want.of(n)) == 2 {
				allowed[n] = true
			}
		}

		deflt := e.defaultSet()
		extra := map[string]bool{}

		for n := range allowed {
			if !deflt[n] {
				extra[n] = true
			}
		}

		allowWords := e.allowWords(allowed, extra)
		if len(allowWords) == 0 {
			allowWords = slices.Clone(e.rel.behavior.DefaultGroups)
		}

		main = append(main, wrapLines("", allowWords)...)

		for _, n := range names {
			w := want.of(n)
			if permits(w) == 2 {
				continue
			}

			// A call of @default the policy denies is taken out again, and
			// a call whose verdict differs from the common one gets its
			// own.
			if deflt[n] || w != want.def {
				deny[n] = w
			}
		}
	} else {
		for _, n := range names {
			if w := want.of(n); permits(w) < 2 {
				deny[n] = w
			}
		}
	}

	for n, a := range forced {
		deny[n] = a
	}

	// The common error is the one most denied calls get; in an allow list it
	// is the default verdict.
	common := want.def

	if !denyDefault {
		count := map[Action]int{}
		for _, a := range deny {
			count[a]++
		}

		best := -1

		for a, c := range count {
			if c > best || (c == best && moreRestrictive(a, common) < 0) {
				best, common = c, a
			}
		}

		// Without :kill, kill can only be the common error.
		if !e.rel.behavior.KillSuffix {
			for _, a := range deny {
				if a.Kind() == ActKillProcess {
					common = ActKillProcess
				}
			}
		}
	}

	if len(deny) > 0 || denyDefault {
		// Group the calls to write by verdict and by whether they need the
		// suffix: a word without one takes the common error in a deny list
		// and removes the call from an allow list.
		type class struct {
			a      Action
			suffix bool
		}

		byClass := map[class]map[string]bool{}

		for n, a := range deny {
			_, f := forced[n]
			c := class{a, a != common || f}

			if byClass[c] == nil {
				byClass[c] = map[string]bool{}
			}

			byClass[c][n] = true
		}

		classes := make([]class, 0, len(byClass))
		for c := range byClass {
			classes = append(classes, c)
		}

		slices.SortFunc(classes, func(x, y class) int {
			return cmp.Or(cmp.Compare(uint32(x.a), uint32(y.a)), cmp.Compare(b2i(x.suffix), b2i(y.suffix)))
		})

		for _, c := range classes {
			words := e.words(byClass[c])

			if c.suffix {
				if !e.rel.behavior.AllowListErrorWords && denyDefault {
					return e.unrepresentable("several errors in an allow list before systemd 249")
				}

				if c.a.Kind() == ActKillProcess && !e.rel.behavior.KillSuffix {
					return e.unrepresentable("a kill verdict next to another before systemd 249")
				}

				for i := range words {
					words[i] += ":" + sdClassName(c.a)
				}
			}

			main = append(main, wrapLines("~", words)...)
		}

		for _, l := range main {
			d.Filter = append(d.Filter, SystemdAssignment{Value: l})
		}

		d.ErrorNumber = append(d.ErrorNumber, SystemdAssignment{Value: e.errnoValue(common)})
	}

	return e.log(d, want, names, logAll)
}

func b2i(b bool) int {
	if b {
		return 1
	}

	return 0
}

// errnoValue writes the common error as SystemCallErrorNumber=.
func (e *sdEncoder) errnoValue(a Action) string {
	if a.Kind() == ActKillProcess {
		if !e.rel.behavior.KillErrorNumber {
			return ""
		}

		return "kill"
	}

	return sdClassName(a)
}

// log fills SystemCallLog=.
func (e *sdEncoder) log(d *SystemdDirectives, want *sdWant, names []string, logAll bool) error {
	logged := map[string]bool{}
	exempt := map[string]bool{}

	for _, n := range names {
		switch w := want.of(n); {
		case w.Kind() == ActLog:
			logged[n] = true
		case w.Kind() == ActAllow:
			exempt[n] = true
		}
	}

	if !logAll && len(logged) == 0 {
		return nil
	}

	if !e.rel.behavior.SystemCallLog {
		return e.unrepresentable("logging before systemd 249")
	}

	if logAll {
		if len(exempt) == 0 {
			if !e.opts.Lossy {
				return e.unrepresentable("logging every call (systemd's empty ~ list logs nothing)")
			}

			return nil
		}

		for _, l := range wrapLines("~", e.words(exempt)) {
			d.Log = append(d.Log, SystemdAssignment{Value: l})
		}

		return nil
	}

	for _, l := range wrapLines("", e.words(logged)) {
		d.Log = append(d.Log, SystemdAssignment{Value: l})
	}

	return nil
}

// defaultSet is the calls of the default groups that exist on the policy's
// architectures at the kernel option, which an allow list starts with.
func (e *sdEncoder) defaultSet() map[string]bool {
	out := map[string]bool{}

	for _, g := range e.rel.behavior.DefaultGroups {
		for _, n := range e.rel.flat[g] {
			if sdOnAny(n, e.p.Arches, e.opts.Kernel) {
				out[n] = true
			}
		}
	}

	return out
}

// words turns a set of calls into words: the names, or with
// SystemdOptions.Groups the groups whose calls are all in the set and the
// names left over. Sorted, groups first.
func (e *sdEncoder) words(set map[string]bool) []string {
	return e.allowWords(set, set)
}

// allowWords is words for a set cover of calls of which only emit need to be
// written (an allow list covers the calls of @default without naming them).
func (e *sdEncoder) allowWords(cover, emit map[string]bool) []string {
	rest := maps.Clone(cover)

	var out []string

	if e.opts.Groups {
		out = e.groups(rest)
	}

	for n := range rest {
		if emit[n] {
			out = append(out, n)
		}
	}

	slices.SortFunc(out, func(a, b string) int {
		ga, gb := strings.HasPrefix(a, "@"), strings.HasPrefix(b, "@")
		if ga != gb {
			if ga {
				return -1
			}

			return 1
		}

		return cmp.Compare(a, b)
	})

	return out
}

// groups picks groups for the calls in rest and removes what they cover from
// rest. A group qualifies when every call of it that exists on the policy's
// architectures is in the set; the group that covers most is taken first.
func (e *sdEncoder) groups(rest map[string]bool) []string {
	all := maps.Clone(rest)

	var out []string

	for {
		bestName := ""
		bestGain := 1

		for _, g := range e.rel.order {
			switch g {
			case "@known", "@default", "@obsolete":
				continue
			}

			gain, ok := 0, true

			for _, n := range e.rel.flat[g] {
				if !sdOnAny(n, e.p.Arches, e.opts.Kernel) {
					continue
				}

				if !all[n] {
					ok = false

					break
				}

				if rest[n] {
					gain++
				}
			}

			if ok && gain > bestGain {
				bestName, bestGain = g, gain
			}
		}

		if bestName == "" {
			return out
		}

		out = append(out, bestName)

		for _, n := range e.rel.flat[bestName] {
			delete(rest, n)
		}
	}
}

// wrapLines joins words into assignment values of at most about 100 columns,
// each starting with prefix.
func wrapLines(prefix string, words []string) []string {
	var (
		lines []string
		cur   []string
		n     int
	)

	flush := func() {
		if len(cur) > 0 {
			lines = append(lines, prefix+strings.Join(cur, " "))
			cur, n = nil, 0
		}
	}

	for _, w := range words {
		if n+len(w)+1 > 100 {
			flush()
		}

		cur = append(cur, w)
		n += len(w) + 1
	}

	flush()

	return lines
}

// sdUnexpected is returned in strict mode when the check fails.
var errSystemdCheck = errors.New("systemd check")

// check folds the directives back and compares the result with the policy:
// the architectures and the verdict of every call the tables name.
func (e *sdEncoder) check(d *SystemdDirectives, want *sdWant, bad Action) error {
	opts := e.opts
	opts.Strict, opts.Warn = false, nil

	q, err := d.Policy(opts)
	if err != nil {
		return fmt.Errorf("%w: %w", errSystemdCheck, err)
	}

	// Architectures: the fold of the directives must give the architectures
	// and the action for the others that the policy has (after lossy
	// changes).
	qa := sdArchSet{}
	for _, a := range q.Arches {
		qa[a] = true
	}

	if !qa.equal(e.p.Arches) && (!e.opts.Lossy || !qa.equal(e.local)) {
		return e.unrepresentable("the architectures %v", e.p.Arches)
	}

	if q.BadArchAction != bad && (len(q.Arches) != len(e.local) || permits(bad) >= 2) {
		return e.unrepresentable("bad-architecture action %v (systemd gives %v)", bad, q.BadArchAction)
	}

	got := &sdWant{def: q.DefaultAction, byName: map[string]Action{}}
	for _, r := range q.Rules {
		got.byName[r.Syscall] = r.Action
	}

	var bad2 []string

	for _, n := range e.names() {
		w, g := want.of(n), got.of(n)
		if w == g || e.ensosys(w, g) {
			continue
		}

		// Allowing less than the policy is what lossy mode is for, as is
		// logging less.
		if e.opts.Lossy && permits(g) <= permits(w) {
			continue
		}

		bad2 = append(bad2, fmt.Sprintf("%s: policy %v, systemd %v", n, w, g))
	}

	if len(bad2) > 0 {
		slices.Sort(bad2)

		return e.unrepresentable("%d calls, such as %s", len(bad2), strings.Join(bad2[:min(len(bad2), 3)], "; "))
	}

	return nil
}
