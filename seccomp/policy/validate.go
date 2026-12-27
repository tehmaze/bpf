package policy

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/internal/i386mux"
	"github.com/tehmaze/bpf/seccomp/kernelset"
)

var (
	dnsLabelRE  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	groupNameRE = regexp.MustCompile(`^@[a-z0-9_-]+$`)
)

// filterFlags are the values of runtime.flags.
var filterFlags = []string{
	"SECCOMP_FILTER_FLAG_TSYNC",
	"SECCOMP_FILTER_FLAG_LOG",
	"SECCOMP_FILTER_FLAG_SPEC_ALLOW",
	"SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV",
}

// effective is a Target with its defaults filled in and its text parsed.
type effective struct {
	arches []seccomp.Arch
	kernel bpf.KernelVersion

	// profile is the set of the profile of the target, nil without one.
	// kernel is zero then.
	profile *kernel.Set

	// features answers for profile as the compiler does, nil without one.
	features seccomp.Features

	fallback seccomp.ActionFallback

	// systemd is the release of the dialect, 0 if unset.
	systemd int

	// systemdFromProfile is set when systemd is the release of the profile,
	// not of target.systemd.
	systemdFromProfile bool
}

// checker holds the state of one validation run.
type checker struct {
	doc   *Document
	diags Diagnostics
	t     effective

	// user is the user groups by name without "@".
	user map[string][]string

	sdRelease int

	// layers are the layers of spec.extends, flattened in the order they
	// are installed.
	layers []*layerRef

	// conflicts and conflictOrder cache layerConflicts.
	conflicts     map[string]*conflict
	conflictOrder []string
}

// diag adds a finding at the position of path, or of the nearest parent
// that has one.
func (c *checker) diag(sev Severity, code, path, rule, format string, args ...any) {
	c.diags = append(c.diags, Diagnostic{
		Pos:      c.doc.lookup(path),
		Severity: sev,
		Code:     code,
		Rule:     rule,
		Msg:      fmt.Sprintf(format, args...),
	})
}

// lookup finds the position of path, falling back to its parents.
func (d *Document) lookup(path string) Pos {
	for path != "" {
		if p, ok := d.pos[path]; ok {
			return p
		}

		i := strings.LastIndexAny(path, ".[")
		if i < 0 {
			break
		}

		path = path[:i]
	}

	if p, ok := d.pos[""]; ok {
		return p
	}

	return Pos{File: d.file}
}

// Validate returns the errors of the document: what Parse found wrong with
// its structure and what is wrong with its meaning, given the target t. Any
// error stops Compile.
func (d *Document) Validate(t Target) Diagnostics {
	c := d.check(t)

	return c.diags
}

// Validate returns the errors of every document of the file, and the
// duplicate names between them.
func (f *File) Validate(t Target) Diagnostics {
	var out Diagnostics

	if len(f.Documents) == 0 {
		out = append(out, Diagnostic{Pos: Pos{File: f.Path}, Severity: SeverityError, Code: CodeRequired, Msg: "no policy document in the file"})
	}

	seen := map[string]*Document{}

	for _, d := range f.Documents {
		out = append(out, d.Validate(t)...)

		if d.Metadata.Name == "" {
			continue
		}

		if prev, dup := seen[d.Metadata.Name]; dup {
			out = append(out, Diagnostic{
				Pos: d.lookup("metadata.name"), Severity: SeverityError, Code: CodeName,
				Msg: fmt.Sprintf("metadata.name %q is already used at %s", d.Metadata.Name, prev.lookup("metadata.name")),
			})
		}

		seen[d.Metadata.Name] = d
	}

	return out
}

// check runs every validation and returns the checker with its findings.
func (d *Document) check(t Target) *checker {
	return d.checkWith(t, nil)
}

// checkWith is check for a document that is a layer of those in chain.
func (d *Document) checkWith(t Target, chain []string) *checker {
	c := &checker{doc: d, diags: slices.Clone(d.parseDiags)}

	c.envelope()
	c.t = c.target(t)
	c.groupTable()

	c.defaults()
	c.rules()
	c.runtime()

	if !c.diags.HasErrors() {
		c.resolveLayers(t, chain)
	}

	sortDiags(c.diags)

	return c
}

func (c *checker) envelope() {
	d := c.doc

	if d.APIVersion != APIVersion {
		c.diag(SeverityError, CodeEnvelope, "apiVersion", "", "apiVersion must be %s, not %q", APIVersion, d.APIVersion)
	}

	if d.Kind != Kind {
		c.diag(SeverityError, CodeEnvelope, "kind", "", "kind must be %s, not %q", Kind, d.Kind)
	}

	name := d.Metadata.Name

	switch {
	case name == "":
		c.diag(SeverityError, CodeRequired, "metadata", "", "metadata.name is required")
	case len(name) > 63 || !dnsLabelRE.MatchString(name):
		c.diag(SeverityError, CodeName, "metadata.name", "", "metadata.name %q must be a DNS label: lower case letters, digits and -, at most 63 characters", name)
	}
}

// target resolves the effective target of the document under the override t.
func (c *checker) target(t Target) effective {
	var e effective

	spec := c.doc.Spec.Target

	// An override replaces the field of the document.
	arches, archPath := spec.Architectures, "spec.target.architectures"
	if len(t.Architectures) > 0 {
		arches, archPath = t.Architectures, ""
	}

	// The kernel and the profile say the same thing: an override of either
	// replaces both fields of the document.
	release, releasePath := spec.Kernel, "spec.target.kernel"
	profile, profilePath := spec.Profile, "spec.target.profile"

	if t.Kernel != "" || t.Profile != "" {
		release, releasePath = t.Kernel, ""
		profile, profilePath = t.Profile, ""
	}

	fallback, fallbackPath := spec.ActionFallback, "spec.target.actionFallback"
	if t.ActionFallback != "" {
		fallback, fallbackPath = t.ActionFallback, ""
	}

	sdVer, sdPath := spec.Systemd, "spec.target.systemd"
	if t.Systemd != "" {
		sdVer, sdPath = t.Systemd, ""
	}

	if len(arches) == 0 {
		e.arches = seccomp.Arches()
	}

	for i, name := range arches {
		a, err := seccomp.ParseArch(name)
		if err != nil {
			c.diag(SeverityError, CodeArch, indexPath(archPath, i), "", "unknown architecture %q (known: %s)", name, archList())

			continue
		}

		if !slices.Contains(e.arches, a) {
			e.arches = append(e.arches, a)
		}
	}

	switch {
	case release != "" && profile != "":
		c.diag(SeverityError, CodeKernel, profilePath, "", "target.kernel and target.profile exclude each other; give one")
	case profile != "":
		e.profile = c.profile(profile, profilePath)
		e.features = kernelset.Features(e.profile)
	case release != "" && release != "latest":
		k, err := ParseKernel(release)
		if err != nil {
			c.diag(SeverityError, CodeKernel, releasePath, "", "%v", err)
		}

		e.kernel = k
	}

	switch fallback {
	case "", "Error":
	case "Downgrade":
		e.fallback = seccomp.FallbackDowngrade
	default:
		c.diag(SeverityError, CodeAction, fallbackPath, "", "actionFallback must be Error or Downgrade, not %q", fallback)
	}

	switch {
	case sdVer != "":
		e.systemd = c.release(sdVer, sdPath, "target.systemd")
	case e.profile != nil:
		e.systemd = profileSystemd(e.profile)
		e.systemdFromProfile = e.systemd != 0
	}

	return e
}

// ParseKernel parses a target kernel release such as "5.10". It fails for a
// release that does not parse and for one older than seccomp.SyscallBaseline,
// the oldest release whose system call tables are recorded.
func ParseKernel(s string) (bpf.KernelVersion, error) {
	k, err := bpf.ParseKernelVersion(s)
	if err != nil {
		return k, fmt.Errorf("kernel %q: %w", s, err)
	}

	if !k.IsZero() && !k.AtLeast(seccomp.SyscallBaseline) {
		return k, fmt.Errorf("kernel %q is older than %s, the oldest release the system call tables cover", s, seccomp.SyscallBaseline)
	}

	return k, nil
}

// release parses a systemd release number and checks that a table is pinned
// for it.
func (c *checker) release(s, path, what string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(s, "v"))
	if err != nil || !slices.Contains(seccomp.SystemdReleases(), n) {
		c.diag(SeverityError, CodeSystemdRelease, path, "", "%s: no group table for systemd %q (known: %v)", what, s, seccomp.SystemdReleases())

		return 0
	}

	return n
}

func indexPath(path string, i int) string {
	if path == "" {
		return ""
	}

	return fmt.Sprintf("%s[%d]", path, i)
}

func archList() string {
	var names []string
	for _, a := range seccomp.Arches() {
		names = append(names, a.String())
	}

	return strings.Join(names, ", ")
}

// groupTable validates the user groups and builds the table of them.
func (c *checker) groupTable() {
	d := c.doc

	if v := d.Spec.GroupVersions.Systemd; v != "" {
		c.sdRelease = c.release(v, "spec.groupVersions.systemd", "groupVersions.systemd")
	}

	c.user = map[string][]string{}
	seen := map[string]bool{}

	for _, g := range d.Spec.Groups {
		path := "spec.groups[" + g.Name + "]"
		name := strings.TrimPrefix(g.Name, "@")

		switch {
		case strings.HasPrefix(name, systemdPrefix):
			c.diag(SeverityError, CodeGroupName, path, "", "group %s uses the prefix %s, which is for the groups of systemd", g.Name, systemdPrefix)

			continue
		case strings.HasPrefix(name, callPrefix):
			c.diag(SeverityError, CodeGroupName, path, "", "group %s uses the prefix %s, which is for call families", g.Name, callPrefix)

			continue
		case !groupNameRE.MatchString(g.Name):
			c.diag(SeverityError, CodeGroupName, path, "", "group name %q must be @ followed by lower case letters, digits, - and _", g.Name)

			continue
		case isBuiltin(name):
			c.diag(SeverityError, CodeGroupName, path, "", "group %s shadows the built-in group of the same name; pick another name", g.Name)

			continue
		case seen[name]:
			c.diag(SeverityError, CodeName, path, "", "group %s is defined twice", g.Name)

			continue
		}

		seen[name] = true
		c.user[name] = g.Syscalls
	}

	reported := map[string]bool{}

	for _, g := range d.Spec.Groups {
		name := strings.TrimPrefix(g.Name, "@")
		path := "spec.groups[" + g.Name + "]"

		if _, ok := c.user[name]; !ok {
			continue
		}

		if cyc := findCycle(c.user, name); cyc != nil && !reported[cyc[0]] {
			for _, n := range cyc {
				reported[n] = true
			}

			c.diag(SeverityError, CodeGroupCycle, path, "", "group cycle: %s", describeCycle(cyc))
		}

		c.selectors(g.Syscalls, path, "")
	}
}

func isBuiltin(name string) bool {
	_, ok := builtinGroup(name)

	return ok
}

// defaults validates the policy-level actions.
func (c *checker) defaults() {
	s := &c.doc.Spec

	if s.DefaultAction == "" {
		c.diag(SeverityError, CodeRequired, "spec", "", "spec.defaultAction is required")
	} else {
		act, issues := buildAction(s.DefaultAction, s.DefaultArgError, false, s.DefaultArgMessage, true)
		c.actionIssues(issues, "spec", "spec.defaultAction", "")
		c.kernelAction(act, s.DefaultAction, "spec.defaultAction", "")
	}

	if s.BadArchAction != "" {
		switch s.BadArchAction {
		case "Errno", "Trace":
			c.diag(SeverityError, CodeActionArgs, "spec.badArchAction", "", "badArchAction %s needs an argument the field cannot carry; use KillThread, KillProcess, Trap, Log or Allow", s.BadArchAction)
		default:
			act, issues := buildAction(s.BadArchAction, "", false, "", false)
			c.actionIssues(issues, "spec", "spec.badArchAction", "")
			c.kernelAction(act, s.BadArchAction, "spec.badArchAction", "")
		}
	}

	if s.UnknownSyscallsArgError != "" {
		if _, err := ParseErrno(s.UnknownSyscallsArgError, false); err != nil {
			c.diag(SeverityError, CodeErrno, "spec.unknownSyscallsArgError", "", "unknownSyscallsArgError: %v", err)
		}
	}
}

// actionIssues reports the problems of an action. field "" means the action
// itself, at actionPath.
func (c *checker) actionIssues(issues []actionIssue, base, actionPath, rule string) {
	for _, is := range issues {
		path := actionPath
		if is.field != "" {
			path = base + "." + is.field
		}

		c.diag(SeverityError, is.code, path, rule, "%s", is.msg)
	}
}

// kernelAction reports an action the target kernel does not have, when the
// fallback is to fail or the target lacks the replacement too.
func (c *checker) kernelAction(act seccomp.Action, name, path, rule string) {
	if c.t.hasAction(act) || (c.t.fallback == seccomp.FallbackDowngrade && c.t.hasAction(replacement(act))) {
		return
	}

	if c.t.features != nil {
		c.diag(SeverityError, CodeKernelAction, path, rule, "action %s is not available on %s (set actionFallback: Downgrade to replace it)", name, c.t.features.Name())

		return
	}

	c.diag(SeverityError, CodeKernelAction, path, rule, "action %s needs kernel %s, the target is %s (set actionFallback: Downgrade to replace it)", name, seccomp.ActionSince(act), c.t.kernel)
}

// rules validates the rules.
func (c *checker) rules() {
	names := map[string]string{}

	for i := range c.doc.Spec.Rules {
		r := &c.doc.Spec.Rules[i]
		base := r.at

		if r.Name != "" {
			if prev, dup := names[r.Name]; dup {
				c.diag(SeverityError, CodeName, base+".name", r.Name, "rule name %q is already used by %s", r.Name, prev)
			}

			names[r.Name] = base
		}

		if len(r.Syscalls) == 0 {
			c.diag(SeverityError, CodeRequired, base, r.Name, "syscalls is required and must not be empty")
		} else {
			c.selectors(r.Syscalls, base+".syscalls", r.Name)

			if len(r.MatchArgs) > 0 {
				for i, s := range r.Syscalls {
					if sel, ok := parseSelector(s); ok && sel.group && !sel.neg && strings.HasPrefix(sel.name, callPrefix) {
						c.diag(SeverityError, CodeSelector, fmt.Sprintf("%s.syscalls[%d]", base, i), r.Name, "@%s is a call family and takes no matchArgs, because the forms of a call do not share an argument layout; name the call and its forms yourself", sel.name)
					}
				}
			}
		}

		if r.Action == "" {
			c.diag(SeverityError, CodeRequired, base, r.Name, "action is required")
		} else {
			act, issues := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)
			c.actionIssues(issues, base, base+".action", r.Name)
			c.kernelAction(act, r.Action, base+".action", r.Name)
		}

		for j, a := range r.Architectures {
			if _, err := seccomp.ParseArch(a); err != nil {
				c.diag(SeverityError, CodeArch, fmt.Sprintf("%s.architectures[%d]", base, j), r.Name, "unknown architecture %q (known: %s)", a, archList())
			}
		}

		c.matchArgs(r)
	}
}

// ruleArches are the architectures a rule applies to: those of the target
// that its architectures field names, or all of them.
func (c *checker) ruleArches(r *Rule) []seccomp.Arch {
	if len(r.Architectures) == 0 {
		return c.t.arches
	}

	var out []seccomp.Arch

	for _, n := range r.Architectures {
		a, err := seccomp.ParseArch(n)
		if err == nil && slices.Contains(c.t.arches, a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}

	return out
}

// matchArgs validates the conditions of a rule: each entry on its own, then
// what they mean for every call and architecture the rule applies to.
func (c *checker) matchArgs(r *Rule) {
	if len(r.MatchArgs) == 0 {
		return
	}

	shapeOK := true

	for j := range r.MatchArgs {
		e := &r.MatchArgs[j]

		for _, p := range entryShape(e) {
			shapeOK = false

			c.diag(SeverityError, p.code, e.at+p.path, r.Name, "%s", p.msg)
		}
	}

	if !shapeOK || len(r.Syscalls) == 0 {
		return
	}

	ex := &expander{user: c.user, systemd: c.sdRelease}
	names := ex.eval(r.Syscalls, true)

	type key struct{ path, msg string }

	seen := map[key]bool{}
	behind := map[string]bool{} // calls i386 multiplexes

	for _, a := range c.ruleArches(r) {
		for _, name := range sortedKeys(names) {
			if !c.t.presentOn(a, name, names[name]) {
				continue
			}

			// The entries cannot apply there at all, so say nothing else
			// about them on i386.
			if muxed(a, name) {
				behind[name] = true

				continue
			}

			_, probs := lowerMatchArgs(r.MatchArgs, a, name)
			for _, p := range probs {
				k := key{p.path, p.msg}
				if seen[k] {
					continue
				}

				seen[k] = true

				c.diag(SeverityError, p.code, r.at+"."+p.path, r.Name, "%s", p.msg)
			}
		}
	}

	if len(behind) > 0 {
		var calls []string
		for _, n := range sortedKeys(behind) {
			calls = append(calls, n+" (through "+i386mux.Calls[n].Name()+")")
		}

		c.diag(SeverityError, CodeMultiplexed, r.at+".matchArgs", r.Name,
			"i386 passes the arguments of %s behind a pointer, where a filter cannot test them; limit the rule to the other architectures with architectures: [x86_64, x32, aarch64, arm, riscv64]",
			listCalls(calls))
	}
}

// selectors validates a list of selectors at path. rule is the name of the
// rule it belongs to, if any.
func (c *checker) selectors(list []string, path, rule string) {
	if len(list) == 0 {
		c.diag(SeverityError, CodeRequired, path, rule, "the list of syscalls must not be empty")

		return
	}

	names := allSyscallNames(seccomp.Arches())

	for i, s := range list {
		p := fmt.Sprintf("%s[%d]", path, i)

		sel, ok := parseSelector(s)
		if !ok {
			c.badSelector(s, p, rule)

			continue
		}

		if i == 0 && sel.neg {
			c.diag(SeverityError, CodeSelector, p, rule, "the list must start with an inclusion, not the exclusion %s", s)
		}

		switch {
		case sel.group && strings.HasPrefix(sel.name, systemdPrefix):
			c.systemdSelector(sel.name, p, rule)
		case sel.group && strings.HasPrefix(sel.name, callPrefix):
			if _, err := seccomp.ExpandGroup("@" + sel.name); err != nil {
				c.diag(SeverityError, CodeUnknownGroup, p, rule, "unknown call family @%s (see seccomp.Families)", sel.name)
			}
		case sel.group:
			if _, user := c.user[sel.name]; !user && !isBuiltin(sel.name) {
				c.unknownGroup(sel.name, p, rule)
			}
		default:
			if !slices.Contains(names, sel.name) {
				c.unknownSyscall(sel.name, names, p, rule)
			}
		}
	}
}

func (c *checker) badSelector(s, p, rule string) {
	if hint := selectorHint(s); hint != "" {
		c.diag(SeverityError, CodeTetragon, p, rule, "invalid selector %q: %s", s, hint)

		return
	}

	if lower := strings.ToLower(s); lower != s && selectorRE.MatchString(lower) {
		c.diag(SeverityError, CodeSelector, p, rule, "invalid selector %q: names are lower case, did you mean %s?", s, lower)

		return
	}

	c.diag(SeverityError, CodeSelector, p, rule, "invalid selector %q: expected a syscall name, @group, @systemd:group, or one of these with a leading !", s)
}

func (c *checker) unknownSyscall(name string, names []string, p, rule string) {
	if hint := selectorHint(name); hint != "" {
		c.diag(SeverityError, CodeTetragon, p, rule, "unknown syscall %q: %s", name, hint)

		return
	}

	if hint := closest(names, name); hint != "" {
		c.diag(SeverityError, CodeUnknownSyscall, p, rule, "unknown syscall %q (did you mean %s?)", name, hint)

		return
	}

	c.diag(SeverityError, CodeUnknownSyscall, p, rule, "unknown syscall %q", name)
}

func (c *checker) unknownGroup(name, p, rule string) {
	cands := builtinGroupNames()
	for n := range c.user {
		cands = append(cands, n)
	}

	slices.Sort(cands)

	if hint := closest(cands, name); hint != "" {
		c.diag(SeverityError, CodeUnknownGroup, p, rule, "unknown group @%s (did you mean @%s?)", name, hint)

		return
	}

	c.diag(SeverityError, CodeUnknownGroup, p, rule, "unknown group @%s", name)
}

func (c *checker) systemdSelector(name, p, rule string) {
	g := "@" + strings.TrimPrefix(name, systemdPrefix)

	if _, err := seccomp.SystemdGroup(c.sdRelease, g); err != nil {
		all, _ := seccomp.SystemdGroups(c.sdRelease)
		all = slices.Clone(all)

		for i := range all {
			all[i] = strings.TrimPrefix(all[i], "@")
		}

		if hint := closest(all, strings.TrimPrefix(g, "@")); hint != "" {
			c.diag(SeverityError, CodeUnknownGroup, p, rule, "systemd has no group %s (did you mean @systemd:%s?)", g, hint)

			return
		}

		c.diag(SeverityError, CodeUnknownGroup, p, rule, "systemd has no group %s", g)
	}
}

// runtime validates the pass-through fields.
func (c *checker) runtime() {
	rt := c.doc.Spec.Runtime

	for i, f := range rt.Flags {
		if !slices.Contains(filterFlags, f) {
			c.diag(SeverityError, CodeRuntime, fmt.Sprintf("spec.runtime.flags[%d]", i), "", "unknown flag %q (known: %s)", f, strings.Join(filterFlags, ", "))
		}
	}
}

// sortDiags orders findings by file and position, keeping the order of
// those at the same place.
func sortDiags(ds Diagnostics) {
	sort.SliceStable(ds, func(i, j int) bool {
		a, b := ds[i].Pos, ds[j].Pos
		if a.File != b.File {
			return a.File < b.File
		}

		if a.Line != b.Line {
			return a.Line < b.Line
		}

		return a.Column < b.Column
	})
}
