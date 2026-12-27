package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
)

// Lint returns the warnings and infos for the document under the target t.
// A document that does not validate has nothing to lint: Lint then returns
// the errors of Validate alone.
func (d *Document) Lint(t Target) Diagnostics {
	c := d.check(t)
	if c.diags.HasErrors() {
		return c.diags.Errors()
	}

	c.diags = nil

	c.lintTarget()
	c.lintSpec()
	c.lintRules()
	c.lintLayers()

	sortDiags(c.diags)

	return c.diags
}

func (c *checker) lintTarget() {
	var arches []string
	for _, a := range c.t.arches {
		arches = append(arches, a.String())
	}

	target := "kernel latest"

	switch {
	case c.t.features != nil:
		target = "profile " + c.t.features.Name()
	case !c.t.kernel.IsZero():
		target = "kernel " + c.t.kernel.String()
	}

	c.diag(SeverityInfo, CodeTarget, "spec", "", "effective target: architectures %s, %s, action fallback %s",
		strings.Join(arches, ", "), target, fallbackName(c.t.fallback))

	if v := c.t.features.Userspace().Systemd; v != "" && c.t.systemd == 0 {
		c.diag(SeverityInfo, CodeTarget, "spec", "",
			"profile %s has systemd %s, which has no group table; a drop-in is written for the newest release unless target.systemd names one",
			c.t.features.Name(), v)
	}
}

func fallbackName(f seccomp.ActionFallback) string {
	if f == seccomp.FallbackDowngrade {
		return "Downgrade"
	}

	return "Error"
}

func (c *checker) lintSpec() {
	s := &c.doc.Spec

	if s.UnknownSyscallsArgError != "" {
		msg := "OCI and Docker output leave unknownSyscallsArgError to the runtime (runc adds the same stub); raw BPF output applies it"

		switch s.DefaultAction {
		case "Allow", "Log", "Trace":
			msg = "unknownSyscallsArgError has no effect when the default action is Allow, Log or Trace"
		}

		c.diag(SeverityInfo, CodeUnknownSyscallsInfo, "spec.unknownSyscallsArgError", "", "%s", msg)
	}

	// An unpinned @systemd: group, once.
	if s.GroupVersions.Systemd == "" {
		if path := c.firstSystemdSelector(); path != "" {
			c.diag(SeverityWarning, CodeSystemdUnpinned, path, "",
				"@systemd: groups mean the newest pinned systemd release; set spec.groupVersions.systemd to fix what they mean")
		}
	}
}

func (c *checker) firstSystemdSelector() string {
	check := func(list []string, path string) string {
		for i, s := range list {
			if sel, ok := parseSelector(s); ok && sel.group && strings.HasPrefix(sel.name, systemdPrefix) {
				return fmt.Sprintf("%s[%d]", path, i)
			}
		}

		return ""
	}

	for _, g := range c.doc.Spec.Groups {
		if p := check(g.Syscalls, "spec.groups["+g.Name+"]"); p != "" {
			return p
		}
	}

	for _, r := range c.doc.Spec.Rules {
		if p := check(r.Syscalls, r.at+".syscalls"); p != "" {
			return p
		}
	}

	return ""
}

func (c *checker) lintRules() {
	s := &c.doc.Spec
	tab := c.tabulate()

	for _, dg := range tab.downgraded {
		c.diag(SeverityInfo, CodeDowngrade, dg.path, dg.rule, "action %s is replaced by %s: the target kernel %s lacks it", dg.from, dg.to, c.t.kernelName())
	}

	listener := s.Runtime.ListenerPath != ""

	for i := range s.Rules {
		r := &s.Rules[i]

		if r.Action == "Notify" && !listener {
			c.diag(SeverityWarning, CodeNotifyListener, r.at+".action", r.Name,
				"Notify needs a supervisor: without runtime.listenerPath, OCI output has none and the call fails with ENOSYS")
		}

		if r.Action == "Errno" && r.AllowZero {
			if v, err := ParseErrno(r.ArgError, true); err == nil && v == 0 {
				c.diag(SeverityWarning, CodeErrnoZero, r.at+".argError", r.Name, "argError 0 makes the call succeed with return value 0 without running it")
			}
		}

		for j, sel := range r.Syscalls {
			if tab.empty[i] {
				break
			}

			if sl, ok := parseSelector(sel); ok && !sl.group && !sl.neg && !c.anyTarget(sl.name) {
				c.diag(SeverityInfo, CodeAbsentAtKernel, fmt.Sprintf("%s.syscalls[%d]", r.at, j), r.Name,
					"%s does not exist on the target architectures at the target kernel", sl.name)
			}
		}

		c.lintArgs(r)

		switch {
		case tab.empty[i]:
			c.diag(SeverityInfo, CodeAbsentAtKernel, r.at+".syscalls", r.Name, "no call of this rule exists on the target architectures at the target kernel")
		case !tab.wins[i] && c.overridesLayer(i):
			// lintLayers reports it as SP2030.
		case !tab.wins[i]:
			c.diag(SeverityWarning, CodeNeverWins, r.at, r.Name, "the rule never decides a verdict: %s", c.whyNeverWins(r))
		}
	}
}

// anyTarget reports whether a target architecture has the call at the target
// kernel.
func (c *checker) anyTarget(name string) bool {
	for _, a := range c.t.arches {
		if c.t.presentOn(a, name, false) {
			return true
		}
	}

	return false
}

func (c *checker) whyNeverWins(r *Rule) string {
	act, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)
	def, _ := buildAction(c.doc.Spec.DefaultAction, c.doc.Spec.DefaultArgError, false, c.doc.Spec.DefaultArgMessage, true)

	if act == def {
		return "its action is the default action"
	}

	return "every call it names is decided by a more restrictive rule or the default"
}

// lintArgs warns about widths that make a rule weaker than it reads: a deny
// rule that tests more bits than the kernel reads, with an operator that the
// bits the kernel ignores get past.
func (c *checker) lintArgs(r *Rule) {
	if len(r.MatchArgs) == 0 {
		return
	}

	act, _ := buildAction(r.Action, r.ArgError, r.AllowZero, r.ArgMessage, false)
	deny := act != seccomp.ActAllow && act != seccomp.ActLog

	ex := &expander{user: c.user, systemd: c.sdRelease}
	names := ex.eval(r.Syscalls, true)

	var wide []seccomp.Arch

	for _, a := range c.ruleArches(r) {
		if !is32bit(a) {
			wide = append(wide, a)
		}
	}

	if len(wide) == 0 {
		return
	}

	for _, e := range r.MatchArgs {
		var bypass, unknown, narrow []string

		for _, name := range sortedKeys(names) {
			if !slices.ContainsFunc(wide, func(a seccomp.Arch) bool { return c.t.presentOn(a, name, names[name]) }) {
				continue
			}

			dw, known, nargs := declaredWidth(name, e.Index)

			switch {
			case !known:
				unknown = append(unknown, name)

				continue
			case e.Index >= nargs:
				continue
			}

			w := e.Width
			if w == 0 {
				w = dw
			}

			switch {
			case deny && w == 64 && dw == 32 && slices.Contains([]string{opEqual, opLessThan, opLessEqual, opInRange}, e.Operator):
				bypass = append(bypass, name)
			case w == 32 && dw == 64:
				narrow = append(narrow, name)
			}
		}

		if len(bypass) > 0 {
			c.diag(SeverityWarning, CodeWidthBypass, e.at, r.Name,
				"argument %d of %s is read as 32 bits by the kernel, but this %s test of a deny rule compares 64: a caller can set the upper half, which the kernel ignores, to get past it; leave width unset",
				e.Index, listCalls(bypass), e.Operator)
		}

		if len(narrow) > 0 {
			c.diag(SeverityInfo, CodeWidthNarrow, e.at, r.Name,
				"argument %d of %s is 64 bits wide in the kernel, but width: 32 tests only the lower half", e.Index, listCalls(narrow))
		}

		if len(unknown) > 0 {
			c.diag(SeverityInfo, CodeWidthUnknown, e.at, r.Name,
				"the width of argument %d of %s is not in the table of declared widths; it is compared as 64 bits unless width says otherwise", e.Index, listCalls(unknown))
		}
	}
}
