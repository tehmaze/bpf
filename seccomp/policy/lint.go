package policy

import (
	"fmt"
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

	sortDiags(c.diags)

	return c.diags
}

func (c *checker) lintTarget() {
	var arches []string
	for _, a := range c.t.arches {
		arches = append(arches, a.String())
	}

	kernel := "latest"
	if !c.t.kernel.IsZero() {
		kernel = c.t.kernel.String()
	}

	c.diag(SeverityInfo, CodeTarget, "spec", "", "effective target: architectures %s, kernel %s, action fallback %s",
		strings.Join(arches, ", "), kernel, fallbackName(c.t.fallback))
}

func fallbackName(f seccomp.ActionFallback) string {
	if f == seccomp.FallbackDowngrade {
		return "Downgrade"
	}

	return "Error"
}

func (c *checker) lintSpec() {
	s := &c.doc.Spec

	if s.BadArchAction == "" || s.BadArchAction == "KillThread" {
		path := "spec.badArchAction"
		if s.BadArchAction == "" {
			path = "spec"
		}

		c.diag(SeverityWarning, CodeBadArchKillThread, path, "", "badArchAction is KillThread; KillProcess also stops the other threads of a process that switches ABI")
	}

	if s.UnknownSyscallsArgError != "" {
		c.diag(SeverityInfo, CodeUnknownSyscallsInfo, "spec.unknownSyscallsArgError", "",
			"OCI and Docker output leave unknownSyscallsArgError to the runtime (runc adds the same stub); raw BPF output applies it")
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
		c.diag(SeverityInfo, CodeDowngrade, dg.path, dg.rule, "action %s is replaced by %s: the target kernel %s lacks it", dg.from, dg.to, c.t.kernel)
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

		switch {
		case tab.empty[i]:
			c.diag(SeverityInfo, CodeAbsentAtKernel, r.at+".syscalls", r.Name, "no call of this rule exists on the target architectures at the target kernel")
		case !tab.wins[i]:
			c.diag(SeverityWarning, CodeNeverWins, r.at, r.Name, "the rule never decides a verdict: %s", c.whyNeverWins(r))
		}
	}
}

// anyTarget reports whether a target architecture has the call at the target
// kernel.
func (c *checker) anyTarget(name string) bool {
	for _, a := range c.t.arches {
		if presentOn(a, name, false, c.t.kernel) {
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
