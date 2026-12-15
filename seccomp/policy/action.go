package policy

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/tehmaze/bpf/seccomp"
)

// actionNames are the actions of the language, in the order of the
// documentation.
var actionNames = []string{"Allow", "Log", "Errno", "Trap", "Trace", "Notify", "KillThread", "KillProcess"}

// actionIssue is a problem with an action and the field it is about.
type actionIssue struct {
	field string
	code  string
	msg   string
}

// buildAction turns the fields of an action into a seccomp.Action. kind is
// "action" for a rule and "defaultAction" for the policy default, whose
// argument fields are named defaultArgError and defaultArgMessage.
func buildAction(name, argError string, allowZero bool, argMessage string, defaults bool) (seccomp.Action, []actionIssue) {
	errField, msgField := "argError", "argMessage"
	if defaults {
		errField, msgField = "defaultArgError", "defaultArgMessage"
	}

	var issues []actionIssue

	if !slices.Contains(actionNames, name) {
		return seccomp.ActKillProcess, unknownAction(name)
	}

	add := func(field, code, format string, args ...any) {
		issues = append(issues, actionIssue{field, code, fmt.Sprintf(format, args...)})
	}

	if name != "Errno" && argError != "" {
		add(errField, CodeActionArgs, "%s only applies to the action Errno", errField)
	}

	if name != "Errno" && allowZero {
		add("allowZero", CodeActionArgs, "allowZero only applies to the action Errno")
	}

	if name != "Trace" && argMessage != "" {
		add(msgField, CodeActionArgs, "%s only applies to the action Trace", msgField)
	}

	switch name {
	case "Allow":
		return seccomp.ActAllow, issues
	case "Log":
		return seccomp.ActLog, issues
	case "Trap":
		return seccomp.ActTrap, issues
	case "Notify":
		return seccomp.ActNotify, issues
	case "KillThread":
		return seccomp.ActKillThread, issues
	case "KillProcess":
		return seccomp.ActKillProcess, issues
	case "Errno":
		if argError == "" {
			add(errField, CodeActionArgs, "the action Errno needs %s, such as EPERM", errField)

			return seccomp.ActErrno(1), issues
		}

		v, err := ParseErrno(argError, allowZero)
		if err != nil {
			add(errField, CodeErrno, "%s: %v", errField, err)

			return seccomp.ActErrno(1), issues
		}

		return seccomp.ActErrno(v), issues
	case "Trace":
		var msg uint64

		if argMessage != "" {
			var err error
			if msg, err = strconv.ParseUint(argMessage, 0, 16); err != nil {
				add(msgField, CodeActionArgs, "%s must be an integer in 0..65535, not %q", msgField, argMessage)
			}
		}

		return seccomp.ActTrace(uint16(msg)), issues
	}

	return seccomp.ActKillProcess, issues
}

// unknownAction is the finding for an action name that is not one of ours.
func unknownAction(name string) []actionIssue {
	hint := actionHint(name)
	if hint == "" {
		return []actionIssue{{"", CodeAction, fmt.Sprintf("unknown action %q (known: %s)", name, joinNames(actionNames))}}
	}

	code := CodeAction
	if _, ok := tetragonActions[name]; ok {
		code = CodeTetragon
	}

	return []actionIssue{{"", code, fmt.Sprintf("unknown action %q: %s", name, hint)}}
}

func joinNames(names []string) string {
	out := ""

	for i, n := range names {
		if i > 0 {
			out += ", "
		}

		out += n
	}

	return out
}
