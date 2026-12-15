package policy

import (
	"fmt"
	"strings"
)

// The language follows Tetragon's TracingPolicy where the meaning is the
// same and has no aliases: a Tetragon spelling that this language does not
// use is an error whose message says what to write, or why seccomp has no
// equivalent. The tables are the ones of the Phase 12 spec, section 8.

// tetragonFields are field names of a TracingPolicy that this language does
// not have, with what to say about each.
var tetragonFields = map[string]string{
	"selectors":              "Tetragon's selectors are first-match; rules here have no order and the most restrictive action wins, so write rules",
	"kprobes":                "seccomp sees system calls only; write rules with syscalls",
	"tracepoints":            "seccomp sees system calls only; write rules with syscalls",
	"uprobes":                "seccomp sees system calls only; write rules with syscalls",
	"call":                   "write the system call in syscalls, such as syscalls: [write]",
	"syscall":                "write the system call in syscalls, such as syscalls: [write]",
	"lists":                  `write groups: {"@name": [...]} and refer to @name`,
	"matchActions":           "a seccomp filter returns exactly one value; write action and the arg* fields on the rule",
	"argSig":                 "seccomp has no signal argument; Trap always delivers SIGSYS",
	"args":                   "arguments have no declared types here; the width of a comparison comes from the syscall table (matchArgs index and width)",
	"matchBinaries":          "seccomp does not see which binary runs; compile one policy per workload",
	"matchNamespaces":        "seccomp does not see namespaces",
	"matchNamespaceChanges":  "seccomp does not see namespaces",
	"matchCapabilities":      "seccomp does not see capabilities; compile one policy per capability set",
	"matchCapabilityChanges": "seccomp does not see capabilities",
	"matchPIDs":              "seccomp does not see process IDs",
	"matchReturnArgs":        "a seccomp filter runs before the call and sees no return value",
	"matchReturnActions":     "a seccomp filter runs before the call and sees no return value",
	"returnArg":              "a seccomp filter runs before the call and sees no return value",
	"matchCEL":               "seccomp has no expression language",
}

// tetragonActions maps Tetragon action names to the hint for ours.
var tetragonActions = map[string]string{
	"Override":       "write Errno with argError: the call is skipped and returns that error",
	"Sigkill":        "write KillProcess; seccomp kills with SIGSYS semantics and the call never runs",
	"Signal":         "write Trap: the call is skipped and SIGSYS is delivered",
	"Post":           "write Log: it writes an audit record and allows the call",
	"NoPost":         "write Allow",
	"NotifyEnforcer": "write Errno or KillProcess: seccomp is itself the enforcer",
	"Sigstop":        "seccomp cannot stop a process; write Trap or KillProcess",
	"Followfd":       "seccomp has no file descriptor tracking",
	"Unfollowfd":     "seccomp has no file descriptor tracking",
	"Copyfd":         "seccomp has no file descriptor tracking",
	"GetUrl":         "seccomp cannot make requests",
	"DnsLookup":      "seccomp cannot make requests",
	"TrackSock":      "seccomp has no socket tracking",
	"UntrackSock":    "seccomp has no socket tracking",
	"FsLeakFlag":     "seccomp has no equivalent",
}

// tetragonOperators maps the operator spellings of Tetragon that we do not
// use to the hint for ours.
var tetragonOperators = map[string]string{
	"GT":          "write GreaterThan",
	"LT":          "write LessThan",
	"Prefix":      "seccomp cannot read strings or paths: a filter sees register values only",
	"Postfix":     "seccomp cannot read strings or paths: a filter sees register values only",
	"SubString":   "seccomp cannot read strings or paths: a filter sees register values only",
	"NotPrefix":   "seccomp cannot read strings or paths: a filter sees register values only",
	"NotPostfix":  "seccomp cannot read strings or paths: a filter sees register values only",
	"FileType":    "seccomp cannot read files or paths: a filter sees register values only",
	"NotFileType": "seccomp cannot read files or paths: a filter sees register values only",
	"SPort":       "seccomp cannot read socket addresses: a filter sees register values only",
	"DPort":       "seccomp cannot read socket addresses: a filter sees register values only",
	"NotSPort":    "seccomp cannot read socket addresses: a filter sees register values only",
	"NotDPort":    "seccomp cannot read socket addresses: a filter sees register values only",
	"SAddr":       "seccomp cannot read socket addresses: a filter sees register values only",
	"DAddr":       "seccomp cannot read socket addresses: a filter sees register values only",
	"NotSAddr":    "seccomp cannot read socket addresses: a filter sees register values only",
	"NotDAddr":    "seccomp cannot read socket addresses: a filter sees register values only",
	"Protocol":    "seccomp cannot read socket protocols: write Equal on the protocol argument of socket",
	"Family":      "seccomp cannot read socket families of existing sockets: write Equal on the family argument of socket",
	"State":       "seccomp has no socket state",
	"InMap":       "seccomp has no maps of values",
	"NotInMap":    "seccomp has no maps of values",
	"In":          "write Equal",
	"NotIn":       "write NotEqual",
	"AnyBitSet":   "write Mask: it means any bit of the values is set",
}

// actionHint explains an action name that is not one of ours. It returns
// "" when nothing is known about the spelling beyond the list of valid
// names.
func actionHint(name string) string {
	if h, ok := tetragonActions[name]; ok {
		return h
	}

	for _, a := range actionNames {
		if strings.EqualFold(a, name) && a != name {
			return fmt.Sprintf("action names are written in PascalCase: %s", a)
		}
	}

	// kebab-case or snake_case spellings of ours.
	norm := strings.NewReplacer("-", "", "_", "").Replace(name)
	for _, a := range actionNames {
		if strings.EqualFold(a, norm) {
			return fmt.Sprintf("action names are written in PascalCase: %s", a)
		}
	}

	return ""
}

// selectorHint explains a selector that is not valid because it uses a
// spelling of another language.
func selectorHint(sel string) string {
	name := strings.TrimPrefix(sel, "!")

	switch {
	case strings.HasPrefix(name, "sys_"):
		return fmt.Sprintf("syscall names are written without the sys_ prefix: %s", strings.TrimPrefix(name, "sys_"))
	case strings.HasPrefix(name, "__x64_sys_"), strings.HasPrefix(name, "__arm64_sys_"):
		return "syscall names are written without the kernel's prefix, such as write"
	case strings.HasPrefix(name, "list:"):
		return fmt.Sprintf("groups are written @name: %s", "@"+strings.TrimPrefix(name, "list:"))
	}

	return ""
}
