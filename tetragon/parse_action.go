package tetragon

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// rateLimitScopes are the values of rateLimitScope (selectors/kernel.go
// actionRateLimitScope).
var rateLimitScopes = []string{"thread", "process", "global"}

// actions reads matchActions or matchReturnActions.
func (p *parser) actions(n *yaml.Node, path string, h *hookCtx, ret bool) []Action {
	items, ok := p.sequence(n, path)
	if !ok {
		return nil
	}

	if len(items) > maxActions {
		p.errorf(CodeLimit, p.resolve(n), path, "a selector supports up to %d actions, found %d", maxActions, len(items))
	}

	var out []Action

	for i, it := range items {
		if a, ok := p.action(it, at(path, i), h, ret); ok {
			out = append(out, a)
		}
	}

	return out
}

func (p *parser) action(n *yaml.Node, path string, h *hookCtx, ret bool) (Action, bool) {
	o := p.object(n, path, schemaAction)
	if o == nil {
		return Action{}, false
	}

	a := Action{Pos: p.pos(o.node)}

	nameEntry, ok := o.get("action")
	if !ok || p.isNull(nameEntry.val) {
		p.errorf(CodeRequired, o.node, join(path, "action"), "action is required")

		return a, false
	}

	def, written, ok := p.actionName(nameEntry, join(path, "action"))
	if !ok {
		return a, false
	}

	a.Name, a.Written = def.name, written

	good := true

	var (
		set = map[string]bool{}
		url string
	)

	for _, e := range o.entries {
		if p.isNull(e.val) || e.name == "action" {
			continue
		}

		fpath := join(path, e.name)
		set[e.name] = true

		switch e.name {
		case "argUrl":
			var ok bool

			url, ok = p.str(e.val, fpath)
			a.ArgURL, good = url, good && ok
		case "argFqdn":
			var ok bool

			a.ArgFqdn, ok = p.str(e.val, fpath)
			good = good && ok
		case "argError":
			v, ok := p.integer(e.val, fpath, math.MinInt32, math.MaxInt32)
			a.ArgError, good = int32(v), good && ok
		case "argSig":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			a.ArgSig, good = uint32(v), good && ok
		case "argSock":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			a.ArgSock, good = uint32(v), good && ok
		case "argIndex":
			v, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			a.ArgIndex, good = uint32(v), good && ok
		case "argValue":
			v, ok := p.unsignedInteger(e.val, fpath, p.limits.argValueBits)
			a.ArgValue, good = v, good && ok
		case "argFd", "argName":
			// The v1.7.1 fd actions; the model has no field for them.
			_, ok := p.integer(e.val, fpath, 0, math.MaxInt32)
			good = good && ok
		case "argRegs":
			var ok bool

			a.ArgRegs, _, ok = p.strings(e.val, fpath)
			good = good && ok
		case "argNewSymbol":
			var ok bool

			a.ArgNewSymbol, ok = p.str(e.val, fpath)
			good = good && ok
		case "sopath":
			var ok bool

			a.Sopath, ok = p.str(e.val, fpath)
			good = good && ok
		case "argNewAddr":
			var ok bool

			a.ArgNewAddr, ok = p.unsignedInteger(e.val, fpath, 64)
			good = good && ok
		case "argNewOffset":
			var ok bool

			a.ArgNewOffset, ok = p.integer(e.val, fpath, math.MinInt64, math.MaxInt64)
			good = good && ok
		case "rateLimit":
			var ok bool

			a.RateLimit, ok = p.str(e.val, fpath)
			good = good && ok
		case "rateLimitScope":
			var ok bool

			a.RateLimitScope, ok = p.str(e.val, fpath)
			good = good && ok
		case "kernelStackTrace":
			a.KernelStackTrace, _ = p.boolean(e.val, fpath)
		case "userStackTrace":
			a.UserStackTrace, _ = p.boolean(e.val, fpath)
		case "imaHash":
			a.ImaHash, _ = p.boolean(e.val, fpath)
		case "state":
			// Only UpdateState reads it, and that action is not supported.
		}
	}

	if !good {
		return a, false
	}

	return a, p.checkAction(&a, o, path, h, ret, def, set)
}

// actionName resolves an action name the way ActionTypeFromString does: ignoring
// case. The CRD enum is case-sensitive, so a different spelling warns.
func (p *parser) actionName(e entry, path string) (*actionDef, string, bool) {
	written, ok := p.str(e.val, path)
	if !ok {
		return nil, "", false
	}

	n := p.resolve(e.val)

	def, found := actionByLower[strings.ToLower(written)]

	if found && def.in&p.rel == 0 {
		p.errorf(CodeAction, n, path, "action %s is not part of Tetragon %s (%s); use one of %s",
			def.crdName(), p.release, def.removedNote(p.release), strings.Join(actionSpellings(p.release), ", "))

		return nil, written, false
	}

	if !found {
		msg := "unknown action " + strconv.Quote(written)

		if near := closest(strings.ToLower(written), lowerAll(actionSpellings(p.release))); near != "" {
			msg += "; did you mean " + strconv.Quote(actionByLower[near].crdName()) + "?"
		} else {
			msg += "; use one of " + strings.Join(actionSpellings(p.release), ", ")
		}

		p.errorf(CodeAction, n, path, "%s", msg)

		return nil, written, false
	}

	if written != def.crdName() {
		p.warnf(CodeAction, n, path,
			"action spelling %q is accepted by Tetragon's matcher but not by the CRD schema; write %q", written, def.crdName())
	}

	if def.deprecated&p.rel != 0 {
		p.warnf(CodeAction, n, path, "action %s is %s", def.crdName(), def.note)
	}

	return def, written, true
}

func lowerAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}

	return out
}

// crdName is the spelling of the action in the CRD enum.
func (d *actionDef) crdName() string {
	if d.crd != "" {
		return d.crd
	}

	return string(d.name)
}

// removedNote says what happened to an action the selected release does not
// have.
func (d *actionDef) removedNote(rel Release) string {
	others := releasesIn(d.in)
	if len(others) == 0 {
		return "unknown"
	}

	if releaseRank(others[0]) < releaseRank(rel) {
		return "new in " + string(others[0])
	}

	return "removed after " + string(others[0])
}

// checkAction validates the arguments the action needs.
func (p *parser) checkAction(a *Action, o *object, path string, h *hookCtx, ret bool, def *actionDef, set map[string]bool) bool {
	good := true
	n := o.node

	switch a.Name {
	case ActionUpdateState:
		p.unsupported(n, path, "the UpdateState action needs spec.state, which is not supported yet")

		return false
	case ActionFollowFd, ActionUnfollowFd, ActionCopyFd:
		p.warnf(CodeUnsupported, n, path, "%s is not evaluated: it changes the file names Tetragon keeps for file descriptors, so a later match on an fd argument can differ", def.crdName())
	}

	switch a.Name {
	case ActionPost:
	default:
		if a.RateLimit != "" {
			p.errorf(CodeActionArgs, o.byName["rateLimit"].val, join(path, "rateLimit"),
				"rate limiting can only be applied to the Post action, not %s", def.crdName())

			good = false
		}

		if set["imaHash"] && a.ImaHash {
			p.warnf(CodeActionArgs, o.byName["imaHash"].val, join(path, "imaHash"), "imaHash is only used by the Post action")
		}
	}

	if h.hook.Kind == HookLSM && !p.checkLSMAction(a, n, path) {
		good = false
	}

	if h.hook.Kind == HookUSDT && !p.checkUSDTAction(a, n, path) {
		good = false
	}

	if a.ImaHash && h.hook.Kind != HookLSM {
		p.warnf(CodeActionArgs, o.byName["imaHash"].val, join(path, "imaHash"), "imaHash only applies to LSM hooks; it is ignored on a %s", h.hook.Kind)
	}

	if (a.KernelStackTrace || a.UserStackTrace) && a.Name != ActionPost && h.hook.Kind == HookKprobe && !ret {
		p.errorf(CodeActionArgs, n, path,
			"kernelStackTrace and userStackTrace can only be used with the Post action, not %s", def.crdName())

		good = false
	}

	if a.RateLimit != "" && a.Name == ActionPost {
		if err := checkRateLimit(a.RateLimit); err != "" {
			p.errorf(CodeActionArgs, o.byName["rateLimit"].val, join(path, "rateLimit"), "%s", err)

			good = false
		}

		if a.RateLimitScope != "" && !slices.Contains(rateLimitScopes, a.RateLimitScope) {
			p.errorf(CodeActionArgs, o.byName["rateLimitScope"].val, join(path, "rateLimitScope"),
				"rateLimitScope %q is invalid; use one of %s", a.RateLimitScope, strings.Join(rateLimitScopes, ", "))

			good = false
		}
	} else if a.RateLimitScope != "" {
		p.warnf(CodeActionArgs, o.byName["rateLimitScope"].val, join(path, "rateLimitScope"), "rateLimitScope has no effect without rateLimit on a Post action")
	}

	switch a.Name {
	case ActionOverride:
		good = p.checkOverride(a, o, path, h, ret, set) && good
	case ActionSignal:
		if !set["argSig"] {
			p.warnf(CodeActionArgs, n, path, "Signal without argSig sends signal 0, which does nothing")
		}
	case ActionGetURL:
		if a.ArgURL == "" {
			p.warnf(CodeActionArgs, n, path, "GetUrl without argUrl requests nothing")
		}
	case ActionDNSLookup:
		if a.ArgFqdn == "" {
			p.warnf(CodeActionArgs, n, path, "DnsLookup without argFqdn looks nothing up")
		}
	case ActionNotifyEnforcer:
		if !h.spec.enforcers {
			p.errorf(CodeActionArgs, n, path, "NotifyEnforcer needs spec.enforcers, which this policy does not define")

			good = false
		}
	case ActionSet:
		switch {
		case h.hook.Kind == HookUSDT:
			good = p.checkUSDTSet(a, o, path, h) && good
		case h.hook.Kind != HookUprobe:
			p.warnf(CodeActionArgs, n, path, "the Set action writes registers of uprobes and USDT probes; it does nothing on a %s", h.hook.Kind)
		case p.rel&relV17X != 0:
			p.warnf(CodeRelease, n, path, "Tetragon %s reports the Set action on a uprobe and does not change the argument; v1.8.0 does", p.release)
		}
	}

	if h.hook.Kind == HookUprobe && a.Name != ActionOverride && set["argRegs"] {
		p.warnf(CodeActionArgs, o.byName["argRegs"].val, join(path, "argRegs"), "argRegs is only used by the Override action; it is ignored on %s", def.crdName())
	}

	if h.hook.Kind != HookUprobe {
		for _, name := range []string{"argRegs", "argNewSymbol", "argNewAddr", "argNewOffset", "sopath"} {
			if set[name] {
				p.warnf(CodeActionArgs, o.byName[name].val, join(path, name), "%s only applies to uprobes; it is ignored on a %s", name, h.hook.Kind)
			}
		}
	}

	return good
}

// checkLSMAction applies isValidLsmSelectors (sensors/tracing/genericlsm.go):
// an LSM hook accepts Post, NoPost, Sigkill, Signal and Override, and a Post
// without stack traces. UpdateState is rejected by the caller beforehand.
func (p *parser) checkLSMAction(a *Action, n *yaml.Node, path string) bool {
	switch a.Name { //nolint:exhaustive // every other action is refused.
	case ActionPost:
		if a.KernelStackTrace || a.UserStackTrace {
			p.errorf(CodeActionArgs, n, path, "stacktrace actions are not supported on LSM hooks")

			return false
		}
	case ActionNoPost, ActionSigkill, ActionSignal, ActionOverride:
	default:
		p.errorf(CodeActionArgs, n, path, "the %s action is not supported on LSM hooks; use Post, NoPost, Sigkill, Signal or Override", a.Name)

		return false
	}

	return true
}

// checkOverride applies the load-time rule of validateOverride
// (sensors/tracing/generickprobe.go): Override works on system calls and on
// security_ functions only.
func (p *parser) checkOverride(a *Action, o *object, path string, h *hookCtx, ret bool, set map[string]bool) bool {
	good := true

	if h.hook.Kind == HookUprobe {
		// A uprobe has no return value to replace: Tetragon maps Override to
		// its register-change action, which both releases attempt and which
		// needs the kernel's uprobe register-change support. Tetragon refuses
		// to load the policy when the kernel lacks that support, and the policy
		// alone does not say whether the target kernel has it.
		p.warnf(CodeActionArgs, o.node, path, "Override on a uprobe changes registers and needs the kernel's uprobe register-change support; Tetragon refuses the policy when the kernel lacks it")

		return good
	}

	if h.hook.Kind == HookUSDT {
		p.warnf(CodeActionArgs, o.node, path, "Override does nothing on a USDT probe; Tetragon reports it in the event")

		return good
	}

	if !set["argError"] {
		p.warnf(CodeActionArgs, o.node, path, "Override without argError makes the call return 0")
	}

	if h.hook.Kind == HookLSM {
		// An LSM hook returns the error to the kernel, whatever the hook.
		return good
	}

	if h.hook.Kind != HookKprobe {
		p.warnf(CodeActionArgs, o.node, path, "Override only applies to kprobes on system calls and security_ functions")

		return good
	}

	if ret {
		return good
	}

	for _, call := range h.hook.Calls {
		if strings.HasPrefix(call, "security_") || h.hook.Syscall {
			continue
		}

		p.errorf(CodeActionArgs, o.node, path,
			"Override can only be used with system calls and security_ functions; %s is neither (set syscall: true for a system call)", call)

		good = false

		break
	}

	return good
}

// checkRateLimit reads rateLimit like parseRateLimit: seconds by default, or
// a number with an s, m or h suffix. It returns a problem, or "".
func checkRateLimit(s string) string {
	digits := s

	switch s[len(s)-1] {
	case 's', 'S', 'm', 'M', 'h', 'H':
		if len(s) == 1 {
			return "rateLimit " + strconv.Quote(s) + " has no number"
		}

		digits = s[:len(s)-1]
	}

	if _, err := strconv.ParseUint(digits, 10, 32); err != nil {
		return "rateLimit " + strconv.Quote(s) + " is invalid: write seconds, or a number with an s, m or h suffix"
	}

	return ""
}
