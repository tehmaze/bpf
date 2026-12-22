package tetragon

import (
	"math"

	"go.yaml.in/yaml/v3"
)

// maxUSDTArgs is the number of arguments of a USDT probe Tetragon has room for
// (elf.UsdtSpec).
const maxUSDTArgs = 12

// usdt reads one entry of spec.usdts. Its fields are those of UsdtSpec: the
// binary or library, the provider and name of the probe, and the message, args,
// selectors and tags of a kprobe. The index of an argument counts the arguments
// of the probe.
func (p *parser) usdt(n *yaml.Node, path string, index int, sc *specCtx) *Hook {
	o := p.object(n, path, schemaUSDT)
	if o == nil {
		return nil
	}

	h := &Hook{Kind: HookUSDT, Index: index, Pos: p.pos(o.node)}

	var selectorsNode *yaml.Node

	for _, e := range o.entries {
		if p.isNull(e.val) {
			continue
		}

		fpath := join(path, e.name)

		switch e.name {
		case "path":
			h.Path, _ = p.str(e.val, fpath)
		case "provider":
			h.Provider, _ = p.str(e.val, fpath)
		case "name":
			h.Probe, _ = p.str(e.val, fpath)
		case "message":
			h.Message = p.message(e.val, fpath)
		case "args":
			h.Args = p.hookArgs(e.val, fpath, HookUSDT, false)
		case "btfPath":
			p.str(e.val, fpath)
			p.notEvaluated(h, e, fpath, "an argument with resolve has the value the event gives it")
		case "tags":
			h.Tags = p.tags(e.val, fpath)
		case "selectors":
			selectorsNode = e.val
		}
	}

	p.requireFields(o, path, "path", "provider", "name")

	if len(h.Args) > maxHookArgs {
		p.errorf(CodeLimit, o.byName["args"].val, join(path, "args"), "a hook supports at most %d arguments, found %d", maxHookArgs, len(h.Args))
	}

	if p.rel&relV17X != 0 {
		p.usdtStrings(o, path, h)
	}

	if selectorsNode != nil {
		h.Selectors = p.selectors(selectorsNode, join(path, "selectors"), &hookCtx{hook: h, path: path, spec: sc})
	}

	return h
}

// usdtStrings reports a second string argument, which Tetragon v1.7 refuses.
func (p *parser) usdtStrings(o *object, path string, h *Hook) {
	n := 0

	for _, a := range h.Args {
		if a.Type == "string" {
			n++
		}
	}

	if n > 1 {
		p.errorf(CodeRelease, o.byName["args"].val, join(path, "args"),
			"Tetragon %s reads at most one string argument of a USDT probe, found %d; v1.8.0 reads more", p.release, n)
	}
}

// checkUSDTAction reports the actions a release refuses on a USDT probe.
func (p *parser) checkUSDTAction(a *Action, n *yaml.Node, path string) bool {
	switch a.Name { //nolint:exhaustive // the other actions are accepted.
	case ActionGetURL, ActionDNSLookup:
		if p.rel != relV170 {
			p.errorf(CodeActionArgs, n, path, "the %s action is not supported on USDT probes from Tetragon v1.7.1 on", a.Name)

			return false
		}
	case ActionNotifyEnforcer, ActionCleanupEnforcerNotification:
		if p.rel == relV180 {
			p.errorf(CodeActionArgs, n, path, "the %s action is not supported on USDT probes from Tetragon v1.8.0 on", a.Name)

			return false
		}
	}

	return true
}

// checkUSDTSet checks the argument and the value of a Set on a USDT probe.
// argIndex counts the args of the policy, not the arguments of the probe.
// Whether that argument is 4 bytes in memory, as Tetragon requires, depends on
// the binary. Tetragon checks the first Set of a hook only, so a later one that is
// wrong loads.
func (p *parser) checkUSDTSet(a *Action, o *object, path string, h *hookCtx) bool {
	report := p.errorf
	loads := ""

	if h.hasSet {
		report = p.warnf
		loads = "; Tetragon loads the policy, because it checks the first Set of a hook only"
	}

	good := true

	if int(a.ArgIndex) >= len(h.hook.Args) {
		report(CodeArgIndex, o.node, path, "argIndex %d of Set is out of bounds: the hook has %d args%s", a.ArgIndex, len(h.hook.Args), loads)

		good = h.hasSet
	}

	if a.ArgValue > math.MaxUint32 {
		report(CodeActionArgs, o.node, path, "argValue %d of Set does not fit in the 4 bytes it writes on a USDT probe%s", a.ArgValue, loads)

		good = good && h.hasSet
	}

	h.hasSet = true

	return good
}
