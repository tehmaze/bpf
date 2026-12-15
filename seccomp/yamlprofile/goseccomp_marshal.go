package yamlprofile

import (
	"cmp"
	"fmt"
	"math/bits"
	"slices"

	"github.com/tehmaze/bpf/seccomp"
)

// goOpNames is the operation name of each seccomp.Op that maps one to one.
var goOpNames = map[seccomp.Op]string{
	seccomp.OpEqual:        "Equal",
	seccomp.OpNotEqual:     "NotEqual",
	seccomp.OpGreaterThan:  "GreaterThan",
	seccomp.OpLessThan:     "LessThan",
	seccomp.OpGreaterEqual: "GreaterOrEqual",
	seccomp.OpLessEqual:    "LessOrEqual",
}

type goPolicyDoc struct {
	DefaultAction string       `yaml:"default_action"`
	Syscalls      []goGroupDoc `yaml:"syscalls"`
}

type goGroupDoc struct {
	Action   string      `yaml:"action"`
	Names    []string    `yaml:"names,omitempty"`
	WithArgs []goNameDoc `yaml:"names_with_args,omitempty"`
}

type goNameDoc struct {
	Name      string     `yaml:"name"`
	Arguments []goArgDoc `yaml:"arguments"`
}

type goArgDoc struct {
	Argument  uint8  `yaml:"argument"`
	Operation string `yaml:"operation"`
	Value     uint64 `yaml:"value"`
}

// goActionName is the name of an action in go-seccomp-bpf, or "" if it has
// none: the library knows no user notification, and its errno and trace
// actions have a fixed errno (EPERM) and message (0).
func goActionName(a seccomp.Action) string {
	for name, v := range goActions {
		if v == a {
			return name
		}
	}
	return ""
}

// MarshalGoSeccomp renders p as the YAML policy of
// github.com/elastic/go-seccomp-bpf for the architecture of p.
//
// The library takes the first group that matches a call, a Policy the most
// restrictive rule, so the groups are written from the most restrictive
// action to the least: that makes the first match the most restrictive one,
// and the two agree on every call. Rules with one action share a group;
// rules for one syscall and action are joined (a condition list per rule,
// ORed), and an unconditional rule absorbs the conditional ones of its
// syscall and action.
//
// The format cannot say everything a Policy can, and MarshalGoSeccomp
// returns an error wrapping [seccomp.ErrNotRepresentable] for:
//
//   - a policy with more than one architecture (the library builds for the
//     architecture of the process only), or one it has no tables for;
//   - a BadArchAction that differs from the default action (the library
//     gives calls from other architectures the default action);
//   - an action it does not have: notify, ERRNO with any errno but EPERM,
//     TRACE with a message;
//   - a width-32 condition other than equality;
//   - a policy without rules, which the library rejects.
//
// Conditions the library has no operation for are written as bit tests: a
// masked equality becomes BitsNotSet for the bits that must be clear and
// one BitsSet per bit that must be set (an exact translation, not a
// widening). A rule limited by [seccomp.Rule.Arches] away from p's
// architecture is left out. Names the library's tables lack, the newest
// system calls, make it reject the whole policy when it loads it.
func MarshalGoSeccomp(p *seccomp.Policy, opts GoSeccompEncodeOptions) ([]byte, error) {
	notRep := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{seccomp.ErrNotRepresentable}, args...)...)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if len(p.Arches) != 1 {
		return nil, notRep("go-seccomp-bpf builds a filter for one architecture, the policy has %d", len(p.Arches))
	}
	arch := p.Arches[0]
	if !goArches[arch] {
		return nil, notRep("go-seccomp-bpf has no tables for %v", arch)
	}
	if p.BadArchAction != p.DefaultAction {
		return nil, notRep("go-seccomp-bpf gives other architectures the default action %v, not %v", p.DefaultAction, p.BadArchAction)
	}
	def := goActionName(p.DefaultAction)
	if def == "" {
		return nil, notRep("default action %v", p.DefaultAction)
	}

	type call struct {
		name   string
		action seccomp.Action
		conds  [][]goArgDoc // nil entry: unconditional
		always bool
	}
	calls := map[string]*call{}
	var order []string
	for i, r := range p.Rules {
		if len(r.Arches) > 0 && !slices.Contains(r.Arches, arch) {
			continue
		}
		if goActionName(r.Action) == "" {
			return nil, notRep("rule %d (%s): action %v", i, r.Syscall, r.Action)
		}
		if _, ok := arch.Syscall(r.Syscall); !ok {
			continue // a rule for a call the architecture lacks never matches
		}
		args, err := goArguments(r.Conds, arch)
		if err != nil {
			return nil, fmt.Errorf("%w: rule %d (%s): %w", seccomp.ErrNotRepresentable, i, r.Syscall, err)
		}
		k := fmt.Sprintf("%08x/%s", uint32(r.Action), r.Syscall)
		c := calls[k]
		if c == nil {
			c = &call{name: r.Syscall, action: r.Action}
			calls[k] = c
			order = append(order, k)
		}
		if len(args) == 0 {
			c.always = true
		} else {
			c.conds = append(c.conds, args)
		}
	}
	if len(calls) == 0 {
		return nil, notRep("go-seccomp-bpf rejects a policy without syscalls")
	}

	byAction := map[seccomp.Action][]*call{}
	var actions []seccomp.Action
	for _, k := range order {
		c := calls[k]
		if _, ok := byAction[c.action]; !ok {
			actions = append(actions, c.action)
		}
		byAction[c.action] = append(byAction[c.action], c)
	}
	slices.SortFunc(actions, seccomp.MoreRestrictive)

	doc := goPolicyDoc{DefaultAction: def}
	for _, a := range actions {
		g := goGroupDoc{Action: goActionName(a)}
		list := byAction[a]
		slices.SortFunc(list, func(x, y *call) int { return cmp.Compare(x.name, y.name) })
		for _, c := range list {
			if c.always {
				g.Names = append(g.Names, c.name)
				continue
			}
			// Equal condition lists give the same text; keep one.
			seen := map[string]bool{}
			for _, args := range c.conds {
				key := fmt.Sprint(args)
				if seen[key] {
					continue
				}
				seen[key] = true
				g.WithArgs = append(g.WithArgs, goNameDoc{Name: c.name, Arguments: args})
			}
		}
		doc.Syscalls = append(doc.Syscalls, g)
	}
	var v any = doc
	if !opts.Bare {
		v = struct {
			Seccomp goPolicyDoc `yaml:"seccomp"`
		}{doc}
	}
	return encodeYAML(v)
}

// goArguments translates the conditions of one rule into the library's
// argument conditions, which are all ANDed.
func goArguments(conds []seccomp.Cond, arch seccomp.Arch) ([]goArgDoc, error) {
	narrow := arch == seccomp.ArchI386 || arch == seccomp.ArchARM
	var out []goArgDoc
	for _, c := range conds {
		w32 := c.Width == 32 || narrow
		value, two := c.Value, c.ValueTwo
		if w32 {
			value, two = value&0xffffffff, two&0xffffffff
		}
		var mask, want uint64
		isMask := false
		switch {
		case c.Op == seccomp.OpMaskedEqual:
			mask, want, isMask = value, two&value, true
		case c.Width == 32 && !narrow:
			if c.Op != seccomp.OpEqual {
				return nil, fmt.Errorf("a 32-bit-wide condition with operator %d has no form", c.Op)
			}
			// Low word equal, high word ignored: every bit of the low word.
			mask, want, isMask = 0xffffffff, value, true
		}
		if isMask {
			if zeros := mask &^ want; zeros != 0 {
				out = append(out, goArgDoc{Argument: c.Arg, Operation: "BitsNotSet", Value: zeros})
			}
			for rest := want; rest != 0; rest &= rest - 1 {
				out = append(out, goArgDoc{Argument: c.Arg, Operation: "BitsSet", Value: uint64(1) << bits.TrailingZeros64(rest)})
			}
			continue
		}
		switch {
		default:
			name, ok := goOpNames[c.Op]
			if !ok {
				return nil, fmt.Errorf("unknown operator %d", c.Op)
			}
			out = append(out, goArgDoc{Argument: c.Arg, Operation: name, Value: value})
		}
	}
	return out, nil
}
