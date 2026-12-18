package seccomp

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// errnoEPERM is the errno OCI uses when errnoRet is absent.
const errnoEPERM = 1

// ociSeccomp is the LinuxSeccomp object of the OCI runtime spec.
type ociSeccomp struct {
	DefaultAction    string       `json:"defaultAction"`
	DefaultErrnoRet  *uint        `json:"defaultErrnoRet,omitempty"`
	Architectures    []string     `json:"architectures,omitempty"`
	Flags            []string     `json:"flags,omitempty"`
	ListenerPath     string       `json:"listenerPath,omitempty"`
	ListenerMetadata string       `json:"listenerMetadata,omitempty"`
	Syscalls         []ociSyscall `json:"syscalls,omitempty"`
}

type ociSyscall struct {
	Names    []string `json:"names"`
	Action   string   `json:"action"`
	ErrnoRet *uint    `json:"errnoRet,omitempty"`
	Args     []ociArg `json:"args,omitempty"`
}

type ociArg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo,omitempty"`
	Op       string `json:"op"`
}

var ociOps = map[string]Op{
	"SCMP_CMP_NE":        OpNotEqual,
	"SCMP_CMP_LT":        OpLessThan,
	"SCMP_CMP_LE":        OpLessEqual,
	"SCMP_CMP_EQ":        OpEqual,
	"SCMP_CMP_GE":        OpGreaterEqual,
	"SCMP_CMP_GT":        OpGreaterThan,
	"SCMP_CMP_MASKED_EQ": OpMaskedEqual,
}

var ociOpNames = func() map[Op]string {
	m := map[Op]string{}
	for n, o := range ociOps {
		m[o] = n
	}
	return m
}()

// ociAction converts an OCI action name and errnoRet to an [Action].
// errno ERRNO defaults to EPERM, TRACE to 0 (no message); errnoRet is an
// error for any other action, as the spec demands.
func ociAction(name string, errnoRet *uint) (Action, error) {
	ret := func(def uint) (uint16, error) {
		v := def
		if errnoRet != nil {
			v = *errnoRet
		}
		if v > 0xffff {
			return 0, fmt.Errorf("errnoRet %d does not fit in 16 bits", v)
		}
		return uint16(v), nil
	}
	var a Action
	switch name {
	case "SCMP_ACT_KILL", "SCMP_ACT_KILL_THREAD":
		a = ActKillThread
	case "SCMP_ACT_KILL_PROCESS":
		a = ActKillProcess
	case "SCMP_ACT_TRAP":
		a = ActTrap
	case "SCMP_ACT_NOTIFY":
		a = ActNotify
	case "SCMP_ACT_LOG":
		a = ActLog
	case "SCMP_ACT_ALLOW":
		a = ActAllow
	case "SCMP_ACT_ERRNO":
		v, err := ret(errnoEPERM)
		if err != nil {
			return 0, err
		}
		return ActErrno(v), nil
	case "SCMP_ACT_TRACE":
		v, err := ret(0)
		if err != nil {
			return 0, err
		}
		return ActTrace(v), nil
	case "":
		return 0, fmt.Errorf("missing action")
	default:
		return 0, fmt.Errorf("unknown action %q", name)
	}
	if errnoRet != nil {
		return 0, fmt.Errorf("errnoRet is not valid for action %s", name)
	}
	return a, nil
}

func ociArgs(args []ociArg) ([]Cond, error) {
	var conds []Cond
	for _, a := range args {
		op, ok := ociOps[a.Op]
		if !ok {
			return nil, fmt.Errorf("unknown comparison operator %q", a.Op)
		}
		if a.Index > 5 {
			return nil, fmt.Errorf("argument index %d out of range 0..5", a.Index)
		}
		conds = append(conds, Cond{Arg: uint8(a.Index), Op: op, Value: a.Value, ValueTwo: a.ValueTwo})
	}
	return conds, nil
}

// ociRules expands one syscalls[] entry into rules, one per name.
func ociRules(names []string, action string, errnoRet *uint, args []ociArg) ([]Rule, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("syscall entry has no names")
	}
	act, err := ociAction(action, errnoRet)
	if err != nil {
		return nil, err
	}
	conds, err := ociArgs(args)
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, 0, len(names))
	for _, n := range names {
		if n == "" {
			return nil, fmt.Errorf("empty syscall name")
		}
		rules = append(rules, Rule{Syscall: n, Action: act, Conds: slices.Clone(conds)})
	}
	return rules, nil
}

func ociArches(names []string) ([]Arch, error) {
	var out []Arch
	for _, n := range names {
		a, err := ParseArch(n)
		if err != nil {
			return nil, fmt.Errorf("unsupported architecture %q", n)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// ParseOCI parses the seccomp object of an OCI runtime-spec config.json
// (LinuxSeccomp, https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#seccomp).
//
// SCMP_ACT_ERRNO without errnoRet becomes ERRNO(EPERM), as the spec says;
// SCMP_ACT_TRACE without errnoRet carries message 0. errnoRet or
// defaultErrnoRet on any other action is an error, as are unknown actions,
// operators and architectures (including architectures this package has no
// syscall tables for, such as ppc64le). The result has BadArchAction zero
// (kill thread), which is libseccomp's default, and Arches in the order
// listed; if "architectures" is absent Arches is empty and must be set
// before the policy can be compiled.
//
// The fields flags, listenerPath and listenerMetadata describe how a
// runtime installs the filter, not what it does, and are parsed but
// ignored; so are unknown fields. Where several entries match one call, the
// most restrictive action wins (see [Policy.Evaluate]), which can differ
// from libseccomp's handling of conflicting rules.
func ParseOCI(data []byte) (*Policy, error) {
	var s ociSeccomp
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("seccomp: parsing OCI profile: %w", err)
	}
	return s.policy()
}

func (s *ociSeccomp) policy() (*Policy, error) {
	p := &Policy{}
	var err error
	if p.DefaultAction, err = ociAction(s.DefaultAction, s.DefaultErrnoRet); err != nil {
		return nil, fmt.Errorf("seccomp: default action: %w", err)
	}
	if p.Arches, err = ociArches(s.Architectures); err != nil {
		return nil, fmt.Errorf("seccomp: %w", err)
	}
	for i, sc := range s.Syscalls {
		rules, err := ociRules(sc.Names, sc.Action, sc.ErrnoRet, sc.Args)
		if err != nil {
			return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
		}
		p.Rules = append(p.Rules, rules...)
	}
	return p, nil
}

func ociActionName(a Action) (name string, errno *uint, err error) {
	d := uint(a.Data())
	switch a.Kind() {
	case ActKillProcess:
		return "SCMP_ACT_KILL_PROCESS", nil, nil
	case ActKillThread:
		return "SCMP_ACT_KILL", nil, nil
	case ActTrap:
		return "SCMP_ACT_TRAP", nil, nil
	case ActNotify:
		return "SCMP_ACT_NOTIFY", nil, nil
	case ActLog:
		return "SCMP_ACT_LOG", nil, nil
	case ActAllow:
		return "SCMP_ACT_ALLOW", nil, nil
	case ActErrnoBase:
		if d != errnoEPERM {
			return "SCMP_ACT_ERRNO", &d, nil
		}
		return "SCMP_ACT_ERRNO", nil, nil
	case ActTraceBase:
		if d != 0 {
			return "SCMP_ACT_TRACE", &d, nil
		}
		return "SCMP_ACT_TRACE", nil, nil
	}
	return "", nil, fmt.Errorf("unknown action %#x", uint32(a))
}

// opName is the name of an operator without the SCMP_CMP_ prefix.
func opName(o Op) string {
	switch o {
	case OpNotEqual:
		return "NotEqual"
	case OpLessThan:
		return "LessThan"
	case OpLessEqual:
		return "LessEqual"
	case OpEqual:
		return "Equal"
	case OpGreaterEqual:
		return "GreaterEqual"
	case OpGreaterThan:
		return "GreaterThan"
	case OpMaskedEqual:
		return "MaskedEqual"
	}
	return fmt.Sprintf("%d", uint8(o))
}

// ociConds rewrites width-32 conditions in the forms OCI has: equality
// becomes a masked equality under 0xffffffff, a masked equality gets its mask
// cut to 32 bits, and the other operators have no such form.
func ociConds(conds []Cond) ([]Cond, error) {
	out := slices.Clone(conds)
	for i, c := range out {
		if c.Width != 32 {
			out[i].Width = 0
			continue
		}
		switch c.Op {
		case OpEqual:
			out[i] = Cond{Arg: c.Arg, Op: OpMaskedEqual, Value: max32, ValueTwo: c.Value & max32}
		case OpMaskedEqual:
			out[i] = Cond{Arg: c.Arg, Op: OpMaskedEqual, Value: c.Value & max32, ValueTwo: c.ValueTwo & c.Value & max32}
		default:
			return nil, fmt.Errorf("%w: a 32-bit-wide condition with operator %s has no OCI form; only Equal and MaskedEqual have one", ErrNotRepresentable, opName(c.Op))
		}
	}
	return out, nil
}

// MarshalOCI renders p as the indented JSON of an OCI LinuxSeccomp object.
//
// Rules with the same action and conditions share one syscalls entry with
// sorted, deduplicated names; entries are sorted by action (most restrictive
// first), then conditions, then first name, so equal policies give equal
// output regardless of rule order. errnoRet is written unless it is the
// default (EPERM for ERRNO, 0 for TRACE).
//
// OCI has no per-argument width or per-rule architecture. A [Cond] with
// Width 32 is written as SCMP_CMP_MASKED_EQ with mask 0xffffffff when its
// operator is OpEqual, a width-32 OpMaskedEqual gets its mask cut to 32
// bits, and any other width-32 operator fails with [ErrNotRepresentable].
// A rule with [Rule.Arches] fails with [ErrNotRepresentable] too, unless it
// covers every architecture of the policy or the policy has only one.
//
// A Policy gives a call that several rules match the most restrictive of
// their actions; libseccomp, which every OCI runtime builds the filter with,
// does not (an unconditional rule wins over conditional ones, whatever their
// actions). So where rules of one system call with different actions
// overlap, MarshalOCI narrows the less restrictive ones by the calls the
// more restrictive ones decide, which can split a rule into several entries
// with one condition per argument, and checks that the result compiles to
// the same filter. It fails with [ErrNotRepresentable] where libseccomp
// would still see an overlap: rules that only meet once their conditions
// are cut to the low 32 bits of a 32-bit ABI, or on [ArchI386] once
// libseccomp folds the socket and IPC calls into socketcall and ipc and
// drops their conditions on argument 0.
//
// OCI has no field for BadArchAction; policies with one other than
// ActKillThread (libseccomp's default) fail with an error rather than
// silently changing meaning.
func (p *Policy) MarshalOCI() ([]byte, error) {
	if p.BadArchAction != ActKillThread {
		return nil, fmt.Errorf("seccomp: OCI cannot express BadArchAction %v, only %v", p.BadArchAction, ActKillThread)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var s ociSeccomp
	var err error
	s.DefaultAction, s.DefaultErrnoRet, err = ociActionName(p.DefaultAction)
	if err != nil {
		return nil, err
	}
	for _, a := range p.Arches {
		names := archNames[a]
		s.Architectures = append(s.Architectures, names[len(names)-1])
	}

	type group struct {
		act   Action
		key   string
		conds []Cond
		names map[string]bool
	}
	rules := make([]Rule, 0, len(p.Rules))
	for i, r := range p.Rules {
		if len(r.Arches) > 0 && len(p.Arches) > 1 {
			for _, a := range p.Arches {
				if !slices.Contains(r.Arches, a) {
					return nil, fmt.Errorf("%w: rule %d (%s) is limited to some of the policy's architectures, which OCI cannot say", ErrNotRepresentable, i, r.Syscall)
				}
			}
		}
		conds, err := ociConds(r.Conds)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%s): %w", i, r.Syscall, err)
		}
		r.Conds = conds
		rules = append(rules, r)
	}
	rules, changed, err := disjointRules(rules)
	if err != nil {
		return nil, err
	}
	if err := checkOCIOverlap(p.Arches, rules); err != nil {
		return nil, err
	}
	if changed {
		if err := checkRewrite(p, rules); err != nil {
			return nil, err
		}
	}
	groups := map[string]*group{}
	for _, r := range rules {
		k := fmt.Sprintf("%08x|%s", uint32(r.Action), condKey(r.Conds))
		g := groups[k]
		if g == nil {
			g = &group{act: r.Action, key: condKey(r.Conds), conds: r.Conds, names: map[string]bool{}}
			groups[k] = g
		}
		g.names[r.Syscall] = true
	}
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sorted := func(g *group) []string {
		n := make([]string, 0, len(g.names))
		for k := range g.names {
			n = append(n, k)
		}
		slices.Sort(n)
		return n
	}
	slices.SortFunc(list, func(x, y *group) int {
		return cmp.Or(moreRestrictive(x.act, y.act), strings.Compare(x.key, y.key), slices.Compare(sorted(x), sorted(y)))
	})
	for _, g := range list {
		e := ociSyscall{Names: sorted(g)}
		e.Action, e.ErrnoRet, err = ociActionName(g.act)
		if err != nil {
			return nil, err
		}
		for _, c := range g.conds {
			e.Args = append(e.Args, ociArg{Index: uint(c.Arg), Value: c.Value, ValueTwo: c.ValueTwo, Op: ociOpNames[c.Op]})
		}
		s.Syscalls = append(s.Syscalls, e)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
