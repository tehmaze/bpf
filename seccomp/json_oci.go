package seccomp

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
//
// ParseOCI decodes like runc, with json.Unmarshal: unknown keys are
// ignored, a key given twice keeps its last value, and keys match without
// regard to case. Use it to accept the profiles runc accepts; use
// [ParseOCIStrict] for profiles you author, where a misspelt key must not
// pass silently.
func ParseOCI(data []byte) (*Policy, error) {
	var s ociSeccomp
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("seccomp: parsing OCI profile: %w", err)
	}
	return s.policy()
}

// ociKind is the JSON type a value of the schema must have.
type ociKind uint8

const (
	ociObject ociKind = iota + 1
	ociArray
	ociString
	ociUint
)

func (k ociKind) String() string {
	switch k {
	case ociObject:
		return "an object"
	case ociArray:
		return "an array"
	case ociString:
		return "a string"
	}
	return "a non-negative integer"
}

// ociNode is the shape of one JSON value in the OCI LinuxSeccomp schema
// that [ParseOCIStrict] checks.
type ociNode struct {
	kind ociKind

	// fields lists the keys of an object, spelled as the runtime spec
	// spells them.
	fields map[string]*ociNode

	// elem is the element of an array.
	elem *ociNode

	// nonEmpty rejects an empty array.
	nonEmpty bool

	// max is the largest value of an integer.
	max uint64
}

var (
	ociStringNode  = &ociNode{kind: ociString}
	ociStringsNode = &ociNode{kind: ociArray, elem: ociStringNode}
	ociU64Node     = &ociNode{kind: ociUint, max: 1<<64 - 1}
	ociErrnoNode   = &ociNode{kind: ociUint, max: 0xffff}
)

var ociArgNode = &ociNode{kind: ociObject, fields: map[string]*ociNode{
	"index":    {kind: ociUint, max: 5},
	"value":    ociU64Node,
	"valueTwo": ociU64Node,
	"op":       ociStringNode,
}}

var ociSyscallNode = &ociNode{kind: ociObject, fields: map[string]*ociNode{
	"names":    {kind: ociArray, elem: ociStringNode, nonEmpty: true},
	"action":   ociStringNode,
	"errnoRet": ociErrnoNode,
	"args":     {kind: ociArray, elem: ociArgNode},
}}

var ociSeccompNode = &ociNode{kind: ociObject, fields: map[string]*ociNode{
	"defaultAction":    ociStringNode,
	"defaultErrnoRet":  ociErrnoNode,
	"architectures":    ociStringsNode,
	"flags":            ociStringsNode,
	"listenerPath":     ociStringNode,
	"listenerMetadata": ociStringNode,
	"syscalls":         {kind: ociArray, elem: ociSyscallNode},
}}

// ParseOCIStrict parses the seccomp object of an OCI runtime-spec
// config.json like [ParseOCI], but rejects what json.Unmarshal lets
// through or reports without a location:
//
//   - a key the LinuxSeccomp schema does not have, a key given twice in one
//     object, and a key whose case differs from the spec's spelling;
//   - null in place of any value, such as "args": null;
//   - a value of the wrong JSON type, such as "index": "1";
//   - an index above 5, an errnoRet or defaultErrnoRet above 65535, and a
//     value or valueTwo above 2^64-1, or any of them negative or fractional;
//   - an empty names array.
//
// The error names the JSON path, such as syscalls[3].args[0].valeu.
// Everything ParseOCI rejects is rejected too, and a profile both accept
// gives the same policy.
//
// Use ParseOCIStrict for profiles you write or review yourself: a typo
// such as "agrs" would otherwise drop the argument conditions and turn a
// conditional allow into an unconditional one. Use ParseOCI to accept what
// runc accepts, such as profiles that carry extra keys for other tools.
func ParseOCIStrict(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err := ociWalk(dec, ociSeccompNode, "")
	var se *ociSchemaError
	if errors.As(err, &se) {
		return nil, fmt.Errorf("seccomp: parsing OCI profile: %w", err)
	}
	p, perr := ParseOCI(data)
	if err != nil && perr == nil {
		// Not expected: json.Unmarshal rejects what the decoder rejects.
		return nil, fmt.Errorf("seccomp: parsing OCI profile: %w", err)
	}
	return p, perr
}

// ociSchemaError is a value that [ParseOCIStrict] rejects. Syntax errors
// are left to [ParseOCI], so both report them alike.
type ociSchemaError struct {
	path, msg string
}

func (e *ociSchemaError) Error() string {
	if e.path == "" {
		return "top level: " + e.msg
	}
	return e.path + ": " + e.msg
}

// ociTokenType is the kind of the value tok starts, or zero for null and
// booleans, which the schema has nowhere.
func ociTokenType(tok json.Token) ociKind {
	switch tok.(type) {
	case string:
		return ociString
	case json.Number:
		return ociUint
	}
	switch tok {
	case json.Delim('{'):
		return ociObject
	case json.Delim('['):
		return ociArray
	}
	return 0
}

// ociTokenKind names the JSON type of tok.
func ociTokenKind(tok json.Token) string {
	switch tok.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case json.Number:
		return "a number"
	case bool:
		return "a boolean"
	}
	if tok == json.Delim('{') {
		return "an object"
	}
	return "an array"
}

// ociWalk reads one JSON value from dec and checks it against n. path is
// the JSON path of the value.
func ociWalk(dec *json.Decoder, n *ociNode, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if ociTokenType(tok) != n.kind {
		return &ociSchemaError{path, fmt.Sprintf("want %v, got %s", n.kind, ociTokenKind(tok))}
	}
	switch n.kind {
	case ociObject:
		seen := map[string]bool{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := tok.(string)
			at := ociPathKey(path, key)
			child, ok := n.fields[key]
			if !ok {
				for k := range n.fields {
					if strings.EqualFold(k, key) {
						return &ociSchemaError{at, fmt.Sprintf("key is spelled %q in the OCI runtime spec", k)}
					}
				}
				return &ociSchemaError{at, "unknown key"}
			}
			if seen[key] {
				return &ociSchemaError{at, "duplicate key"}
			}
			seen[key] = true
			if err := ociWalk(dec, child, at); err != nil {
				return err
			}
		}
	case ociArray:
		i := 0
		for ; dec.More(); i++ {
			if err := ociWalk(dec, n.elem, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
		if i == 0 && n.nonEmpty {
			return &ociSchemaError{path, "empty array"}
		}
	case ociUint:
		// The literal itself, not a float64, so 2^64-1 is checked exactly.
		lit := string(tok.(json.Number))
		v, err := strconv.ParseUint(lit, 10, 64)
		switch {
		case errors.Is(err, strconv.ErrRange):
			return &ociSchemaError{path, fmt.Sprintf("%s is out of range 0..%d", lit, n.max)}
		case err != nil:
			return &ociSchemaError{path, fmt.Sprintf("want a non-negative integer, got %s", lit)}
		case v > n.max:
			return &ociSchemaError{path, fmt.Sprintf("%s is out of range 0..%d", lit, n.max)}
		}
		return nil
	default:
		return nil
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return err
	}
	return nil
}

// ociPathKey appends key to path, in brackets and quoted unless key is a
// plain identifier.
func ociPathKey(path, key string) string {
	plain := key != "" && !strings.ContainsFunc(key, func(c rune) bool {
		return c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9')
	})
	switch {
	case !plain:
		return path + "[" + strconv.Quote(key) + "]"
	case path == "":
		return key
	}
	return path + "." + key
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
	p, err := p.expandGroups(true)
	if err != nil {
		return nil, err
	}
	var s ociSeccomp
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
					return nil, fmt.Errorf("%w: %s is limited to some of the policy's architectures, which OCI cannot say", ErrNotRepresentable, p.ruleLabel(i))
				}
			}
		}
		conds, err := ociConds(r.Conds)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.ruleLabel(i), err)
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
