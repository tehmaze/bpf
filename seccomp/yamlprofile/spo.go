package yamlprofile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/seccomp"
)

// SPOAPIVersion is the apiVersion [SPOProfile.Marshal] writes: the stable
// version of the SeccompProfile resource of the Kubernetes Security Profiles
// Operator. [ParseSPO] reads the older v1beta1 as well, which has the same
// fields.
const SPOAPIVersion = "security-profiles-operator.x-k8s.io/v1"

const (
	spoAPIVersionBeta = "security-profiles-operator.x-k8s.io/v1beta1"
	spoKind           = "SeccompProfile"

	// spoMaxBaseDepth is the longest chain of base profiles the operator
	// resolves (seccompcheck.MaxBaseProfileDepth).
	spoMaxBaseDepth = 15

	// spoMaxErrno is the largest errnoRet the resource definition allows.
	spoMaxErrno = 4095
)

// ErrNoResolver is wrapped by the error [ParseSPO] returns for a profile
// with a baseProfileName when [SPOOptions.Resolve] is nil.
var ErrNoResolver = errors.New("yamlprofile: profile has a baseProfileName but there is no resolver")

// ErrBaseCycle is wrapped by the error [ParseSPO] returns when the chain of
// base profiles loops back on itself or is deeper than the operator allows
// (15 levels).
var ErrBaseCycle = errors.New("yamlprofile: base profiles loop or are nested too deeply")

// Resolver finds the base profile of an SPO profile. It gets the
// baseProfileName exactly as written, including the "oci://" prefix of a
// remote profile, and returns the YAML of a SeccompProfile document. The
// resource is cluster-scoped, so the name is the whole key. This package
// fetches nothing itself: the resolver reads files, a cluster export or an
// OCI artifact, as the caller sees fit.
type Resolver func(name string) ([]byte, error)

// SPOOptions tunes [ParseSPO].
type SPOOptions struct {
	// Resolve is called for the baseProfileName of the profile and of
	// every base profile in turn. With a nil Resolve a profile that names
	// a base is an error wrapping [ErrNoResolver].
	Resolve Resolver

	// Arches is the architecture list of a profile that has no
	// "architectures", which the operator takes to mean the architecture
	// of the node. It is empty by default, and the policy of a profile
	// without architectures cannot be compiled until one is set.
	Arches []seccomp.Arch
}

// SPOProfile is a SeccompProfile resource of the Kubernetes Security
// Profiles Operator.
type SPOProfile struct {
	// APIVersion is the apiVersion the document had, or [SPOAPIVersion]
	// for a profile built in code.
	APIVersion string

	// Name and Namespace are the object's metadata.name and
	// metadata.namespace.
	Name, Namespace string

	// BaseProfileName is the spec.baseProfileName the document had. Policy
	// already includes the syscalls of the base profile and of its own
	// bases, and [SPOProfile.Marshal] does not write the name again.
	BaseProfileName string

	// Policy is what the profile does: its default action and
	// architectures, and its rules merged with those of its base profiles.
	// The default action and architectures of a base profile do not count,
	// as in the operator. The merge is a union: see [ParseSPO].
	Policy *seccomp.Policy

	// Flags, ListenerPath and ListenerMetadata are the spec fields of the
	// same name; they say how a runtime installs the filter and do not
	// change what it decides.
	Flags            []string
	ListenerPath     string
	ListenerMetadata string
}

var (
	actionNames = []string{
		"SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD", "SCMP_ACT_TRAP",
		"SCMP_ACT_ERRNO", "SCMP_ACT_TRACE", "SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_NOTIFY",
	}
	opNames = []string{
		"SCMP_CMP_NE", "SCMP_CMP_LT", "SCMP_CMP_LE", "SCMP_CMP_EQ", "SCMP_CMP_GE", "SCMP_CMP_GT", "SCMP_CMP_MASKED_EQ",
	}
)

// ociProfile and ociCall are the seccomp object of the OCI runtime spec,
// which the SPO spec follows; seccomp.ParseOCI reads it and
// seccomp.MarshalOCI writes it.
type ociProfile struct {
	DefaultAction string    `json:"defaultAction"`
	Architectures []string  `json:"architectures,omitempty"`
	Syscalls      []ociCall `json:"syscalls,omitempty"`
}

type ociCall struct {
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

// ParseSPO reads one SeccompProfile document of the Kubernetes Security
// Profiles Operator (apiVersion security-profiles-operator.x-k8s.io/v1 or
// v1beta1) into an [SPOProfile].
//
// The spec is the OCI seccomp object with the operator's rules: errnoRet 0
// means unset, so ERRNO fails with EPERM; the operator's own CRD-only fields
// (such as disabled) are accepted and ignored; an unknown field is an error,
// reported with its position. A baseProfileName is resolved through
// opts.Resolve, up to 15 levels deep, and the syscalls of every base profile
// join the policy as a union, as the operator merges them: where the base
// profile and the profile both have rules for a system call and a call
// matches both, the less restrictive action decides, so a profile cannot
// deny what its base allows (a [seccomp.Policy] alone resolves overlaps the
// other way, by the most restrictive action, and so do the rules within one
// profile). Errors are [*Error] with the line and column of the
// offending node.
//
// The operator does not check a profile for the syscall names of an
// architecture, and neither does this function; Policy.Compile does.
func ParseSPO(data []byte, opts SPOOptions) (*SPOProfile, error) {
	docs, err := documents(data)
	if err != nil {
		return nil, err
	}
	switch {
	case len(docs) == 0:
		return nil, &Error{Msg: "no YAML document"}
	case len(docs) > 1:
		return nil, errAt(docs[1], "", "more than one document: expected a single SeccompProfile")
	}
	return resolveSPO(docs[0], opts)
}

// ParseSPOAll is [ParseSPO] for a stream of documents, as in a file that
// holds several profiles separated by "---". Documents of another kind are
// an error, as in ParseSPO.
func ParseSPOAll(data []byte, opts SPOOptions) ([]*SPOProfile, error) {
	docs, err := documents(data)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, &Error{Msg: "no YAML document"}
	}
	out := make([]*SPOProfile, 0, len(docs))
	for _, d := range docs {
		prof, err := resolveSPO(d, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, prof)
	}
	return out, nil
}

// resolveSPO decodes a document and merges in its base profiles.
func resolveSPO(doc *yaml.Node, opts SPOOptions) (*SPOProfile, error) {
	prof, err := decodeSPO(doc)
	if err != nil {
		return nil, err
	}
	if len(prof.Policy.Arches) == 0 {
		prof.Policy.Arches = slices.Clone(opts.Arches)
	}

	// Walk the chain of base profiles, nearest first.
	chain := []*SPOProfile{prof}
	seen := map[string]bool{}
	cur, curNode := prof, doc
	for depth := 0; cur.BaseProfileName != ""; depth++ {
		name := cur.BaseProfileName
		if depth >= spoMaxBaseDepth || seen[name] {
			return nil, wrapAt(curNode, "spec.baseProfileName", fmt.Errorf("%w: %q", ErrBaseCycle, name))
		}
		seen[name] = true
		if opts.Resolve == nil {
			return nil, wrapAt(curNode, "spec.baseProfileName", fmt.Errorf("%w: %q", ErrNoResolver, name))
		}
		raw, err := opts.Resolve(name)
		if err != nil {
			return nil, wrapAt(curNode, "spec.baseProfileName", fmt.Errorf("resolving base profile %q: %w", name, err))
		}
		bdocs, err := documents(raw)
		if err != nil {
			return nil, fmt.Errorf("base profile %q: %w", name, err)
		}
		if len(bdocs) != 1 {
			return nil, wrapAt(curNode, "spec.baseProfileName", fmt.Errorf("base profile %q has %d YAML documents, expected one", name, len(bdocs)))
		}
		base, err := decodeSPO(bdocs[0])
		if err != nil {
			return nil, fmt.Errorf("base profile %q: %w", name, err)
		}
		chain = append(chain, base)
		cur, curNode = base, bdocs[0]
	}
	// The operator merges level by level, the deepest base first.
	rules := chain[len(chain)-1].Policy.Rules
	for i := len(chain) - 2; i >= 0; i-- {
		var err error
		if rules, err = union(rules, chain[i].Policy.Rules); err != nil {
			return nil, wrapAt(doc, "spec.baseProfileName", err)
		}
	}
	prof.Policy.Rules = rules
	return prof, nil
}

// decodeSPO reads one document without resolving its base profile.
func decodeSPO(doc *yaml.Node) (*SPOProfile, error) {
	root, err := newObject(doc, "", "apiVersion", "kind", "metadata", "spec", "status")
	if err != nil {
		return nil, err
	}
	prof := &SPOProfile{}
	if prof.APIVersion, err = root.str("apiVersion"); err != nil {
		return nil, err
	}
	if prof.APIVersion != SPOAPIVersion && prof.APIVersion != spoAPIVersionBeta {
		return nil, errAt(valueOrDoc(root, "apiVersion"), "apiVersion", "unsupported apiVersion %q, expected %s", prof.APIVersion, SPOAPIVersion)
	}
	kind, err := root.str("kind")
	if err != nil {
		return nil, err
	}
	if kind != spoKind {
		return nil, errAt(valueOrDoc(root, "kind"), "kind", "kind is %q, expected %s", kind, spoKind)
	}
	if md := root.get("metadata"); md != nil {
		if prof.Name, prof.Namespace, err = metadataNames(md); err != nil {
			return nil, err
		}
	}
	specNode := root.get("spec")
	if specNode == nil {
		return nil, errAt(doc, "spec", "missing spec")
	}
	spec, err := newObject(specNode, "spec", "baseProfileName", "defaultAction", "architectures",
		"listenerPath", "listenerMetadata", "syscalls", "flags", "disabled")
	if err != nil {
		return nil, err
	}
	if prof.BaseProfileName, err = spec.str("baseProfileName"); err != nil {
		return nil, err
	}
	if prof.ListenerPath, err = spec.str("listenerPath"); err != nil {
		return nil, err
	}
	if prof.ListenerMetadata, err = spec.str("listenerMetadata"); err != nil {
		return nil, err
	}
	if prof.Flags, err = spec.strList("flags"); err != nil {
		return nil, err
	}

	var oci ociProfile
	if oci.DefaultAction, err = spec.str("defaultAction"); err != nil {
		return nil, err
	}
	if oci.DefaultAction == "" {
		return nil, errAt(specNode, "spec.defaultAction", "missing defaultAction")
	}
	if !slices.Contains(actionNames, oci.DefaultAction) {
		return nil, errAt(spec.get("defaultAction"), "spec.defaultAction", "unknown action %q", oci.DefaultAction)
	}
	if oci.DefaultAction == "SCMP_ACT_NOTIFY" {
		return nil, errAt(spec.get("defaultAction"), "spec.defaultAction", "SCMP_ACT_NOTIFY cannot be the default action")
	}
	archNodes, err := spec.list("architectures")
	if err != nil {
		return nil, err
	}
	for i, n := range archNodes {
		path := fmt.Sprintf("spec.architectures[%d]", i)
		s, err := scalar(n, path)
		if err != nil {
			return nil, err
		}
		if _, err := seccomp.ParseArch(s); err != nil {
			return nil, wrapAt(n, path, fmt.Errorf("unsupported architecture %q", s))
		}
		oci.Architectures = append(oci.Architectures, s)
	}
	calls, err := spec.list("syscalls")
	if err != nil {
		return nil, err
	}
	for i, c := range calls {
		call, err := decodeSPOCall(c, fmt.Sprintf("spec.syscalls[%d]", i))
		if err != nil {
			return nil, err
		}
		oci.Syscalls = append(oci.Syscalls, call)
	}

	raw, err := json.Marshal(oci)
	if err != nil {
		return nil, err
	}
	if prof.Policy, err = seccomp.ParseOCI(raw); err != nil {
		return nil, wrapAt(specNode, "spec", err)
	}
	return prof, nil
}

// valueOrDoc is the value node of key, or the mapping itself if absent.
func valueOrDoc(o *object, key string) *yaml.Node {
	if v := o.get(key); v != nil {
		return v
	}
	return o.node
}

// metadataNames reads metadata.name and metadata.namespace; the rest of
// the object metadata (labels, annotations, ...) is Kubernetes' business.
func metadataNames(md *yaml.Node) (name, namespace string, err error) {
	if md.Kind != yaml.MappingNode {
		return "", "", errAt(md, "metadata", "expected a mapping")
	}
	for i := 0; i+1 < len(md.Content); i += 2 {
		k, v := deref(md.Content[i]), md.Content[i+1]
		if k.Value != "name" && k.Value != "namespace" {
			continue
		}
		s, err := scalar(v, "metadata."+k.Value)
		if err != nil {
			return "", "", err
		}
		if k.Value == "name" {
			name = s
		} else {
			namespace = s
		}
	}
	return name, namespace, nil
}

func decodeSPOCall(n *yaml.Node, path string) (ociCall, error) {
	var call ociCall
	o, err := newObject(n, path, "names", "action", "errnoRet", "args")
	if err != nil {
		return call, err
	}
	if call.Names, err = o.strList("names"); err != nil {
		return call, err
	}
	if len(call.Names) == 0 {
		return call, errAt(n, o.at("names"), "a syscall entry needs at least one name")
	}
	if call.Action, err = o.str("action"); err != nil {
		return call, err
	}
	if !slices.Contains(actionNames, call.Action) {
		return call, errAt(valueOrDoc(o, "action"), o.at("action"), "unknown action %q", call.Action)
	}
	if v := o.get("errnoRet"); v != nil {
		e, err := smallUint(v, o.at("errnoRet"), spoMaxErrno)
		if err != nil {
			return call, err
		}
		// 0 is "unset" in the resource, so the runtime default applies.
		if e != 0 {
			u := uint(e)
			call.ErrnoRet = &u
			if call.Action != "SCMP_ACT_ERRNO" && call.Action != "SCMP_ACT_TRACE" {
				return call, errAt(v, o.at("errnoRet"), "errnoRet is only valid for SCMP_ACT_ERRNO and SCMP_ACT_TRACE")
			}
		}
	}
	args, err := o.list("args")
	if err != nil {
		return call, err
	}
	if len(args) > 6 {
		return call, errAt(o.get("args"), o.at("args"), "at most 6 arguments, got %d", len(args))
	}
	for i, a := range args {
		arg, err := decodeSPOArg(a, fmt.Sprintf("%s.args[%d]", path, i))
		if err != nil {
			return call, err
		}
		call.Args = append(call.Args, arg)
	}
	return call, nil
}

func decodeSPOArg(n *yaml.Node, path string) (ociArg, error) {
	var arg ociArg
	o, err := newObject(n, path, "index", "value", "valueTwo", "op")
	if err != nil {
		return arg, err
	}
	idx := o.get("index")
	if idx == nil {
		return arg, errAt(n, o.at("index"), "missing index")
	}
	i, err := smallUint(idx, o.at("index"), 5)
	if err != nil {
		return arg, err
	}
	arg.Index = uint(i)
	if v := o.get("value"); v != nil {
		if arg.Value, err = uint64Of(v, o.at("value")); err != nil {
			return arg, err
		}
		if !fitsInt64(arg.Value) {
			return arg, errAt(v, o.at("value"), "%d does not fit the int64 field of the resource", arg.Value)
		}
	}
	if v := o.get("valueTwo"); v != nil {
		if arg.ValueTwo, err = uint64Of(v, o.at("valueTwo")); err != nil {
			return arg, err
		}
		if !fitsInt64(arg.ValueTwo) {
			return arg, errAt(v, o.at("valueTwo"), "%d does not fit the int64 field of the resource", arg.ValueTwo)
		}
	}
	if arg.Op, err = o.str("op"); err != nil {
		return arg, err
	}
	if !slices.Contains(opNames, arg.Op) {
		return arg, errAt(valueOrDoc(o, "op"), o.at("op"), "unknown operator %q", arg.Op)
	}
	return arg, nil
}

var dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// MarshalSPO renders p as a SeccompProfile resource named name, in the
// apiVersion [SPOAPIVersion]. It is
// (&SPOProfile{Name: name, Policy: p}).Marshal().
func MarshalSPO(p *seccomp.Policy, name string) ([]byte, error) {
	return (&SPOProfile{Name: name, Policy: p}).Marshal()
}

type spoDoc struct {
	APIVersion string  `yaml:"apiVersion"`
	Kind       string  `yaml:"kind"`
	Metadata   spoMeta `yaml:"metadata"`
	Spec       spoSpec `yaml:"spec"`
}

type spoMeta struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace,omitempty"`
}

type spoSpec struct {
	BaseProfileName  string       `yaml:"baseProfileName,omitempty"`
	DefaultAction    string       `yaml:"defaultAction"`
	Architectures    []string     `yaml:"architectures,omitempty"`
	ListenerPath     string       `yaml:"listenerPath,omitempty"`
	ListenerMetadata string       `yaml:"listenerMetadata,omitempty"`
	Flags            []string     `yaml:"flags,omitempty"`
	Syscalls         []spoSyscall `yaml:"syscalls,omitempty"`
}

type spoSyscall struct {
	Names    []string `yaml:"names"`
	Action   string   `yaml:"action"`
	ErrnoRet uint     `yaml:"errnoRet,omitempty"`
	Args     []spoArg `yaml:"args,omitempty"`
}

type spoArg struct {
	Index    uint   `yaml:"index"`
	Value    uint64 `yaml:"value"`
	ValueTwo uint64 `yaml:"valueTwo,omitempty"`
	Op       string `yaml:"op"`
}

// Marshal renders the profile as the YAML of a SeccompProfile resource,
// with Policy flattened: base profile names are not written. See
// [SPOProfile.MarshalOnBase] for a profile that names its base.
//
// The resource is the OCI seccomp object with a few limits, and Marshal
// fails with an error wrapping [seccomp.ErrNotRepresentable] where Policy
// goes beyond them: the conditions follow [seccomp.Policy.MarshalOCI] (no
// rule limited to some of several architectures, no width-32 condition other
// than equality, BadArchAction must be kill-thread); on top of that the
// resource has no defaultErrnoRet, so an ERRNO default must be EPERM; no
// errnoRet of 0 (the resource reads it as unset, so ERRNO(0) would come
// back as EPERM) or above 4095; no argument value above 2^63-1; no NOTIFY
// default; and at most six conditions per rule. The name must be a
// Kubernetes object name; a ListenerPath or ListenerMetadata is written
// as given.
func (s *SPOProfile) Marshal() ([]byte, error) {
	return s.marshal("")
}

func (s *SPOProfile) marshal(baseName string) ([]byte, error) {
	if s.Policy == nil {
		return nil, errors.New("yamlprofile: SPOProfile has no Policy")
	}
	if s.Name != "" && (len(s.Name) > 253 || !dnsSubdomain.MatchString(s.Name)) {
		return nil, fmt.Errorf("yamlprofile: %q is not a valid Kubernetes object name", s.Name)
	}
	p := s.Policy
	notRep := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{seccomp.ErrNotRepresentable}, args...)...)
	}
	switch p.DefaultAction.Kind() {
	case seccomp.ActNotify:
		return nil, notRep("SCMP_ACT_NOTIFY cannot be the default action of a SeccompProfile")
	case seccomp.ActErrnoBase:
		// SeccompProfileSpec of security-profiles-operator v1.1.3
		// (api/seccompprofile/v1) has no counterpart of the OCI
		// defaultErrnoRet, and none has been added since.
		if p.DefaultAction.Data() != 1 {
			return nil, notRep("the default action ERRNO(%d): the SeccompProfile resource (security-profiles-operator v1.1.3, api v1) has no defaultErrnoRet field, so the default errno can only be EPERM", p.DefaultAction.Data())
		}
	}
	raw, err := p.MarshalOCI()
	if err != nil {
		return nil, err
	}
	var oci ociProfile
	if err := json.Unmarshal(raw, &oci); err != nil {
		return nil, err
	}
	doc := spoDoc{
		APIVersion: SPOAPIVersion,
		Kind:       spoKind,
		Metadata:   spoMeta{Name: s.Name, Namespace: s.Namespace},
		Spec: spoSpec{
			BaseProfileName:  baseName,
			DefaultAction:    oci.DefaultAction,
			Architectures:    oci.Architectures,
			ListenerPath:     s.ListenerPath,
			ListenerMetadata: s.ListenerMetadata,
			Flags:            s.Flags,
		},
	}
	for i, c := range oci.Syscalls {
		e := spoSyscall{Names: c.Names, Action: c.Action}
		if c.ErrnoRet != nil {
			if *c.ErrnoRet == 0 || *c.ErrnoRet > spoMaxErrno {
				return nil, notRep("%v: errnoRet %d is outside 1..%d", c.Names, *c.ErrnoRet, spoMaxErrno)
			}
			e.ErrnoRet = *c.ErrnoRet
		}
		if len(c.Args) > 6 {
			return nil, notRep("entry %d: %d conditions, the resource allows 6", i, len(c.Args))
		}
		for _, a := range c.Args {
			if !fitsInt64(a.Value) || !fitsInt64(a.ValueTwo) {
				return nil, notRep("%v: argument value %#x does not fit the int64 field of the resource", c.Names, max(a.Value, a.ValueTwo))
			}
			e.Args = append(e.Args, spoArg(a))
		}
		doc.Spec.Syscalls = append(doc.Spec.Syscalls, e)
	}
	return encodeYAML(doc)
}

// encodeYAML renders v with the two-space indent Kubernetes tooling uses.
func encodeYAML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ErrNotOnBase is wrapped by the error [SPOProfile.MarshalOnBase] returns for
// a policy that is not its base with rules added.
var ErrNotOnBase = errors.New("yamlprofile: the policy is not the base profile with rules added")

// MarshalOnBase renders the profile as a SeccompProfile that names the base
// profile baseName (spec.baseProfileName, field of security-profiles-operator
// v1.1.3, api/seccompprofile/v1) and lists only the rules the base does not
// have. base is the policy of that profile, of which only the rules count:
// the operator takes the default action and the architectures from the
// profile alone.
//
// The operator merges a base by union, where the less restrictive action
// decides, so a profile cannot take away what its base allows. The encoder
// writes the rules of Policy that base lacks and checks the result: the
// union of the base and the written rules, as [ParseSPO] reads it, must give
// every system call the verdict Policy gives it. A Policy for which that
// fails, such as one that denies what the base allows, is refused with an
// error wrapping [ErrNotOnBase]. The limits of [SPOProfile.Marshal] apply to
// the rules written. baseName is an object name or an "oci://" reference.
func (s *SPOProfile) MarshalOnBase(baseName string, base *seccomp.Policy) ([]byte, error) {
	if s.Policy == nil || base == nil {
		return nil, errors.New("yamlprofile: MarshalOnBase needs a Policy and a base policy")
	}
	if !strings.HasPrefix(baseName, "oci://") && (len(baseName) > 253 || !dnsSubdomain.MatchString(baseName)) {
		return nil, fmt.Errorf("yamlprofile: %q is not a Kubernetes object name or an oci:// reference", baseName)
	}

	have := map[string]bool{}
	for _, r := range base.Rules {
		have[ruleKey(r)] = true
	}
	delta := *s.Policy
	delta.Rules = nil
	for _, r := range s.Policy.Rules {
		if !have[ruleKey(r)] {
			delta.Rules = append(delta.Rules, r)
		}
	}

	merged, err := union(base.Rules, delta.Rules)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOnBase, err)
	}
	got := *s.Policy
	got.Rules = merged
	if call, arch, ok := firstDifference(s.Policy, &got); ok {
		return nil, fmt.Errorf("%w: with the base %q the operator's union gives %s on %v a verdict other than the policy's; a profile cannot deny what its base allows", ErrNotOnBase, baseName, call, arch)
	}

	own := *s
	own.Policy = &delta

	return own.marshal(baseName)
}

func ruleKey(r seccomp.Rule) string {
	return fmt.Sprintf("%s|%v|%v|%v", r.Syscall, r.Action, r.Conds, r.Arches)
}

// firstDifference finds a system call that a and b, with the same
// architectures, give different verdicts on some arguments: the values the
// conditions of either name and their neighbours, in each argument.
func firstDifference(a, b *seccomp.Policy) (call string, arch seccomp.Arch, differs bool) {
	vals := map[uint64]bool{0: true, ^uint64(0): true}
	names := map[string]bool{}
	for _, p := range []*seccomp.Policy{a, b} {
		for _, r := range p.Rules {
			names[r.Syscall] = true
			for _, c := range r.Conds {
				for _, v := range []uint64{c.Value, c.ValueTwo} {
					vals[v], vals[v+1], vals[v-1] = true, true, true
				}
			}
		}
	}
	for _, ar := range a.Arches {
		for _, name := range slices.Sorted(maps.Keys(names)) {
			nr, ok := ar.Syscall(name)
			if !ok {
				continue
			}
			for v := range vals {
				for k := -1; k < 6; k++ {
					var args [6]uint64
					for i := range args {
						if k < 0 || i == k {
							args[i] = v
						}
					}
					d := seccomp.Data{NR: nr, Arch: ar.AuditArch(), Args: args}
					if a.Evaluate(ar, &d) != b.Evaluate(ar, &d) {
						return name, ar, true
					}
				}
			}
		}
	}
	return "", 0, false
}
