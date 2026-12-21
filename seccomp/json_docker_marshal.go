package seccomp

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// DockerMarshalOptions tunes [Policy.MarshalDockerWith].
type DockerMarshalOptions struct {
	// ContainersCommon writes the extensions of the containers-common
	// seccomp.json that Podman and CRI-O read: "defaultErrno" and "errno"
	// carry the name of the errno ("ENOSYS") next to the numeric
	// "defaultErrnoRet" and "errnoRet", which older readers still use. See
	// [DockerOptions.ContainersCommon] for the matching decoder.
	ContainersCommon bool
}

// MarshalDocker renders p as the indented JSON of a Docker (moby) seccomp
// profile, the format [ParseDocker] reads.
//
// The policy's architectures go to "architectures", its default action to
// "defaultAction" and "defaultErrnoRet". Rules with the same action,
// conditions and architecture filter share one "syscalls" entry with sorted,
// deduplicated "names"; entries are sorted by action (most restrictive
// first), then conditions, architecture filter and first name, so equal
// policies give equal output. errnoRet is written unless it is the default
// (EPERM for ERRNO, 0 for TRACE).
//
// A [Rule.Arches] becomes the "arches" of an "includes" or "excludes"
// filter, whichever names fewer architectures; moby matches them against
// the native name of the container's architecture ("amd64", "x86", "arm64",
// "arm", "riscv64"), so x86_64 and x32, which share "amd64", cannot be told
// apart: a rule limited to one of them fails with [ErrNotRepresentable].
// [ParseDocker] resolves the filters for the architecture of the container,
// so reading the profile back gives, for each architecture of the policy,
// the rules that apply to it.
//
// Conditions are written as [Policy.MarshalOCI] does, so a width-32
// condition other than equality has no form here either, and BadArchAction
// must be [ActKillThread], which the format cannot change.
func (p *Policy) MarshalDocker() ([]byte, error) {
	return p.MarshalDockerWith(DockerMarshalOptions{})
}

// MarshalDockerWith is [Policy.MarshalDocker] with options.
func (p *Policy) MarshalDockerWith(opts DockerMarshalOptions) ([]byte, error) {
	if p.BadArchAction != ActKillThread {
		return nil, fmt.Errorf("seccomp: Docker cannot express BadArchAction %v, only %v", p.BadArchAction, ActKillThread)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p, err := p.expandGroups(true)
	if err != nil {
		return nil, err
	}
	var prof dockerProfile
	name, errno, err := ociActionName(p.DefaultAction)
	if err != nil {
		return nil, err
	}
	prof.DefaultAction, prof.DefaultErrnoRet = name, errno
	if opts.ContainersCommon {
		prof.DefaultErrno = errnoName(p.DefaultAction)
	}
	for _, a := range p.Arches {
		names := archNames[a]
		prof.Architectures = append(prof.Architectures, names[len(names)-1])
	}

	type group struct {
		act      Action
		key      string
		conds    []Cond
		includes []string
		excludes []string
		names    map[string]bool
	}
	groups := map[string]*group{}
	for i, r := range p.Rules {
		inc, exc, err := p.dockerArchFilter(r.Arches)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrNotRepresentable, p.ruleLabel(i), err)
		}
		conds, err := ociConds(r.Conds)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.ruleLabel(i), err)
		}
		ck := condKey(conds)
		k := fmt.Sprintf("%08x|%s|%s|%s", uint32(r.Action), ck, strings.Join(inc, ","), strings.Join(exc, ","))
		g := groups[k]
		if g == nil {
			g = &group{act: r.Action, key: k, conds: conds, includes: inc, excludes: exc, names: map[string]bool{}}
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
		e := dockerCall{Names: sorted(g)}
		e.Action, e.ErrnoRet, err = ociActionName(g.act)
		if err != nil {
			return nil, err
		}
		if opts.ContainersCommon {
			e.Errno = errnoName(g.act)
		}
		for _, c := range g.conds {
			e.Args = append(e.Args, ociArg{Index: uint(c.Arg), Value: c.Value, ValueTwo: c.ValueTwo, Op: ociOpNames[c.Op]})
		}
		if len(g.includes) > 0 {
			e.Includes = &dockerFilter{Arches: g.includes}
		}
		if len(g.excludes) > 0 {
			e.Excludes = &dockerFilter{Arches: g.excludes}
		}
		prof.Syscalls = append(prof.Syscalls, e)
	}
	if prof.Syscalls == nil {
		prof.Syscalls = []dockerCall{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&prof); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// errnoName returns the errno name written as "errno" for an ERRNO action
// that carries a known errno, or "" for any other action.
func errnoName(a Action) string {
	if a.Kind() != ActErrnoBase {
		return ""
	}
	return errnoByValue[uint(a.Data())]
}

// dockerArchFilter converts a rule's architectures to the "includes.arches"
// or "excludes.arches" that select them among the policy's, in the native
// names moby matches. Both are nil if the rule applies to every
// architecture of the policy.
func (p *Policy) dockerArchFilter(rule []Arch) (inc, exc []string, err error) {
	if len(rule) == 0 {
		return nil, nil, nil
	}
	in := map[string]bool{}
	out := map[string]bool{}
	for _, a := range p.Arches {
		n := dockerNative(a)
		if n == "" {
			return nil, nil, fmt.Errorf("architecture %v has no native name", a)
		}
		if slices.Contains(rule, a) {
			in[n] = true
		} else {
			out[n] = true
		}
	}
	for n := range in {
		if out[n] {
			return nil, nil, fmt.Errorf("limited to some of the architectures that share the native name %q", n)
		}
	}
	if len(out) == 0 {
		return nil, nil, nil
	}
	list := func(m map[string]bool) []string {
		s := make([]string, 0, len(m))
		for n := range m {
			s = append(s, n)
		}
		slices.Sort(s)
		return s
	}
	if len(in) <= len(out) {
		return list(in), nil, nil
	}
	return nil, list(out), nil
}
