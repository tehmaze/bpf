package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
)

// Lossy says what Systemd does with a policy that a drop-in cannot express.
type Lossy string

const (
	// LossyNone fails with a diagnostic per rule that cannot be expressed.
	LossyNone Lossy = ""

	// LossyStrict replaces each such rule by the most restrictive verdict
	// systemd can write and reports every replacement (code SP2010). It
	// never allows more than the policy does; a policy that only a
	// permissive drop-in could express still fails.
	LossyStrict Lossy = "Strict"
)

// SystemdOptions tunes Compiled.Systemd.
type SystemdOptions struct {
	// Release is the systemd release the drop-in is written for. 0 takes
	// Compiled.SystemdRelease, and the newest release when that is 0 too.
	Release int

	// Build selects a distribution build of the release whose group tables
	// differ from the upstream one: "el9" (systemd 252) or "el10"
	// (systemd 257), see seccomp.SystemdBuilds. It decides which groups
	// Groups may compress system call lists into. With no release given, the
	// release is the newest that has the build. It excludes GroupTable. ""
	// takes Compiled.SystemdBuild when the release has it and GroupTable is
	// unset.
	Build string

	// GroupTable is the groups of the systemd that will read the drop-in, from
	// seccomp.ParseSystemdGroups, in place of the built-in tables; Release
	// still picks the rules and defaults to the newest. It decides which
	// groups Groups may compress system call lists into; the groups that
	// selectors of the document mean come from spec.groupVersions.systemd
	// either way. It excludes Build.
	GroupTable *seccomp.SystemdGroupTable

	// Native is the architecture of the machine the unit runs on. The zero
	// value is taken from the target architectures: the one architecture
	// the policy targets, or the family (x86_64 or aarch64) they belong to.
	// A policy for several families, such as the default of all
	// architectures, is cut down to the family of Native (x86_64 if
	// unset), because systemd installs filters for one machine only; the
	// rules left out are reported (code SP2011).
	Native seccomp.Arch

	// Groups compresses system call lists into the @groups of the release.
	// Without it the drop-in lists names only, so its meaning does not
	// depend on the systemd that reads it.
	Groups bool

	// NoReset leaves out the empty assignments that reset what the vendor
	// unit sets. Leave them in unless the drop-in is meant to add to a
	// unit.
	NoReset bool

	// Lossy is LossyStrict to write a drop-in that is stricter than the
	// policy where systemd cannot say what the policy says.
	Lossy Lossy
}

// notRepresentable is the error Systemd returns: its diagnostics say, per
// rule, what a drop-in cannot express.
type notRepresentable struct {
	diags Diagnostics
}

func (e *notRepresentable) Error() string { return e.diags.Error() }

// Unwrap makes errors.Is(err, seccomp.ErrNotRepresentable) true.
func (e *notRepresentable) Unwrap() error { return seccomp.ErrNotRepresentable }

// Systemd renders the compiled policy as a systemd drop-in: a [Service]
// section with SystemCallFilter=, SystemCallErrorNumber=,
// SystemCallArchitectures= and, where the release has it, SystemCallLog=.
//
// The drop-in is checked against the policy by the encoder of package
// seccomp: folding its directives back gives the verdict of the policy on
// every call. A policy that systemd cannot express (kill-thread, trap, trace
// and notify, rules for some of the architectures only, a deny of write from
// v256) fails with an error that wraps seccomp.ErrNotRepresentable and
// whose Diagnostics (see DiagnosticsOf) name every rule at fault with
// file:line:column and the code SP1040. With Lossy set to LossyStrict the
// same findings are returned as infos (SP2010) and the drop-in has the most
// restrictive verdict instead.
//
// The diagnostics returned next to a drop-in are infos: rules left out
// because of the architecture of the machine (SP2011) and, in lossy mode,
// replaced rules.
func (c *Compiled) Systemd(o SystemdOptions) ([]byte, Diagnostics, error) {
	rel := o.Release
	if rel == 0 {
		rel = c.SystemdRelease
	}

	if o.Build != "" && o.GroupTable != nil {
		return nil, nil, fmt.Errorf("policy: SystemdOptions.Build and GroupTable are both set; use one: %w", seccomp.ErrSystemdGroups)
	}

	// A build asked for outweighs the release a profile suggests.
	if o.Release == 0 && o.Build != "" && c.systemdFromProfile && !slices.Contains(seccomp.SystemdBuilds(rel), o.Build) {
		rel = 0
	}

	if rel == 0 && o.Build != "" {
		for _, r := range slices.Backward(seccomp.SystemdReleases()) {
			if slices.Contains(seccomp.SystemdBuilds(r), o.Build) {
				rel = r

				break
			}
		}

		if rel == 0 {
			return nil, nil, fmt.Errorf("policy: %w: %q", seccomp.ErrSystemdBuild, o.Build)
		}
	}

	if rel == 0 {
		// Release 0 of the seccomp package is the newest one.
		b, err := seccomp.SystemdBehaviorOf(0)
		if err != nil {
			return nil, nil, err
		}

		rel = b.Release
	}

	if !slices.Contains(seccomp.SystemdReleases(), rel) {
		return nil, nil, fmt.Errorf("policy: no systemd table for release %d (known: %v)", rel, seccomp.SystemdReleases())
	}

	if o.Build == "" && o.GroupTable == nil && slices.Contains(seccomp.SystemdBuilds(rel), c.SystemdBuild) {
		o.Build = c.SystemdBuild
	}

	native := o.Native
	if native == 0 {
		native = inferNative(c.Policy.Arches)
	}

	dirs, p, src, infos, err := c.systemdParts(native, rel)
	if err != nil {
		return nil, infos, err
	}

	// systemd's libseccomp knows the calls of the kernel it was built for,
	// taken to be that of the profile until a name table of the
	// distribution's libseccomp replaces this.
	libKernel := c.Kernel
	if c.Profile != nil {
		libKernel = c.Profile.Kernel()
	}

	lib := seccomp.SystemdOptions{
		Release:    rel,
		Build:      o.Build,
		GroupTable: o.GroupTable,
		Native:     native,
		Kernel:     libKernel,
		Groups:     o.Groups,
		NoReset:    o.NoReset,
		Comment:    c.systemdHeader(rel, native, o),
	}

	out, err := p.MarshalSystemd(lib)
	if err == nil {
		return withDirectives(out, dirs, o.NoReset), infos, nil
	}

	if !errors.Is(err, seccomp.ErrNotRepresentable) {
		return nil, infos, fmt.Errorf("policy: %s: %w", c.Name, err)
	}

	diags := c.explain(p, src, lib, err)

	if o.Lossy != LossyStrict {
		return nil, infos, &notRepresentable{diags}
	}

	// What stays wrong when the verdicts may only get stricter.
	lib.Lossy = true

	out, err2 := p.MarshalSystemd(lib)
	if err2 != nil {
		hard := c.explain(p, src, lib, err2)
		rest := Diagnostics{}

		for _, d := range diags {
			if i := slices.IndexFunc(hard, func(h Diagnostic) bool { return h.Pos == d.Pos && h.Rule == d.Rule }); i >= 0 {
				d.Msg += " (Lossy: Strict has no stricter verdict for it)"
				rest = append(rest, d)

				continue
			}

			infos = append(infos, c.replaced(d))
		}

		if len(rest) == 0 {
			rest = hard
		}

		return nil, infos, &notRepresentable{rest}
	}

	for _, d := range diags {
		infos = append(infos, c.replaced(d))
	}

	return withDirectives(out, dirs, o.NoReset), infos, nil
}

// withDirectives appends the lines of the directives to a drop-in. The empty
// assignments that reset a list left by the vendor unit are left out with
// NoReset.
func withDirectives(out []byte, dirs []*directive, noReset bool) []byte {
	if len(dirs) == 0 {
		return out
	}

	var sb strings.Builder

	sb.Write(out)

	if !strings.HasSuffix(sb.String(), "\n") {
		sb.WriteByte('\n')
	}

	for _, d := range dirs {
		for _, l := range d.lines {
			if noReset && l == d.name+"=" {
				continue
			}

			sb.WriteString(l)
			sb.WriteByte('\n')
		}
	}

	return []byte(sb.String())
}

// directiveInfo reports the rules that a directive stands for.
func (c *Compiled) directiveInfo(d *directive, src []Source) Diagnostic {
	var pos Pos

	var rule string

	seen := map[int]bool{}

	var names []string

	for _, i := range d.original {
		s := src[i]
		if pos.Line == 0 {
			pos, rule = s.Pos, s.Rule
		}

		if !seen[s.Index] {
			seen[s.Index] = true

			if s.Rule != "" {
				names = append(names, s.Rule)
			} else {
				names = append(names, fmt.Sprintf("rule %d", s.Index))
			}
		}
	}

	return Diagnostic{
		Pos: pos, Severity: SeverityInfo, Code: CodeSystemdDirective, Rule: rule,
		Msg: fmt.Sprintf("%s are written as %s (the filter that systemd installs for it has the verdicts of those rules on every call and argument value tried)", strings.Join(names, ", "), d.lines[len(d.lines)-1]),
	}
}

// replaced turns the finding for a rule into the info that says Lossy: Strict
// wrote a stricter verdict for it.
func (c *Compiled) replaced(d Diagnostic) Diagnostic {
	d.Severity = SeverityInfo
	d.Code = CodeLossy
	d.Msg += "; replaced by the most restrictive verdict systemd can write"

	return d
}

// DiagnosticsOf returns the diagnostics carried by an error of
// Compiled.Systemd, or nil.
func DiagnosticsOf(err error) Diagnostics {
	var e *notRepresentable
	if errors.As(err, &e) {
		return e.diags
	}

	return nil
}

func (c *Compiled) systemdHeader(rel int, native seccomp.Arch, o SystemdOptions) string {
	src := "<unknown>"
	if c.doc != nil && c.doc.file != "" {
		src = c.doc.file
	}

	version := strconv.Itoa(rel)

	switch {
	case o.Build != "":
		version += " (" + o.Build + ")"
	case o.GroupTable != nil:
		version += " (groups of the host)"
	}

	head := fmt.Sprintf("Generated by bpf-seccomp from %s (policy %s).\nsystemd %s on %v. Do not edit; change the policy and compile again.",
		src, c.Name, version, native)

	for _, l := range c.Layers {
		head += fmt.Sprintf("\nLayer %s (policy %s) %s", l.Name, l.Policy, l.Digest)

		if len(l.Dropped) > 0 {
			head += ", dropped: " + strings.Join(l.Dropped, " ")
		}
	}

	return head
}

// systemdParts works out what the drop-in says: the directives that stand
// for argument rules, and the policy left for SystemCallFilter= with the
// source of each of its rules. A policy with layers is taken apart: systemd
// installs each directive as a filter of its own, so the directives are
// found in each layer, and what is left of the layers is stacked into the
// one filter of SystemCallFilter=, whose allow and deny lines systemd
// intersects.
func (c *Compiled) systemdParts(native seccomp.Arch, rel int) ([]*directive, *seccomp.Policy, []Source, Diagnostics, error) {
	if len(c.parts) == 0 {
		whole, wholeSrc, infos := c.narrow(c.Policy, c.Sources, native)

		// Rules that systemd has a directive for are written as the
		// directive.
		dirs, p, kept := recogniseDirectives(whole, rel)

		src := make([]Source, len(kept))
		for i, k := range kept {
			src[i] = wholeSrc[k]
		}

		for _, d := range dirs {
			infos = append(infos, c.directiveInfo(d, wholeSrc))
		}

		return dirs, p, src, infos, nil
	}

	var (
		dirs  []*directive
		rests []*seccomp.Policy
		srcs  [][]Source
		infos Diagnostics
	)

	byName := map[string]string{}

	for i, part := range c.parts {
		whole, wholeSrc, cut := c.narrow(part, c.partSrc[i], native)
		if i == 0 {
			infos = append(infos, cut...)
		}

		found, rest, kept := recogniseDirectives(whole, rel)

		for _, d := range found {
			if prev, dup := byName[d.name]; dup {
				diag := Diagnostic{
					Pos: c.doc.lookup("spec.extends"), Severity: SeverityError, Code: CodeSystemdUnrepresentable,
					Msg: fmt.Sprintf("systemd cannot express %s= for two layers (%s and %s): it merges the lists of the assignments instead of intersecting them", d.name, prev, c.layerLabel(i)),
				}

				return nil, nil, nil, infos, &notRepresentable{Diagnostics{diag}}
			}

			byName[d.name] = c.layerLabel(i)
			dirs = append(dirs, d)
			infos = append(infos, c.directiveInfo(d, wholeSrc))
		}

		src := make([]Source, len(kept))
		for j, k := range kept {
			src[j] = wholeSrc[k]
		}

		rests = append(rests, rest)
		srcs = append(srcs, src)
	}

	p, err := seccomp.Stack(rests...)
	if err != nil {
		return nil, nil, nil, infos, fmt.Errorf("policy: %s: %w", c.Name, err)
	}

	src := make([]Source, len(p.Rules))
	for i, r := range p.Rules {
		src[i] = attribute(r, rests, srcs, c.partNames, c.partDocs)
	}

	return dirs, p, src, infos, nil
}

// layerLabel names part i of a stacked policy.
func (c *Compiled) layerLabel(i int) string {
	if n := c.partNames[i]; n != "" {
		return "layer " + n
	}

	return "the policy itself"
}

// systemdFamily is the architectures a systemd on the machine installs
// filters for.
func systemdFamily(native seccomp.Arch) []seccomp.Arch {
	switch native {
	case seccomp.ArchX86_64, seccomp.ArchX32:
		return []seccomp.Arch{seccomp.ArchI386, seccomp.ArchX32, seccomp.ArchX86_64}
	case seccomp.ArchAARCH64:
		return []seccomp.Arch{seccomp.ArchARM, seccomp.ArchAARCH64}
	}

	return []seccomp.Arch{native}
}

// inferNative guesses the machine from the architectures of a policy: the
// only one, or the family they all belong to. Several families give x86_64.
func inferNative(arches []seccomp.Arch) seccomp.Arch {
	if len(arches) == 1 {
		return arches[0]
	}

	for _, native := range []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64} {
		fam := systemdFamily(native)

		if len(arches) > 0 && !slices.ContainsFunc(arches, func(a seccomp.Arch) bool { return !slices.Contains(fam, a) }) {
			return native
		}
	}

	return seccomp.ArchX86_64
}

// narrow cuts the policy down to the architectures of the machine. It returns
// the policy, the document rule behind each of its rules, and an info for
// what it left out.
func (c *Compiled) narrow(pol *seccomp.Policy, sources []Source, native seccomp.Arch) (*seccomp.Policy, []Source, Diagnostics) {
	fam := systemdFamily(native)

	out := *pol
	out.Arches = nil

	var cut []string

	for _, a := range pol.Arches {
		if slices.Contains(fam, a) {
			out.Arches = append(out.Arches, a)
		} else {
			cut = append(cut, a.String())
		}
	}

	if len(cut) == 0 {
		return pol, sources, nil
	}

	out.Rules = nil

	var src []Source

	for i, r := range pol.Rules {
		if c.leftOut(r, out.Arches) {
			continue
		}

		if len(r.Arches) > 0 {
			r.Arches = slices.DeleteFunc(slices.Clone(r.Arches), func(a seccomp.Arch) bool { return !slices.Contains(fam, a) })
			if len(r.Arches) == 0 {
				continue
			}

			if len(r.Arches) == len(out.Arches) {
				r.Arches = nil
			}
		}

		out.Rules = append(out.Rules, r)
		src = append(src, sources[i])
	}

	info := Diagnostic{
		Severity: SeverityInfo,
		Code:     CodeSystemdNative,
		Msg: fmt.Sprintf("systemd filters the architectures of the machine only (%v): %s left out; give target.architectures to choose",
			native, strings.Join(cut, ", ")),
	}

	if c.doc != nil {
		info.Pos = c.doc.lookup("spec.target.architectures")
	}

	return &out, src, Diagnostics{info}
}

// leftOut reports whether the target lacks the call of r on every one of the
// architectures that r applies to, so that no group of the document meant it
// there. A policy for several architectures still has the rule for the ones
// that have the call.
func (c *Compiled) leftOut(r seccomp.Rule, arches []seccomp.Arch) bool {
	has := func(a seccomp.Arch) bool {
		if len(r.Arches) > 0 && !slices.Contains(r.Arches, a) {
			return false
		}

		var gated bool

		for _, tab := range c.tables {
			if tab.named[a][r.Syscall] {
				return true
			}

			gated = gated || tab.gated[a][r.Syscall]
		}

		return !gated
	}

	return !slices.ContainsFunc(arches, has)
}

var callsRE = regexp.MustCompile(`^\d+ calls, such as `)

var ruleIndexRE = regexp.MustCompile(`^rule \d+ \(([^)]*)\): `)

// reason takes the library error apart: what it says systemd cannot
// express, without the position it gives inside the compiled policy.
func reason(err error) (what, call string) {
	msg := err.Error()

	if _, rest, ok := strings.Cut(msg, "systemd cannot express "); ok {
		msg = rest
	}

	if m := ruleIndexRE.FindStringSubmatch(msg); m != nil {
		call = m[1]
		msg = msg[len(m[0]):]
	}

	return msg, call
}

// explain finds what makes the drop-in impossible: first the settings of the
// policy (default action, architectures), then each rule on its own. err is
// the error of the whole policy.
func (c *Compiled) explain(p *seccomp.Policy, src []Source, lib seccomp.SystemdOptions, err error) Diagnostics {
	var diags Diagnostics

	pos := func(path string) Pos {
		if c.doc == nil {
			return Pos{}
		}

		return c.doc.lookup(path)
	}

	base := *p
	base.Rules = nil

	if _, e := base.MarshalSystemd(lib); e != nil {
		what, _ := reason(e)

		path := "spec"

		switch {
		case strings.Contains(what, "default action"):
			path = "spec.defaultAction"
		case strings.Contains(what, "bad-architecture"):
			path = "spec.badArchAction"
		case strings.Contains(what, "architecture"):
			path = "spec.target.architectures"
		}

		return Diagnostics{{Pos: pos(path), Severity: SeverityError, Code: CodeSystemdUnrepresentable, Msg: "systemd cannot express " + what}}
	}

	type found struct {
		what  string
		calls []string
	}

	byRule := map[int]*found{}

	var order []int

	for i, r := range p.Rules {
		one := base
		one.Rules = []seccomp.Rule{r}

		_, e := one.MarshalSystemd(lib)
		if e == nil {
			continue
		}

		what, call := reason(e)
		what = callsRE.ReplaceAllString(what, "")

		if call == "" {
			call = r.Syscall
		}

		f := byRule[src[i].Index]
		if f == nil {
			f = &found{what: what}
			byRule[src[i].Index] = f
			order = append(order, src[i].Index)
		}

		if !slices.Contains(f.calls, call) {
			f.calls = append(f.calls, call)
		}
	}

	for _, idx := range order {
		f := byRule[idx]

		var s Source

		for _, x := range src {
			if x.Index == idx {
				s = x

				break
			}
		}

		diags = append(diags, Diagnostic{
			Pos:      s.Pos,
			Severity: SeverityError,
			Code:     CodeSystemdUnrepresentable,
			Rule:     s.Rule,
			Msg:      fmt.Sprintf("systemd cannot express %s (calls: %s)", f.what, listCalls(f.calls)),
		})
	}

	if len(diags) == 0 {
		// Only the whole policy fails, such as through the interplay of
		// two rules.
		what, _ := reason(err)

		diags = append(diags, Diagnostic{Pos: pos("spec.rules"), Severity: SeverityError, Code: CodeSystemdUnrepresentable, Msg: "systemd cannot express " + what})
	}

	sortDiags(diags)

	return diags
}

func listCalls(calls []string) string {
	slices.Sort(calls)

	if len(calls) > 6 {
		return strings.Join(calls[:6], ", ") + fmt.Sprintf(", and %d more", len(calls)-6)
	}

	return strings.Join(calls, ", ")
}
