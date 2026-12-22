package lint

import (
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/tetragon"
)

// copyStringFunc is the kernel function that Tetragon reads a string argument
// of a USDT probe with, and copyStringSince the mainline release that has it
// first.
const copyStringFunc = "bpf_copy_from_user_str"

var copyStringSince = bpf.KernelVersion{Major: 6, Minor: 12}

// usdt checks what a USDT probe needs of the kernel.
func (l *linter) usdt(h *tetragon.Hook, label string) {
	if !l.userProbe(label, "USDT probes") {
		return
	}

	if hasSet(h) {
		l.need(label, l.feat.Helper(ebpf.HelperProbeWriteUser), "Set on a USDT probe needs bpf_probe_write_user, which this kernel lacks")
	}

	if slices.ContainsFunc(h.Args, func(a tetragon.Arg) bool { return a.Type == "string" }) {
		l.copyString(label)
	}

	l.probe(h, label)
}

// probe checks the hook against the binary, when the options have it.
func (l *linter) probe(h *tetragon.Hook, label string) {
	r := l.opts.Binaries[h.Path]
	if r == nil {
		l.cannotTell(label, "cannot tell whether the binary has this probe with these arguments; Tetragon refuses the policy when it does not")

		return
	}

	arch, all, err := readProbes(r)
	if err != nil {
		l.add(SeverityError, label, "the probes of the binary cannot be read: %v", err)

		return
	}

	if l.kern != nil && l.kern.Arch != "" && l.kern.Arch != arch {
		l.cannotTell(label, "cannot tell whether the binary has this probe: the file is for %s and the kernel profile is for %s", arch, l.kern.Arch)

		return
	}

	var (
		names []string
		sites []probeSite
	)

	for _, s := range all {
		if s.provider == h.Provider && s.name == h.Probe {
			sites = append(sites, s)
		}

		names = append(names, s.provider+":"+s.name)
	}

	if len(sites) == 0 {
		l.add(SeverityError, label, "the binary has no such probe, so Tetragon refuses the policy%s", didYouMean(names, h.Provider+":"+h.Probe))

		return
	}

	// A probe at several places can describe its arguments differently.
	seen := map[string]bool{}

	for _, s := range sites {
		if !seen[s.args] {
			seen[s.args] = true

			l.probeArgs(h, label, probeArgs(arch, s.args))
		}
	}
}

// probeArgs checks the args of a hook against the arguments of its probe.
func (l *linter) probeArgs(h *tetragon.Hook, label string, args []probeArg) {
	for _, a := range h.Args {
		switch {
		case int(a.Index) >= len(args):
			then := "refuses the policy"
			if strings.HasPrefix(string(l.pol.Release), "v1.7.") {
				then = "refuses the policy or reads the value as 0"
			}

			l.add(SeverityError, label, "argument index %d is out of bounds: Tetragon can read %d arguments of the probe, and %s", a.Index, len(args), then)
		case args[a.Index].zero:
			l.add(SeverityError, label, "argument %d is %q, a form that Tetragon does not know: it reads the value as 0", a.Index, args[a.Index].text)
		}
	}

	for _, s := range h.Selectors {
		if s == nil {
			continue
		}

		for _, a := range s.MatchActions {
			if a.Name != tetragon.ActionSet || int(a.ArgIndex) >= len(h.Args) {
				continue
			}

			i := h.Args[a.ArgIndex].Index
			if int(i) >= len(args) {
				continue // reported above
			}

			if t := args[i]; !t.memory || t.size != 4 {
				l.add(SeverityError, label, "Set writes 4 bytes at a register plus an offset, and argument %d is %q", i, t.text)
			}
		}
	}
}

func hasSet(h *tetragon.Hook) bool {
	return slices.ContainsFunc(h.Selectors, func(s *tetragon.Selector) bool {
		return s != nil && slices.ContainsFunc(s.MatchActions, func(a tetragon.Action) bool { return a.Name == tetragon.ActionSet })
	})
}

// copyString checks for the function that a string argument needs. Tetragon
// refuses the policy without it. A distribution can add the function to an older
// release, and then the profile lists it.
func (l *linter) copyString(label string) {
	if l.kern == nil || l.kern.HasFunction(copyStringFunc) {
		return
	}

	v, err := bpf.ParseKernelVersion(l.kern.Release)
	if err == nil && !v.IsZero() && !v.AtLeast(copyStringSince) {
		l.add(SeverityError, label, "a string argument needs the function %s, which mainline has since %s, so Tetragon refuses the policy on this kernel", copyStringFunc, copyStringSince)

		return
	}

	l.cannotTell(label, "cannot tell: a string argument needs the function %s, which the kernel profile does not list", copyStringFunc)
}
