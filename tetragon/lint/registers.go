package lint

import (
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/tetragon"
)

// registersX86 are the register names Tetragon knows on x86_64.
var registersX86 = func() []string {
	names := []string{"rip", "eip"}

	for _, r := range []string{"a", "b", "c", "d"} {
		names = append(names, "r"+r+"x", "e"+r+"x", r+"x", r+"l")
	}

	for _, r := range []string{"si", "di", "bp", "sp"} {
		names = append(names, "r"+r, "e"+r, r, r+"l")
	}

	for i := 8; i <= 15; i++ {
		r := "r" + strconv.Itoa(i)
		names = append(names, r, r+"d", r+"w", r+"b")
	}

	return names
}()

// registersARM64 are the register names Tetragon knows on arm64. x31 is sp, and
// there is no lr.
var registersARM64 = func() []string {
	names := []string{"sp", "pc", "x31"}

	for i := 0; i <= 30; i++ {
		n := strconv.Itoa(i)
		names = append(names, "x"+n, "w"+n)
	}

	return names
}()

// setArguments is the number of arguments a Set action can write on a uprobe:
// those that the calling convention passes in registers.
var setArguments = map[string]uint32{"x86_64": 6, "arm64": 8}

// uprobeRegs checks the actions of a uprobe that write registers: what they need
// of the kernel, and the registers and arguments they name, which depend on the
// architecture.
func (l *linter) uprobeRegs(h *tetragon.Hook, label string, override bool) {
	// Before v1.8.0 Tetragon does not carry out a Set on a uprobe, so it needs
	// nothing.
	old := strings.HasPrefix(string(l.pol.Release), "v1.7.")

	set := false

	for _, s := range h.Selectors {
		if s == nil {
			continue
		}

		for _, a := range s.MatchActions {
			switch {
			case a.Name == tetragon.ActionSet && !old:
				set = true

				if n, ok := setArguments[l.kern.Arch]; ok && a.ArgIndex >= n {
					l.add(SeverityError, label, "Set argIndex %d is out of range: on %s the arguments 0 to %d are in registers", a.ArgIndex, l.kern.Arch, n-1)
				}
			case a.Name == tetragon.ActionOverride:
				l.argRegs(a.ArgRegs, label, old)
			}
		}
	}

	for _, a := range []struct {
		name string
		used bool
	}{{"Override", override}, {"Set", set}} {
		if !a.used {
			continue
		}

		// The action writes the user registers, a capability of its own rather
		// than bpf_override_return.
		switch l.feat.Feature(kernel.FeatureUprobeRegsWrite) {
		case kernel.Absent:
			l.add(SeverityError, label, "%s on a uprobe needs the kernel's uprobe register-write support (Linux 6.18+), which this kernel lacks", a.name)
		case kernel.Unknown:
			l.cannotTell(label, "kernel's uprobe register-write support is unknown (distros may backport it); %s cannot be verified offline", a.name)
		case kernel.Present:
		}
	}
}

// argRegs checks the registers that the assignments of an Override name.
func (l *linter) argRegs(assignments []string, label string, old bool) {
	var known, other []string

	otherArch := ""

	switch l.kern.Arch {
	case "x86_64":
		known, other, otherArch = registersX86, registersARM64, "arm64"
	case "arm64":
		known, other, otherArch = registersARM64, registersX86, "x86_64"
	default:
		return
	}

	for _, as := range assignments {
		for _, r := range registers(as) {
			switch {
			case slices.Contains(known, r):
			case slices.Contains(other, r):
				l.add(SeverityError, label, "argRegs %q: %s is a register of %s, and this kernel is for %s", as, r, otherArch, l.kern.Arch)
			case old && l.kern.Arch == "arm64" && slices.ContainsFunc(known, func(k string) bool { return len(k) > 1 && k != "sp" && k != "pc" && strings.HasPrefix(r, k) }):
				// v1.7 reads w0 from a name such as w0junk.
			default:
				l.add(SeverityError, label, "argRegs %q: Tetragon knows no register %s on %s", as, r, l.kern.Arch)
			}
		}
	}
}

// registers returns the names of the registers in an assignment: DST=%SRC,
// DST=OFFSET%SRC, DST=OFFSET(%SRC), DST=NUMBER or DST=cel(EXPRESSION).
func registers(assignment string) []string {
	dst, src, _ := strings.Cut(assignment, "=")
	names := []string{strings.TrimSpace(dst)}

	src = strings.TrimSpace(src)
	if strings.HasPrefix(src, "cel(") {
		return names // the expression names arguments, not registers
	}

	if _, r, ok := strings.Cut(src, "%"); ok {
		names = append(names, strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(r), ")")))
	}

	return names
}
