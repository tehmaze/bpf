package lint

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/kernel/symbols"
	"github.com/tehmaze/bpf/tetragon"
)

// Severity ranks a [Finding].
type Severity int

const (
	// SeverityError is a policy that cannot work on the kernel.
	SeverityError Severity = iota

	// SeverityWarning is something the lint could not settle.
	SeverityWarning
)

// String returns "error" or "warning".
func (s Severity) String() string {
	if s == SeverityError {
		return "error"
	}

	return "warning"
}

// Finding is one result of [Lint].
type Finding struct {
	// Severity is the rank of the finding.
	Severity Severity

	// Policy is the policy name.
	Policy string

	// Hook is a label such as "kprobe security_file_open" or "tracepoint
	// raw_syscalls/sys_enter". It is empty for a finding about the whole
	// policy.
	Hook string

	// Message says what is wrong.
	Message string
}

// LintOptions tune [Lint].
type LintOptions struct {
	// NoKprobeMulti means the agent attaches kprobes one at a time.
	NoKprobeMulti bool
}

// Lint checks policies against a recorded kernel and its feature set. A nil
// feat means a kernel without restrictions. The findings come in policy and
// hook order.
func Lint(pols []*tetragon.Policy, kern *symbols.Profile, feat *kernel.Set, opts LintOptions) []Finding {
	var out []Finding

	for _, pol := range pols {
		l := linter{pol: pol, kern: kern, feat: feat, opts: opts}
		l.policy()
		out = append(out, l.out...)
	}

	return out
}

type linter struct {
	pol  *tetragon.Policy
	kern *symbols.Profile
	feat *kernel.Set
	opts LintOptions
	out  []Finding
}

func (l *linter) add(sev Severity, hook, format string, args ...any) {
	l.out = append(l.out, Finding{Severity: sev, Policy: l.pol.Name, Hook: hook, Message: fmt.Sprintf(format, args...)})
}

// need reports a missing feature: an error if absent, a warning if unknown.
func (l *linter) need(hook string, st kernel.State, format string, args ...any) {
	switch st {
	case kernel.Absent:
		l.add(SeverityError, hook, format, args...)
	case kernel.Unknown:
		l.add(SeverityWarning, hook, "cannot tell: "+format, args...)
	case kernel.Present:
	}
}

func (l *linter) policy() {
	var override, signal bool

	for _, h := range l.pol.Spec.KProbes {
		o, s := l.hook(h)
		override, signal = override || o, signal || s
	}

	for _, h := range l.pol.Spec.Tracepoints {
		o, s := l.hook(h)
		override, signal = override || o, signal || s
	}

	// An LSM hook overrides by returning the error from the program, not
	// through bpf_override_return, so only its signals count.
	for _, h := range l.pol.Spec.LSMHooks {
		_, s := l.hook(h)
		signal = signal || s
	}

	// A uprobe has no return value to replace: its Override writes registers,
	// which uprobe checks against the kernel capability, so only its signals
	// count here.
	for _, h := range l.pol.Spec.UProbes {
		_, s := l.hook(h)
		signal = signal || s
	}

	if override {
		l.need("", l.feat.Helper(ebpf.HelperOverrideReturn), "Override needs bpf_override_return, which this kernel lacks")
	}

	if signal {
		l.need("", l.feat.Helper(ebpf.HelperSendSignal), "Sigkill/Signal needs bpf_send_signal, which this kernel lacks")
	}
}

// hook lints one hook and reports whether it has an Override action and a
// Sigkill or Signal action.
func (l *linter) hook(h *tetragon.Hook) (override, signal bool) {
	if h == nil {
		return false, false
	}

	label := hookLabel(h)

	for _, s := range h.Selectors {
		if s == nil {
			continue
		}

		for _, a := range slices.Concat(s.MatchActions, s.MatchReturnActions) {
			switch a.Name { //nolint:exhaustive // only these three change the lint.
			case tetragon.ActionOverride:
				override = true
			case tetragon.ActionSigkill, tetragon.ActionSignal:
				signal = true
			}
		}
	}

	switch h.Kind {
	case tetragon.HookKprobe:
		l.kprobe(h, label, override)
	case tetragon.HookTracepoint:
		l.tracepoint(h, label)
	case tetragon.HookLSM:
		l.lsm(h, label)
	case tetragon.HookUprobe:
		l.uprobe(h, label, override)
	}

	return override, signal
}

func hookLabel(h *tetragon.Hook) string {
	switch h.Kind {
	case tetragon.HookTracepoint:
		return "tracepoint " + h.Subsystem + "/" + h.Event
	case tetragon.HookLSM:
		return "lsm " + h.Call
	case tetragon.HookUprobe:
		return "uprobe " + h.Path
	}

	if len(h.Calls) == 1 || len(h.Calls) == 0 {
		return "kprobe " + h.Call
	}

	return fmt.Sprintf("kprobe %s (%d functions)", h.Call, len(h.Calls))
}

func (l *linter) kprobe(h *tetragon.Hook, label string, override bool) {
	for _, name := range h.Calls {
		found := l.resolve(h, name)

		switch {
		case len(found) == 0 && h.IgnoreCallNotFound:
			l.add(SeverityWarning, label, "function %q not in this kernel (ignored by callNotFound)", name)
		case len(found) == 0:
			l.add(SeverityError, label, "function %q not in this kernel", name)
		case override:
			if !slices.ContainsFunc(found, l.kern.CanOverride) {
				l.add(SeverityError, label, "Override target %q is not on the kernel's error-injection list", name)
			}
		}

		// A function on the kernel's kprobe blacklist cannot be probed; the
		// attach fails. This holds whether or not the hook overrides.
		if i := slices.IndexFunc(found, l.kern.Blacklisted); i >= 0 {
			l.add(SeverityError, label, "function %q is on the kernel's kprobe blacklist and cannot be probed", found[i])
		}
	}

	if l.opts.NoKprobeMulti {
		l.need(label, l.feat.ProgramType(progs.TypeKprobe), "kernel has no kprobe programs")
	} else {
		l.need(label, l.feat.AttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti), "kernel has no kprobe-multi attach")
	}
}

// resolve returns the symbols that name denotes in the kernel: the function
// itself and, for a syscall, its architecture wrappers.
func (l *linter) resolve(h *tetragon.Hook, name string) []string {
	cands := []string{name}

	if h.Syscall {
		cands = append(cands, "__se_"+name)

		switch l.kern.Arch {
		case "x86_64":
			cands = append(cands, "__x64_"+name, "__ia32_"+name)
		case "arm64":
			cands = append(cands, "__arm64_"+name)
		}
	}

	var found []string

	for _, c := range cands {
		if l.kern.HasFunction(c) {
			found = append(found, c)
		}
	}

	return found
}

func (l *linter) tracepoint(h *tetragon.Hook, label string) {
	if !l.kern.HasTracepoint(h.Subsystem, h.Event) {
		if h.Raw {
			l.add(SeverityWarning, label, "raw tracepoint %s:%s not found; cannot be fully verified offline", h.Subsystem, h.Event)
		} else {
			l.add(SeverityError, label, "tracepoint %s:%s not in this kernel", h.Subsystem, h.Event)
		}
	}

	l.need(label, l.feat.ProgramType(progs.TypeTracepoint), "kernel has no tracepoint programs")

	if h.Raw {
		l.need(label, l.feat.ProgramType(progs.TypeRawTracepoint), "kernel has no raw tracepoint programs")
	}
}

// uprobe checks that the kernel can run uprobe programs. They load as kprobe
// programs and attach through perf events, which needs CONFIG_UPROBE_EVENTS;
// Tetragon falls back to that when uprobe-multi is not there, so the
// uprobe-multi attach is not required. Whether the path and symbols exist in
// the binary is not known offline.
func (l *linter) uprobe(h *tetragon.Hook, label string, override bool) {
	if h.Path == "" {
		return
	}

	if v, ok := l.feat.Config("UPROBE_EVENTS"); ok && v != "y" {
		l.add(SeverityError, label, "kernel is built without CONFIG_UPROBE_EVENTS (UPROBE_EVENTS=%s)", v)

		return
	}

	l.need(label, l.feat.ProgramType(progs.TypeKprobe), "kernel has no kprobe programs, which uprobes load as")

	if !override {
		return
	}

	// Override on a uprobe writes the user registers, a capability of its own
	// rather than bpf_override_return.
	switch l.feat.Feature(kernel.FeatureUprobeRegsWrite) {
	case kernel.Absent:
		l.add(SeverityError, label, "Override on a uprobe needs the kernel's uprobe register-write support (Linux 6.18+), which this kernel lacks")
	case kernel.Unknown:
		l.add(SeverityWarning, label, "kernel's uprobe register-write support is unknown (distros may backport it); Override cannot be verified offline")
	case kernel.Present:
	}
}

// lsmFuncPrefix starts the kernel function behind each BPF LSM hook: Tetragon
// attaches an LSM hook to bpf_lsm_<hook>, which exists only for the hooks a
// BPF program can attach to.
const lsmFuncPrefix = "bpf_lsm_"

// lsm checks that the kernel can run BPF LSM programs and has the hook.
//
// Override needs no error-injection entry: the hook returns the error.
func (l *linter) lsm(h *tetragon.Hook, label string) {
	if v, ok := l.feat.Config("BPF_LSM"); ok && v != "y" {
		l.add(SeverityError, label, "kernel is built without CONFIG_BPF_LSM (BPF_LSM=%s)", v)

		return
	}

	switch st := l.feat.ProgramType(progs.TypeLSM); st {
	case kernel.Present:
		l.need(label, l.feat.AttachType(progs.TypeLSM, progs.AttachLSMMAC), "kernel has no BPF LSM attach")
	default:
		l.need(label, st, "kernel has no LSM programs")
	}

	l.lsmHook(h, label)
}

// lsmHook checks the hook name against the kernel's bpf_lsm_ functions. A
// profile that lists none was recorded on a kernel without BPF LSM or
// without the function list, so the name cannot be checked.
func (l *linter) lsmHook(h *tetragon.Hook, label string) {
	if l.kern == nil || h.Call == "" {
		return
	}

	if !slices.ContainsFunc(l.kern.Functions, func(f string) bool { return strings.HasPrefix(f, lsmFuncPrefix) }) {
		l.add(SeverityWarning, label, "cannot tell: the kernel profile lists no %s functions, so LSM hook %q is not checked", lsmFuncPrefix, h.Call)

		return
	}

	if !l.kern.HasFunction(lsmFuncPrefix + h.Call) {
		l.add(SeverityError, label, "LSM hook %q not in this kernel (no %s%s function)", h.Call, lsmFuncPrefix, h.Call)
	}
}
