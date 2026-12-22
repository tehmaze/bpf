package lint

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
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

	// SeverityWarning is something the lint could not settle, or that the
	// policy says to ignore.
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

	// Unknown is set for a warning that the lint cannot tell whether the policy
	// works: the kernel's data does not say, or it depends on the programs that
	// run there.
	Unknown bool
}

// LintOptions tune [Lint].
type LintOptions struct {
	// NoKprobeMulti means the agent runs with --disable-kprobe-multi and
	// attaches kprobes one at a time. It also does so by itself on a kernel
	// without kprobe-multi, which Lint takes from the feature set.
	NoKprobeMulti bool

	// Binaries are the binaries and shared libraries that the USDT probes of the
	// policies are in, by the path that the policy gives. With the binary, Lint
	// checks that it has the probe and the arguments the policy uses; without,
	// it cannot tell.
	Binaries map[string]io.ReaderAt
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

// cannotTell reports what the kernel's data does not settle.
func (l *linter) cannotTell(hook, format string, args ...any) {
	l.add(SeverityWarning, hook, format, args...)
	l.out[len(l.out)-1].Unknown = true
}

// need reports a missing feature: an error if absent, a warning if unknown.
func (l *linter) need(hook string, st kernel.State, format string, args ...any) {
	switch st {
	case kernel.Absent:
		l.add(SeverityError, hook, format, args...)
	case kernel.Unknown:
		l.cannotTell(hook, "cannot tell: "+format, args...)
	case kernel.Present:
	}
}

// featArch returns the architecture of the feature set as a kernel profile
// names it. A set that was not measured, such as that of [kernel.Mainline],
// describes x86_64.
func (l *linter) featArch() string {
	switch a := l.feat.Arch(); a {
	case "":
		return "x86_64"
	case "aarch64":
		return "arm64"
	default:
		return a
	}
}

// otherArch reports whether the features are of another architecture than the
// kernel.
func (l *linter) otherArch() bool {
	return l.feat != nil && l.kern != nil && l.kern.Arch != "" && l.kern.Arch != l.featArch()
}

func (l *linter) policy() {
	var override, signal bool

	if l.otherArch() {
		l.cannotTell("", "cannot tell: the features are those of a kernel for %s and the kernel profile is for %s, which can lack some of them", l.featArch(), l.kern.Arch)
	}

	// A kprobe on a function that is not a system call overrides through an
	// fmod_ret program, which kprobe checks.
	for _, h := range l.pol.Spec.KProbes {
		o, s := l.hook(h)
		override, signal = override || o && h.Syscall, signal || s
	}

	l.duplicates()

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

	// An Override on a USDT probe does nothing, so it needs nothing.
	for _, h := range l.pol.Spec.USDTs {
		_, s := l.hook(h)
		signal = signal || s
	}

	if override {
		l.overrideReturn()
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

	l.subStrings(h, label)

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
	case tetragon.HookUSDT:
		l.usdt(h, label)
	}

	return override, signal
}

// subStringFuncs are the kernel functions that the substring operators call,
// with the mainline release that has them first.
var subStringFuncs = []struct {
	op    tetragon.Operator
	fn    string
	since bpf.KernelVersion
}{
	{tetragon.OpSubString, "bpf_strnstr", bpf.KernelVersion{Major: 6, Minor: 17}},
	{tetragon.OpSubStringIgnCase, "bpf_strncasestr", bpf.KernelVersion{Major: 6, Minor: 19}},
}

// subStrings reports the substring operators of h that never match because the
// kernel lacks the function they call. Tetragon loads such a policy. A
// distribution can add the function to an older release, and then the profile
// lists it.
func (l *linter) subStrings(h *tetragon.Hook, label string) {
	if l.kern == nil {
		return
	}

	for _, f := range subStringFuncs {
		used := slices.ContainsFunc(h.Selectors, func(s *tetragon.Selector) bool {
			return s != nil && slices.ContainsFunc(slices.Concat(s.MatchArgs, s.MatchReturnArgs), func(a tetragon.ArgFilter) bool { return a.Operator == f.op })
		})
		if !used || l.kern.HasFunction(f.fn) {
			continue
		}

		switch v, err := bpf.ParseKernelVersion(l.kern.Release); {
		case err != nil || v.IsZero():
			l.cannotTell(label, "cannot tell: %s never matches on a kernel without the function %s, which the kernel profile does not list", f.op, f.fn)
		case !v.AtLeast(f.since):
			l.add(SeverityError, label, "%s never matches on this kernel: it needs the function %s, which mainline has since %s", f.op, f.fn, f.since)
		}
	}
}

func hookLabel(h *tetragon.Hook) string {
	switch h.Kind {
	case tetragon.HookTracepoint:
		return "tracepoint " + h.Subsystem + "/" + h.Event
	case tetragon.HookLSM:
		return "lsm " + h.Call
	case tetragon.HookUprobe:
		return "uprobe " + h.Path
	case tetragon.HookUSDT:
		return "usdt " + h.Path + " " + h.Provider + ":" + h.Probe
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
			l.add(SeverityWarning, label, "function %q is not in the kernel profile; callNotFound ignores it if the kernel lacks it%s", name, didYouMean(l.kern.Functions, name))
		case len(found) == 0 && h.Syscall:
			// A system call is built into the kernel, never in a module.
			l.add(SeverityError, label, "function %q not in this kernel", name)
		case len(found) == 0 && l.kern.Blacklisted(name):
			l.add(SeverityError, label, "function %q is on the kernel's kprobe blacklist and cannot be probed", name)
		case len(found) == 0:
			l.missing(label, fmt.Sprintf("function %q", name), l.kern.Functions, name)
		case override && h.Syscall:
			if !slices.ContainsFunc(found, l.kern.CanOverride) {
				l.add(SeverityError, label, "Override target %q is not on the kernel's error-injection list", name)
			}
		}

		if len(found) > 0 {
			l.unreached(h, label, name)
		}

		// A function on the kernel's kprobe blacklist cannot be probed; the
		// attach fails. This holds whether or not the hook overrides.
		if i := slices.IndexFunc(found, l.kern.Blacklisted); i >= 0 {
			l.add(SeverityError, label, "function %q is on the kernel's kprobe blacklist and cannot be probed", found[i])
		}
	}

	if override && !h.Syscall {
		l.need(label, l.fmodRet(), "Override on a function that is not a system call needs fmod_ret programs, which this kernel lacks")

		if hasOverride(h) {
			l.overrideMulti(label)
		}
	}

	// Without kprobe-multi Tetragon attaches the kprobes one by one, so its
	// absence is no finding.
	l.need(label, l.feat.ProgramType(progs.TypeKprobe), "kernel has no kprobe programs")
}

// hasOverride reports whether h has an Override that Tetragon carries out: the
// one of a return probe is ignored.
func hasOverride(h *tetragon.Hook) bool {
	return slices.ContainsFunc(h.Selectors, func(s *tetragon.Selector) bool {
		return s != nil && slices.ContainsFunc(s.MatchActions, func(a tetragon.Action) bool { return a.Name == tetragon.ActionOverride })
	})
}

// overrideMulti checks an Override through an fmod_ret program, which Tetragon
// refuses when it attaches the kprobes with kprobe-multi.
func (l *linter) overrideMulti(label string) {
	const msg = "Tetragon refuses an Override on a function that is not a system call when it attaches kprobes with kprobe-multi; run it with --disable-kprobe-multi, or set the policy option disable-kprobe-multi to true"

	switch l.kprobeMulti() {
	case kernel.Present:
		l.add(SeverityError, label, msg)
	case kernel.Unknown:
		l.cannotTell(label, "cannot tell whether the kernel has kprobe-multi: "+msg)
	case kernel.Absent:
	}
}

// optionNoKprobeMulti reports whether the policy turns kprobe-multi off.
func (l *linter) optionNoKprobeMulti() bool {
	return slices.ContainsFunc(l.pol.Spec.Options, func(o tetragon.Option) bool {
		on, err := strconv.ParseBool(o.Value)

		return o.Name == "disable-kprobe-multi" && err == nil && on
	})
}

// overrideReturn checks that the kernel has bpf_override_return, which an
// Override on a system call needs. The helper is known to every kernel since
// 4.16, but only one built with CONFIG_BPF_KPROBE_OVERRIDE lets a program use it.
func (l *linter) overrideReturn() {
	st := l.feat.Helper(ebpf.HelperOverrideReturn)
	if st == kernel.Present && l.feat != nil {
		switch v, ok := l.feat.Config("BPF_KPROBE_OVERRIDE"); {
		case !ok:
			l.cannotTell("", "cannot tell: Override on a system call needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE, and its configuration is not known")
		case v != "y":
			l.add(SeverityError, "", "Override on a system call needs bpf_override_return, but the kernel is built without CONFIG_BPF_KPROBE_OVERRIDE")
		}

		return
	}

	l.need("", st, "Override needs bpf_override_return, which this kernel lacks")
}

// trampolineARM64 is a release whose arm64 kernel is known to run fmod_ret and
// LSM programs; that of 6.1 does not.
var trampolineARM64 = bpf.KernelVersion{Major: 6, Minor: 12}

// fmodRet is the state of fmod_ret programs in the kernel.
func (l *linter) fmodRet() kernel.State {
	return l.trampoline(l.feat.AttachType(progs.TypeTracing, progs.AttachModifyReturn))
}

// trampoline returns the state of a program that attaches through a BPF
// trampoline, given what the feature set says. arm64 has had them for a shorter
// time than x86_64, so a feature set that is not for arm64 says nothing about
// it.
func (l *linter) trampoline(st kernel.State) kernel.State {
	if st != kernel.Present || !l.otherArch() || l.kern.Arch != "arm64" {
		return st
	}

	if v, err := bpf.ParseKernelVersion(l.kern.Release); err == nil && !v.IsZero() && v.AtLeast(trampolineARM64) {
		return st
	}

	return kernel.Unknown
}

// missing reports a function or tracepoint, called what, that the profile does
// not list. It can be in a module that was not loaded when the kernel was
// recorded, so its absence does not settle whether the kernel has it.
func (l *linter) missing(label, what string, list []string, name string) {
	l.cannotTell(label, "cannot tell: %s is not in the kernel profile, but it can be in a module the profile does not cover (%s)%s",
		what, recordedModules(l.kern.Modules), didYouMean(list, name))
}

// maxModuleNames is how many modules a finding names; a longer list is counted.
const maxModuleNames = 5

func recordedModules(mods []string) string {
	switch n := len(mods); {
	case n == 0:
		return "no modules were recorded"
	case n <= maxModuleNames:
		return "recorded modules: " + strings.Join(mods, ", ")
	default:
		return fmt.Sprintf("%d modules were recorded", n)
	}
}

// didYouMean suggests the first name of list that is one typing error away from
// name, for the end of a message; it is empty if there is none.
func didYouMean(list []string, name string) string {
	if i := slices.IndexFunc(list, func(s string) bool { return oneEdit(s, name) }); i >= 0 {
		return fmt.Sprintf("; did you mean %q?", list[i])
	}

	return ""
}

// oneEdit reports whether a and b differ by one byte that is added, dropped or
// replaced, or by two neighbours that are swapped.
func oneEdit(a, b string) bool {
	if len(a) < len(b) {
		a, b = b, a
	}

	if len(a)-len(b) > 1 || a == b {
		return false
	}

	i := 0
	for i < len(b) && a[i] == b[i] {
		i++
	}

	if len(a) > len(b) {
		return a[i+1:] == b[i:]
	}

	return a[i+1:] == b[i+1:] ||
		i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}

// resolve returns the symbols that name denotes in the kernel: the function
// itself and, for a syscall, its architecture wrappers.
func (l *linter) resolve(h *tetragon.Hook, name string) []string {
	cands := []string{name}

	switch {
	case h.Syscall && strings.Contains(name, "/"):
		cands = []string{l.symbol(h, name)} // the entry names the ABI
	case h.Syscall:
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
			l.cannotTell(label, "raw tracepoint %s:%s not found; cannot be fully verified offline", h.Subsystem, h.Event)
		} else {
			name := h.Subsystem + ":" + h.Event
			l.missing(label, "tracepoint "+name, l.kern.Tracepoints, name)
		}
	}

	l.need(label, l.feat.ProgramType(progs.TypeTracepoint), "kernel has no tracepoint programs")

	if h.Raw {
		l.need(label, l.feat.ProgramType(progs.TypeRawTracepoint), "kernel has no raw tracepoint programs")

		return
	}

	l.tracepointArgs(h, label)
}

const (
	// firstField is the index of the first field of a tracepoint itself, after
	// the common fields, on a mainline kernel. On a kernel without the
	// mainline fields it is the index of lazyCountField.
	firstField = 4

	lazyCountField = "common_preempt_lazy_count"
)

// commonFields are the fields at the start of every tracepoint record of a
// mainline kernel.
var commonFields = [firstField]string{"common_type", "common_flags", "common_preempt_count", "common_pid"}

// fieldLayout describes the start of a tracepoint record, for a reader to
// compare with the format file of the event.
func fieldLayout(h *tetragon.Hook, lazyCount bool) string {
	names := commonFields[:]
	if lazyCount {
		names = append(slices.Clone(names), lazyCountField)
	}

	var sb strings.Builder

	for i, n := range names {
		if i > 0 {
			sb.WriteString(", ")
		}

		fmt.Fprintf(&sb, "%d %s", i, n)
	}

	return fmt.Sprintf("assumed fields: %s; the event's own fields start at %d (compare %s)", sb.String(), len(names), formatFile(h))
}

// formatFile is the file in which a kernel describes the fields of a tracepoint.
func formatFile(h *tetragon.Hook) string {
	return "/sys/kernel/tracing/events/" + h.Subsystem + "/" + h.Event + "/format"
}

// tracepointArgs checks the argument indexes of a tracepoint hook. An index is
// the position of a field in the record, common fields included, so it means
// another field on a kernel that has one common field more.
func (l *linter) tracepointArgs(h *tetragon.Hook, label string) {
	fields := l.feat.Feature(kernel.FeatureMainlineTracepointFields)

	// The system call number is the first field of the raw_syscalls events,
	// so there the type tells which field the policy means.
	number := uint32(firstField)
	if fields == kernel.Absent {
		number++
	}

	layout := fieldLayout(h, fields == kernel.Absent)
	unknown := false

	for _, a := range h.Args {
		isNumber := h.Subsystem == "raw_syscalls" && strings.EqualFold(a.Type, "syscall64")

		switch {
		case a.Index < firstField && !isNumber:
			// A common field that every kernel has.
		case fields == kernel.Unknown:
			unknown = true
		case fields == kernel.Absent && a.Index == firstField:
			l.add(SeverityError, label, "argument index %d is the field %s on this kernel; the field that mainline has there is index %d; %s", a.Index, lazyCountField, a.Index+1, layout)
		case isNumber && a.Index != number:
			l.add(SeverityError, label, "argument index %d is not the system call number, which is index %d on this kernel; %s", a.Index, number, layout)
		case fields == kernel.Absent && !isNumber:
			l.cannotTell(label, "cannot tell whether the policy was written for this kernel: argument index %d is the field that mainline has at index %d, because this kernel has %s at index %d; the field that mainline has at index %d is index %d; %s", a.Index, a.Index-1, lazyCountField, firstField, a.Index, a.Index+1, layout)
		}
	}

	if unknown {
		l.cannotTell(label, "cannot tell: some kernels have the field %s at index %d, which moves the fields after it up by one, and it is not known whether this one has; look in %s on that kernel", lazyCountField, firstField, formatFile(h))
	}
}

// userProbe checks that the kernel can run the programs of a uprobe or USDT
// probe, which kind names, and reports whether it can. They load as kprobe
// programs and attach through perf events, which needs CONFIG_UPROBE_EVENTS;
// Tetragon falls back to that when uprobe-multi is not there, so the
// uprobe-multi attach is not required.
func (l *linter) userProbe(label, kind string) bool {
	if v, ok := l.feat.Config("UPROBE_EVENTS"); ok && v != "y" {
		l.add(SeverityError, label, "kernel is built without CONFIG_UPROBE_EVENTS (UPROBE_EVENTS=%s)", v)

		return false
	}

	l.need(label, l.feat.ProgramType(progs.TypeKprobe), "kernel has no kprobe programs, which %s load as", kind)

	return true
}

// uprobe checks what a uprobe needs of the kernel. Whether the path and symbols
// exist in the binary is not known offline.
func (l *linter) uprobe(h *tetragon.Hook, label string, override bool) {
	if h.Path == "" {
		return
	}

	if l.userProbe(label, "uprobes") {
		l.uprobeRegs(h, label, override)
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
		st = l.feat.AttachType(progs.TypeLSM, progs.AttachLSMMAC)
		l.need(label, l.trampoline(st), "kernel has no BPF LSM attach")

		if st == kernel.Present {
			l.lsmActive(label)
		}
	default:
		l.need(label, st, "kernel has no LSM programs")
	}

	l.lsmHook(h, label)
}

// lsmActive checks that the BPF LSM is active: without it the kernel never calls
// the programs, and the agent refuses the policy.
func (l *linter) lsmActive(label string) {
	switch l.feat.Feature(kernel.FeatureBPFLSM) {
	case kernel.Absent:
		l.add(SeverityError, label, "the BPF LSM is not active on this kernel (bpf is not in its list of security modules), so Tetragon refuses the policy")
	case kernel.Unknown:
		l.cannotTell(label, "cannot tell: an LSM hook needs an active BPF LSM (bpf in the list of security modules), which is not known of this kernel")
	case kernel.Present:
	}
}

// lsmHook checks the hook name against the kernel's bpf_lsm_ functions. A
// profile that lists none was recorded on a kernel without BPF LSM or
// without the function list, so the name cannot be checked.
func (l *linter) lsmHook(h *tetragon.Hook, label string) {
	if l.kern == nil || h.Call == "" {
		return
	}

	if !slices.ContainsFunc(l.kern.Functions, func(f string) bool { return strings.HasPrefix(f, lsmFuncPrefix) }) {
		l.cannotTell(label, "cannot tell: the kernel profile lists no %s functions, so LSM hook %q is not checked", lsmFuncPrefix, h.Call)

		return
	}

	if !l.kern.HasFunction(lsmFuncPrefix + h.Call) {
		l.add(SeverityError, label, "LSM hook %q not in this kernel (no %s%s function)", h.Call, lsmFuncPrefix, h.Call)
	}
}
