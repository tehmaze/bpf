package seccomp

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// ActionFallback says what to do with an action the target kernel (see
// [CompileOptions.Kernel] and [CompileOptions.Features]) does not have.
type ActionFallback uint8

const (
	// FallbackError makes compiling (and evaluating) fail with an error
	// wrapping [ErrActionUnsupported]. This is what libseccomp 2.5.5 does: an
	// unsupported action makes seccomp_init and seccomp_rule_add return
	// -EINVAL (src/db.c, db_col_action_valid, which asks
	// sys_chk_seccomp_action in src/system.c).
	FallbackError ActionFallback = iota

	// FallbackDowngrade replaces an unsupported action by what the target
	// kernel itself does with it, so that the filter behaves the same on
	// that kernel but no longer relies on unknown return values. libseccomp
	// has no downgrade of its own (see [FallbackError]); the replacements are
	// read from the kernel sources:
	//
	//   - [ActKillProcess] before 4.14: [ActKillThread]. Kernels before 4.14
	//     take action = ret & SECCOMP_RET_ACTION (0x7fff0000) in
	//     __seccomp_filter, which clears the sign bit of 0x80000000 and
	//     leaves SECCOMP_RET_KILL (kernel/seccomp.c at v4.13).
	//   - [ActLog] before 4.14 and [ActNotify] before 5.0: [ActKillThread].
	//     The kernel's switch on the action has no case for them, and its
	//     default branch kills the thread (do_exit(SIGSYS); kernel/seccomp.c
	//     at v4.13 and, with the same default, v4.14 to v4.19).
	//
	// The substitution happens before rules are ranked, as if the policy had
	// named the replacement. Every replacement is at least as restrictive as
	// the action it replaces.
	FallbackDowngrade
)

// ErrActionUnsupported is wrapped by the errors for actions the target
// kernel lacks, when [FallbackError] is in force.
var ErrActionUnsupported = errors.New("seccomp: action not supported by the target kernel")

// seccompFilterSince is when SECCOMP_MODE_FILTER (and with it the actions
// allow, kill, trap, errno and trace) appeared: Linux 3.5. It dates the
// action classes that internal/since does not list.
var seccompFilterSince = bpf.KernelVersion{Major: 3, Minor: 5}

// ActionSince returns the first kernel release that supports the action
// class of a (its data bits do not matter) when a filter returns it.
//
// This is run-time support, not load-time: the kernel does not inspect a
// filter's return values when the filter is installed, so a filter using an
// action the kernel lacks loads and fails only when that path runs (the
// kernel then treats the unknown value as described at
// CompileOptions.ActionFallback). Compiling with CompileOptions.Kernel
// therefore rejects such filters up front, as libseccomp does. Since 4.14,
// /proc/sys/kernel/seccomp/actions_avail lists the actions a running kernel
// supports; the repository's test harness checks this table against it on
// real kernels.
//
// The releases come from internal/since (testdata/seccomp_actions.txt),
// verified against kernel/seccomp.c and include/uapi/linux/seccomp.h at the
// tags v4.13, v4.14 and v5.0:
//
//	SECCOMP_RET_KILL_PROCESS  4.14  (not in the v4.13 header)
//	SECCOMP_RET_LOG           4.14
//	SECCOMP_RET_USER_NOTIF    5.0   (not in the v4.19 header)
//	everything else           3.5   (seccomp filters)
func ActionSince(a Action) bpf.KernelVersion {
	if e, ok := since.ByID(since.SeccompActions, int64(a.Kind())); ok {
		return e.Since
	}
	return seccompFilterSince
}

// downgraded returns the replacement for an action the kernel lacks.
func downgraded(a Action) Action {
	switch a.Kind() {
	case ActKillProcess, ActLog, ActNotify:
		return ActKillThread
	}
	return a
}

// UnknownSyscallMode selects [CompileOptions.UnknownSyscalls].
type UnknownSyscallMode uint8

const (
	// UnknownSyscallsDefault treats syscall numbers no rule mentions like
	// any other: they get DefaultAction.
	UnknownSyscallsDefault UnknownSyscallMode = iota

	// UnknownSyscallsErrno makes the filter fail syscall numbers above the
	// highest one the policy knows with [CompileOptions.UnknownSyscallErrno]
	// (default ENOSYS) instead of DefaultAction, as runc does. See
	// [CompileOptions].
	UnknownSyscallsErrno

	// UnknownSyscallsNotInTable makes every number that has no entry in the
	// syscall table of its architecture (CompileOptions.Syscalls, or the
	// built-in table) fail with UnknownSyscallErrno (default ENOSYS),
	// whatever DefaultAction is: numbers above the highest entry and holes
	// below it alike. See [CompileOptions].
	UnknownSyscallsNotInTable
)

// UnresolvedMode selects [CompileOptions.UnresolvedSyscalls].
type UnresolvedMode uint8

const (
	// UnresolvedSkip, the default, skips a rule on an architecture where its
	// system call name is unknown.
	UnresolvedSkip UnresolvedMode = iota

	// UnresolvedError makes compiling and evaluating fail with an
	// [*UnresolvedSyscallError] when a rule names a system call that has no
	// entry on an architecture the rule applies to.
	UnresolvedError
)

// defaultUnknownErrno is Linux's ENOSYS, as returned for syscalls the kernel
// does not have. It is not syscall.ENOSYS, which differs on other systems.
const defaultUnknownErrno = 38

// unknownAction is the action [UnknownSyscallsErrno] returns.
func (o CompileOptions) unknownAction() Action {
	if o.UnknownSyscallErrno == 0 {
		return ActErrno(defaultUnknownErrno)
	}
	return ActErrno(o.UnknownSyscallErrno)
}

func (o CompileOptions) validateKernelOptions() error {
	if o.Features != nil && !o.Kernel.IsZero() {
		return errors.New("seccomp: CompileOptions.Kernel and CompileOptions.Features exclude each other")
	}
	switch o.ActionFallback {
	case FallbackError, FallbackDowngrade:
	default:
		return fmt.Errorf("seccomp: unknown action fallback %d", o.ActionFallback)
	}
	switch o.UnknownSyscalls {
	case UnknownSyscallsDefault, UnknownSyscallsErrno, UnknownSyscallsNotInTable:
	default:
		return fmt.Errorf("seccomp: unknown unknown-syscall mode %d", o.UnknownSyscalls)
	}
	switch o.UnresolvedSyscalls {
	case UnresolvedSkip, UnresolvedError:
	default:
		return fmt.Errorf("seccomp: unknown unresolved-syscall mode %d", o.UnresolvedSyscalls)
	}
	switch o.Multiplexed {
	case MultiplexReject, MultiplexLibseccomp:
	default:
		return fmt.Errorf("seccomp: unknown multiplexed-call mode %d", o.Multiplexed)
	}
	return nil
}

// forTarget returns p with its actions adapted to opts.Kernel or
// opts.Features: p itself when every action is available, else a copy with
// the unsupported ones replaced ([FallbackDowngrade]) or an error
// ([FallbackError], or a replacement that opts.Features lacks too).
func (p *Policy) forTarget(opts CompileOptions) (*Policy, error) {
	k := opts.Kernel
	if k.IsZero() && opts.Features == nil {
		return p, nil
	}
	changed := false
	fix := func(a Action, what string) (Action, error) {
		if opts.hasAction(a) {
			return a, nil
		}
		if opts.ActionFallback == FallbackDowngrade {
			changed = true
			d := downgraded(a)
			if opts.Features == nil || opts.hasAction(d) {
				return d, nil
			}
		}
		if f := opts.Features; f != nil {
			return a, fmt.Errorf("%w: %s %v is not available on %s", ErrActionUnsupported, what, a, f.Name())
		}
		return a, fmt.Errorf("%w: %s %v needs Linux %v, the target is %v", ErrActionUnsupported, what, a, ActionSince(a), k)
	}
	q := *p
	var err error
	if q.DefaultAction, err = fix(p.DefaultAction, "default action"); err != nil {
		return nil, err
	}
	if q.BadArchAction, err = fix(p.BadArchAction, "bad-architecture action"); err != nil {
		return nil, err
	}
	q.Rules = make([]Rule, len(p.Rules))
	for i, r := range p.Rules {
		if r.Action, err = fix(r.Action, "action of "+p.ruleLabel(i)); err != nil {
			return nil, err
		}
		q.Rules[i] = r
	}
	if !changed {
		return p, nil
	}
	return &q, nil
}

// hasAction reports whether the target of o has the action class of a.
func (o CompileOptions) hasAction(a Action) bool {
	if o.Features != nil {
		return o.available(o.Features.Action(a))
	}
	return o.Kernel.IsZero() || o.Kernel.AtLeast(ActionSince(a))
}

// unknownStub is the resolved [UnknownSyscallsErrno] configuration of one
// compilation or evaluation: the highest known syscall number of each
// architecture in the policy.
type unknownStub struct {
	action Action
	last   map[Arch]uint32 // absent: no stub for this architecture
}

// newUnknownStub works out the stub for p, or returns nil when none applies.
//
// This mirrors runc's libcontainer/seccomp/patchbpf/enosys_linux.go
// (v1.2.x), which prepends an -ENOSYS stub to the libseccomp program:
//
//   - generatePatch: no stub when the default action is allow, log or trace
//     (isAllowAction). runc also tries to skip the stub when the profile's
//     defaultErrnoRet is ENOSYS already, but its comparison is against the
//     whole SCMP_ACT_ERRNO(ENOSYS) value and so never holds; here the stub is
//     redundant (not emitted) exactly when the default already is the
//     stub's action.
//   - findLastSyscalls: for each architecture of the profile, the largest
//     syscall number named by any rule; names unknown on the architecture
//     are ignored, and an architecture without any such name gets no stub.
//     runc also adds the native architecture of the host; a Policy has no
//     such notion, so only [Policy.Arches] count.
//   - generateEnosysStub: for an architecture with a largest number n, every
//     call with number > n (unsigned) returns ENOSYS before the filter runs.
//     For x86_64 and x32, which share AUDIT_ARCH_X86_64, the stub tests
//     bit 30 of the number: numbers with X32SyscallBit set are compared with
//     the x32 limit, the others with the x86_64 limit (so numbers from 1<<31
//     to 0xbfffffff are x86_64 calls to the stub). A limit that exists for
//     one of the two only leaves the other's numbers to the filter.
//
// runc takes the largest number from the profile, not from the newest
// syscall libseccomp knows, so syscalls the target has but the profile does
// not mention (a hole between the profile's newest call and the end of the
// table) get ENOSYS too. runc documents this limitation (the FIXME above
// generateEnosysStub). With a target kernel or feature set, names of syscalls the kernel
// does not have yet are not counted, since that kernel answers ENOSYS for
// them anyway; a rule for such a call is therefore shadowed by the stub
// where it lies above the limit, which is the answer the kernel would give.
func newUnknownStub(p *Policy, opts CompileOptions) *unknownStub {
	if opts.UnknownSyscalls != UnknownSyscallsErrno {
		return nil
	}
	act := opts.unknownAction()
	switch p.DefaultAction.Kind() {
	case ActAllow, ActLog, ActTraceBase:
		return nil
	}
	if p.DefaultAction == act {
		return nil
	}
	s := &unknownStub{action: act, last: map[Arch]uint32{}}
	for _, a := range p.Arches {
		var largest uint32
		for _, r := range p.Rules {
			nr, ok := opts.Syscalls.Number(a, r.Syscall)
			if !ok || nr <= 0 || !opts.syscallExistsAt(a, r.Syscall) {
				continue
			}
			largest = max(largest, uint32(nr))
		}
		if largest != 0 {
			s.last[a] = largest
		}
	}
	return s
}

// syscallExistsAt reports whether name exists on a at the target of o: as
// o.Features says, else at o.Kernel. It always exists when o has neither (the
// zero version is "latest"), and with a custom syscall table, whose entries
// have no since data.
func (o CompileOptions) syscallExistsAt(a Arch, name string) bool {
	if !o.Syscalls.isDefault() {
		return true
	}
	if o.Features != nil {
		return o.available(o.Features.Syscall(a, name))
	}
	k := o.Kernel
	if k.IsZero() {
		return true
	}
	since, ok := a.SyscallSince(name)
	return ok && k.AtLeast(since)
}

// native returns the x86_64 limit of the stub, if it has one; it is safe to
// call on a nil stub.
func (s *unknownStub) native() (uint32, bool) {
	if s == nil {
		return 0, false
	}
	last, ok := s.last[ArchX86_64]
	return last, ok
}

// answers reports whether the stub returns its action for number nr of a
// call of the ABI arch (before the compiled filter, and so before the choice
// of architecture the filter makes). As in runc's stub, the x86_64 family is
// told apart by bit 30 of the number alone.
func (s *unknownStub) answers(arch Arch, nr uint32) bool {
	if s == nil {
		return false
	}
	if arch == ArchX86_64 || arch == ArchX32 {
		arch = ArchX86_64
		if nr&X32SyscallBit != 0 {
			arch = ArchX32
		}
	}
	last, ok := s.last[arch]
	return ok && nr > last
}

// EvaluateWith is [Policy.Evaluate] for a policy compiled with
// [Policy.CompileWith] and opts: it applies opts.Kernel or opts.Features and
// opts.ActionFallback to the policy's actions (and returns the error
// CompileWith would, including [ErrMultiplexedConds]) and
// opts.UnknownSyscalls to the call, with names resolved in opts.Syscalls
// and, with [UnresolvedError], the error CompileWith would give for a name
// that does not resolve. opts.ByteOrder is ignored. The result for the same
// call equals what running the compiled filter gives.
func (p *Policy) EvaluateWith(arch Arch, d *Data, opts CompileOptions) (Action, error) {
	if err := opts.validateKernelOptions(); err != nil {
		return 0, err
	}
	if err := p.Validate(); err != nil {
		return 0, err
	}
	p, err := p.expandGroups(true)
	if err != nil {
		return 0, err
	}
	if err := p.checkMultiplexed(opts); err != nil {
		return 0, err
	}
	if err := p.checkResolved(opts); err != nil {
		return 0, err
	}
	rp, err := p.forTarget(opts)
	if err != nil {
		return 0, err
	}
	if stub := newUnknownStub(rp, opts); stub != nil {
		if stub.answers(arch, uint32(d.NR)) {
			return stub.action, nil
		}
	}
	env := evalEnv{
		tbl:        opts.Syscalls,
		mux:        opts.Multiplexed,
		notInTable: opts.UnknownSyscalls == UnknownSyscallsNotInTable,
		unknown:    opts.unknownAction(),
	}
	return rp.evaluate(arch, d, env), nil
}
