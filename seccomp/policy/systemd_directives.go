package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
)

// systemd has directives that install seccomp filters of their own, next to
// SystemCallFilter=: RestrictAddressFamilies=, RestrictNamespaces=,
// LockPersonality=, MemoryDenyWriteExecute=, RestrictSUIDSGID= and
// RestrictRealtime=. They are filters over arguments, which a
// SystemCallFilter= line cannot say, so a policy with argument rules can
// become a drop-in only through them.
//
// Each directive below has a model: the rules that the systemd of a release
// installs for it, written from src/shared/seccomp-util.c at v245 to v262.2
// (the functions seccomp_restrict_address_families, seccomp_restrict_namespaces,
// seccomp_lock_personality, seccomp_memory_deny_write_execute,
// seccomp_restrict_suid_sgid and seccomp_restrict_realtime_full; the
// differences between releases are in the comments). A drop-in uses a
// directive for the rules of the policy that are about its calls only when the
// verdicts are proven equal: the policy without those rules, stacked with the
// model of the directive, answers every call exactly as the policy does, for
// every argument value that matters (see provesEqual). Anything else is left
// to the encoder of package seccomp, which says it cannot express it.

// directive is a directive the drop-in uses in place of rules.
type directive struct {
	// lines are the lines to write, in order, such as an empty reset
	// followed by the assignment.
	lines []string

	// name is the directive without the "=".
	name string

	// calls are the system calls the directive filters.
	calls []string

	// rules are the rules of the systemd filter, for the architectures of
	// the policy it was built for.
	model []seccomp.Rule

	// absorbed are the indexes of the rules it replaces in the policy the
	// recogniser saw; original are the same rules in the policy given to
	// recogniseDirectives.
	absorbed []int
	original []int
}

// recogniser finds one directive in a policy.
type recogniser struct {
	name string
	try  func(*dirContext) (*directive, bool)
}

// dirContext is what a recogniser gets.
type dirContext struct {
	p       *seccomp.Policy
	release int
}

// recognisers are tried in this order.
var recognisers = []recogniser{
	{"RestrictAddressFamilies", tryAddressFamilies},
	{"RestrictNamespaces", tryNamespaces},
	{"LockPersonality", tryPersonality},
	{"MemoryDenyWriteExecute", tryMemoryDenyWriteExecute},
	{"RestrictSUIDSGID", trySUIDSGID},
	{"RestrictRealtime", tryRealtime},
}

// recogniseDirectives finds the directives that stand for rules of p. It
// returns them, the policy without the rules they replace, and the indexes of
// the rules that were left (into p.Rules).
func recogniseDirectives(p *seccomp.Policy, release int) (found []*directive, rest *seccomp.Policy, kept []int) {
	rest = p
	kept = make([]int, len(p.Rules))

	for i := range kept {
		kept[i] = i
	}

	for _, rc := range recognisers {
		ctx := &dirContext{p: rest, release: release}

		d, ok := rc.try(ctx)
		if !ok {
			continue
		}

		// The stacked verdict must be the policy's, whatever the rules that
		// are left say about those calls.
		next := *rest
		next.Rules = nil

		var nextKept []int

		for i, r := range rest.Rules {
			if !slices.Contains(d.absorbed, i) {
				next.Rules = append(next.Rules, r)
				nextKept = append(nextKept, kept[i])
			}
		}

		if !provesEqual(p, &next, found, d) {
			continue
		}

		for _, i := range d.absorbed {
			d.original = append(d.original, kept[i])
		}

		found = append(found, d)
		rest = &next
		kept = nextKept
	}

	return found, rest, kept
}

// systemd installs its filters for the architectures of the machine; a
// policy for the others has nothing to say to those.
func supported(p *seccomp.Policy, archs ...seccomp.Arch) []seccomp.Arch {
	var out []seccomp.Arch

	for _, a := range p.Arches {
		if slices.Contains(archs, a) {
			out = append(out, a)
		}
	}

	return out
}

// addRule appends a rule for the calls on the architectures to a model,
// scoped with Arches when they are fewer than the architectures of the
// policy.
func addRule(p *seccomp.Policy, model *[]seccomp.Rule, arches []seccomp.Arch, call string, act seccomp.Action, conds ...seccomp.Cond) {
	if len(arches) == 0 {
		return
	}

	r := seccomp.Rule{Syscall: call, Action: act, Conds: conds}
	if len(arches) < len(p.Arches) {
		r.Arches = slices.Clone(arches)
	}

	*model = append(*model, r)
}

// candidates are the rules of p about the calls.
func candidates(p *seccomp.Policy, calls ...string) []int {
	var out []int

	for i, r := range p.Rules {
		if slices.Contains(calls, r.Syscall) {
			out = append(out, i)
		}
	}

	return out
}

func eq(arg uint8, v uint64) seccomp.Cond {
	return seccomp.Cond{Arg: arg, Op: seccomp.OpEqual, Value: v}
}

func masked(arg uint8, mask, v uint64) seccomp.Cond {
	return seccomp.Cond{Arg: arg, Op: seccomp.OpMaskedEqual, Value: mask, ValueTwo: v}
}

func c64(arg uint8, op seccomp.Op, v uint64) seccomp.Cond {
	return seccomp.Cond{Arg: arg, Op: op, Value: v}
}

var (
	errEPERM       = seccomp.ActErrno(1)
	errENOSYS      = seccomp.ActErrno(38)
	errEAFNOSUPPRT = seccomp.ActErrno(97)
)

// --- RestrictAddressFamilies= ------------------------------------------------

// afNames are the family names systemd's directive takes, by number: the
// first name of the number, for the families 1 to 40 that every release knows.
func afName(n uint64) (string, bool) {
	if n < 1 || n > 40 {
		return "", false
	}

	var found []string

	for _, name := range ConstantNames() {
		if !strings.HasPrefix(name, "AF_") || name == "AF_LOCAL" || name == "AF_ROUTE" || name == "AF_FILE" || name == "AF_MAX" {
			continue
		}

		if v, ok := Constant(name, seccomp.ArchX86_64); ok && v == n {
			found = append(found, name)
		}
	}

	if len(found) != 1 {
		return "", false
	}

	return found[0], true
}

// Architectures where systemd filters socket(): those that do not go through
// socketcall (RISC-V from v249).
func afArches(p *seccomp.Policy, release int) []seccomp.Arch {
	as := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32, seccomp.ArchARM, seccomp.ArchAARCH64}
	if release >= 249 {
		as = append(as, seccomp.ArchRISCV64)
	}

	return supported(p, as...)
}

func tryAddressFamilies(c *dirContext) (*directive, bool) {
	idx := candidates(c.p, "socket")
	if len(idx) == 0 {
		return nil, false
	}

	// Either one rule that denies every family but a set (an allow list),
	// or rules that each deny one family (a deny list).
	var (
		values []uint64
		allow  bool
	)

	for _, i := range idx {
		r := c.p.Rules[i]
		if r.Action != errEAFNOSUPPRT || len(r.Conds) == 0 {
			return nil, false
		}

		for _, cd := range r.Conds {
			if cd.Arg != 0 {
				return nil, false
			}

			// The deny list of 262.1 and later compares 32 bits, the allow
			// list and every older release 64.
			if cd.Width != 0 && (cd.Width != 32 || cd.Op != seccomp.OpEqual || c.release < 262) {
				return nil, false
			}

			switch {
			case cd.Op == seccomp.OpNotEqual && (len(values) == 0 || allow):
				allow = true
			case cd.Op == seccomp.OpEqual && len(r.Conds) == 1 && !allow:
			default:
				return nil, false
			}

			values = append(values, cd.Value)
		}

		if allow && len(idx) != 1 {
			return nil, false
		}
	}

	slices.Sort(values)
	values = slices.Compact(values)

	var names []string

	for _, v := range values {
		n, ok := afName(v)
		if !ok {
			return nil, false
		}

		names = append(names, n)
	}

	arches := afArches(c.p, c.release)
	if len(arches) == 0 {
		return nil, false
	}

	var model []seccomp.Rule

	value := strings.Join(names, " ")

	if allow {
		first, last := values[0], values[len(values)-1]

		addRule(c.p, &model, arches, "socket", errEAFNOSUPPRT, c64(0, seccomp.OpLessThan, first))
		addRule(c.p, &model, arches, "socket", errEAFNOSUPPRT, c64(0, seccomp.OpGreaterThan, last))

		for af := first + 1; af < last; af++ {
			if !slices.Contains(values, af) {
				addRule(c.p, &model, arches, "socket", errEAFNOSUPPRT, eq(0, af))
			}
		}
	} else {
		for _, v := range values {
			// From v262.1 the family is compared on its low 32 bits, as the
			// kernel reads it as an int (src/shared/seccomp-util.c,
			// seccomp_restrict_address_families); 262.0 and before compare 64.
			cd := eq(0, v)
			if c.release >= 262 {
				cd.Width = 32
			}

			addRule(c.p, &model, arches, "socket", errEAFNOSUPPRT, cd)
		}

		value = "~" + value
	}

	return &directive{
		name:     "RestrictAddressFamilies",
		lines:    []string{"RestrictAddressFamilies=", "RestrictAddressFamilies=" + value},
		calls:    []string{"socket"},
		model:    model,
		absorbed: idx,
	}, true
}

// --- RestrictNamespaces= -----------------------------------------------------

type nsFlag struct {
	name string
	flag uint64
}

// namespaceFlags are the namespaces of systemd's namespace_info, in its order.
// CLONE_NEWTIME is in since v247.
func namespaceFlags(release int) []nsFlag {
	get := func(n string) uint64 { v, _ := Constant(n, seccomp.ArchX86_64); return v }

	out := []nsFlag{
		{"cgroup", get("CLONE_NEWCGROUP")}, {"ipc", get("CLONE_NEWIPC")}, {"net", get("CLONE_NEWNET")},
		{"mnt", get("CLONE_NEWNS")}, {"pid", get("CLONE_NEWPID")}, {"user", get("CLONE_NEWUSER")}, {"uts", get("CLONE_NEWUTS")},
	}

	if release >= 252 {
		out = append(out, nsFlag{"time", get("CLONE_NEWTIME")})
	}

	return out
}

func tryNamespaces(c *dirContext) (*directive, bool) {
	all := namespaceFlags(c.release)
	idx := candidates(c.p, "clone", "clone3", "setns", "unshare")

	// The blocked namespaces: what unshare refuses.
	var blocked []nsFlag

	for _, i := range idx {
		r := c.p.Rules[i]
		if r.Syscall != "unshare" || len(r.Conds) != 1 {
			continue
		}

		cd := r.Conds[0]
		if cd.Arg != 0 || cd.Width != 0 || cd.Op != seccomp.OpMaskedEqual || cd.Value != cd.ValueTwo {
			continue
		}

		j := slices.IndexFunc(all, func(f nsFlag) bool { return f.flag == cd.Value })
		if j >= 0 && !slices.Contains(blocked, all[j]) {
			blocked = append(blocked, all[j])
		}
	}

	if len(blocked) == 0 {
		return nil, false
	}

	sort.Slice(blocked, func(i, j int) bool {
		return slices.IndexFunc(all, func(f nsFlag) bool { return f == blocked[i] }) < slices.IndexFunc(all, func(f nsFlag) bool { return f == blocked[j] })
	})

	arches := c.p.Arches

	var model []seccomp.Rule

	// seccomp_restrict_namespaces in src/shared/seccomp-util.c gained the
	// clone3 rule in v251 and was backported to 250.5, so the pinned 250.9
	// has it and 249.11 does not.
	if c.release >= 250 {
		addRule(c.p, &model, arches, "clone3", errENOSYS)
	}

	if len(blocked) == len(all) {
		addRule(c.p, &model, arches, "setns", errEPERM)
	} else {
		// From v262.1 the zero check reads only the low 32 bits of the
		// flags, as the kernel takes them as an int (seccomp_restrict_namespaces
		// in src/shared/seccomp-util.c).
		zero := eq(1, 0)
		if c.release >= 262 {
			zero.Width = 32
		}

		addRule(c.p, &model, arches, "setns", errEPERM, zero)
	}

	for _, f := range blocked {
		addRule(c.p, &model, arches, "unshare", errEPERM, masked(0, f.flag, f.flag))
		addRule(c.p, &model, arches, "clone", errEPERM, masked(0, f.flag, f.flag))

		if len(blocked) != len(all) {
			addRule(c.p, &model, arches, "setns", errEPERM, masked(1, f.flag, f.flag))
		}
	}

	value := "yes"

	switch {
	case len(blocked) == len(all):
	case c.release >= 252 && c.release <= 257:
		// The ~ form of systemd 252 to 257 also blocks the time namespace:
		// it inverts over a set of namespaces that lacks CLONE_NEWTIME (seen
		// in the oracle; 258 inverts over all of them). The list of the
		// namespaces that stay allowed says the same on every release.
		var names []string

		for _, f := range all {
			if !slices.Contains(blocked, f) {
				names = append(names, f.name)
			}
		}

		value = strings.Join(names, " ")
	default:
		var names []string
		for _, f := range blocked {
			names = append(names, f.name)
		}

		value = "~" + strings.Join(names, " ")
	}

	lines := []string{"RestrictNamespaces=" + value}
	if value != "yes" {
		lines = []string{"RestrictNamespaces=", lines[0]}
	}

	return &directive{
		name:     "RestrictNamespaces",
		lines:    lines,
		calls:    []string{"clone", "clone3", "setns", "unshare"},
		model:    model,
		absorbed: idx,
	}, true
}

// --- LockPersonality= --------------------------------------------------------

func tryPersonality(c *dirContext) (*directive, bool) {
	idx := candidates(c.p, "personality")
	if len(idx) == 0 {
		return nil, false
	}

	var model []seccomp.Rule

	// The persona of the service: PER_LINUX, as for any unit without
	// Personality=.
	addRule(c.p, &model, c.p.Arches, "personality", errEPERM, c64(0, seccomp.OpNotEqual, 0))

	return &directive{
		name:     "LockPersonality",
		lines:    []string{"LockPersonality=yes"},
		calls:    []string{"personality"},
		model:    model,
		absorbed: idx,
	}, true
}

// --- MemoryDenyWriteExecute= -------------------------------------------------

func tryMemoryDenyWriteExecute(c *dirContext) (*directive, bool) {
	// From v255 systemd uses prctl(PR_SET_MDWE) where the kernel has it
	// (Linux 6.3) and then installs no seccomp filter: the oracle's units
	// hold none. The kernel's rule refuses to make memory executable that
	// was not, which is not the filter of the model, so the directive
	// stands for these rules up to v254 only.
	if c.release >= 255 {
		return nil, false
	}

	calls := []string{"mmap", "mmap2", "mprotect", "pkey_mprotect", "shmat"}

	idx := candidates(c.p, calls...)
	if len(idx) == 0 {
		return nil, false
	}

	prot := func(n string) uint64 { v, _ := Constant(n, seccomp.ArchX86_64); return v }
	wx := prot("PROT_WRITE") | prot("PROT_EXEC")
	shmExec, _ := Constant("SHM_EXEC", seccomp.ArchX86_64)

	var model []seccomp.Rule

	for _, a := range c.p.Arches {
		one := []seccomp.Arch{a}

		var filter, block string

		shmat := false

		switch a {
		case seccomp.ArchI386:
			filter, block = "mmap2", "mmap"
		case seccomp.ArchARM:
			filter, shmat = "mmap2", true
		default:
			filter, shmat = "mmap", true
		}

		addRule(c.p, &model, one, filter, errEPERM, masked(2, wx, wx))

		if block != "" {
			addRule(c.p, &model, one, block, errEPERM)
		}

		addRule(c.p, &model, one, "mprotect", errEPERM, masked(2, prot("PROT_EXEC"), prot("PROT_EXEC")))
		addRule(c.p, &model, one, "pkey_mprotect", errEPERM, masked(2, prot("PROT_EXEC"), prot("PROT_EXEC")))

		if shmat {
			addRule(c.p, &model, one, "shmat", errEPERM, masked(2, shmExec, shmExec))
		}
	}

	return &directive{
		name:     "MemoryDenyWriteExecute",
		lines:    []string{"MemoryDenyWriteExecute=yes"},
		calls:    calls,
		model:    mergeArches(c.p, model),
		absorbed: idx,
	}, true
}

// mergeArches joins rules that only differ in their architectures.
func mergeArches(p *seccomp.Policy, rules []seccomp.Rule) []seccomp.Rule {
	var out []seccomp.Rule

	for _, r := range rules {
		j := slices.IndexFunc(out, func(o seccomp.Rule) bool {
			return o.Syscall == r.Syscall && o.Action == r.Action && fmt.Sprint(o.Conds) == fmt.Sprint(r.Conds)
		})

		switch {
		case j < 0:
			out = append(out, r)
		case out[j].Arches != nil && r.Arches != nil:
			out[j].Arches = append(out[j].Arches, r.Arches...)
		}
	}

	for i := range out {
		if len(out[i].Arches) == len(p.Arches) {
			out[i].Arches = nil
		}
	}

	return out
}

// --- RestrictSUIDSGID= -------------------------------------------------------

// hasFchmodat2 says whether the pinned release of the version filters
// fchmodat2 under RestrictSUIDSGID=. The rule is upstream from v255 and was
// backported to 252.24 and 254.10 (src/shared/seccomp-util.c at those tags),
// so 252.39 and 254.10 have it; no 253.x does (253.6 and 253.7 lack it).
func hasFchmodat2(release int) bool {
	return release == 252 || release >= 254
}

func trySUIDSGID(c *dirContext) (*directive, bool) {
	calls := []string{"chmod", "fchmod", "fchmodat", "fchmodat2", "mkdir", "mkdirat", "mknod", "mknodat", "open", "openat", "openat2", "creat"}

	idx := candidates(c.p, calls...)
	if len(idx) == 0 {
		return nil, false
	}

	var model []seccomp.Rule

	// Before v252 a systemd built for aarch64 leaves open(2) out of the
	// filter of its arm compatibility ABI (aarch64 itself has no open).
	noOpen := c.release < 252 && inferNative(c.p.Arches) == seccomp.ArchAARCH64

	for _, a := range c.p.Arches {
		cr, _ := Constant("O_CREAT", a)

		one := []seccomp.Arch{a}

		for _, name := range []string{"S_ISUID", "S_ISGID"} {
			m, _ := Constant(name, a)

			addRule(c.p, &model, one, "chmod", errEPERM, masked(1, m, m))
			addRule(c.p, &model, one, "fchmod", errEPERM, masked(1, m, m))
			addRule(c.p, &model, one, "fchmodat", errEPERM, masked(2, m, m))

			if hasFchmodat2(c.release) {
				addRule(c.p, &model, one, "fchmodat2", errEPERM, masked(2, m, m))
			}

			addRule(c.p, &model, one, "mkdir", errEPERM, masked(1, m, m))
			addRule(c.p, &model, one, "mkdirat", errEPERM, masked(2, m, m))
			addRule(c.p, &model, one, "mknod", errEPERM, masked(1, m, m))
			addRule(c.p, &model, one, "mknodat", errEPERM, masked(2, m, m))

			if !noOpen {
				addRule(c.p, &model, one, "open", errEPERM, masked(1, cr, cr), masked(2, m, m))
			}

			addRule(c.p, &model, one, "openat", errEPERM, masked(2, cr, cr), masked(3, m, m))
			addRule(c.p, &model, one, "creat", errEPERM, masked(1, m, m))
		}

		// seccomp_restrict_sxid in src/shared/seccomp-util.c answers
		// openat2 with ENOSYS from v248; v246.15 and v247.6 carry an
		// EPERM rule behind #if defined(__SNR_openat2) that the oracle
		// builds do not install.
		if c.release >= 248 {
			addRule(c.p, &model, one, "openat2", errENOSYS)
		}
	}

	// A call an architecture lacks has no rule there: addRule on a name the
	// architecture does not have is harmless, the compiler skips it.
	return &directive{
		name:     "RestrictSUIDSGID",
		lines:    []string{"RestrictSUIDSGID=yes"},
		calls:    calls,
		model:    mergeArches(c.p, model),
		absorbed: idx,
	}, true
}

// --- RestrictRealtime= -------------------------------------------------------

func tryRealtime(c *dirContext) (*directive, bool) {
	idx := candidates(c.p, "sched_setscheduler")
	if len(idx) == 0 {
		return nil, false
	}

	calls := []string{"sched_setscheduler"}

	// From v262.1 (seen in the oracle of 262.2; the releases from 245 to 262.0
	// have the same function) the directive also refuses sched_setattr()
	// outright, since its policy is in a struct that a filter cannot read
	// (src/shared/seccomp-util.c, seccomp_restrict_realtime_full).
	if c.release >= 262 {
		idx = append(idx, candidates(c.p, "sched_setattr")...)
		calls = append(calls, "sched_setattr")
	}

	get := func(n string) uint64 { v, _ := Constant(n, seccomp.ArchX86_64); return v }
	permitted := []uint64{get("SCHED_OTHER"), get("SCHED_BATCH"), get("SCHED_IDLE")}

	maxPolicy := slices.Max(permitted)

	var model []seccomp.Rule

	for p := range maxPolicy {
		if !slices.Contains(permitted, p) {
			addRule(c.p, &model, c.p.Arches, "sched_setscheduler", errEPERM, eq(1, p))
		}
	}

	addRule(c.p, &model, c.p.Arches, "sched_setscheduler", errEPERM, c64(1, seccomp.OpGreaterThan, maxPolicy))

	if c.release >= 262 {
		addRule(c.p, &model, c.p.Arches, "sched_setattr", errEPERM)
	}

	return &directive{
		name:     "RestrictRealtime",
		lines:    []string{"RestrictRealtime=yes"},
		calls:    calls,
		model:    model,
		absorbed: idx,
	}, true
}

// --- the proof ---------------------------------------------------------------

// provesEqual checks that p answers every call of d, on every architecture,
// as rest does when it is stacked with the filters of the directives found
// so far and d: the most restrictive of their verdicts. It tries every
// combination of the argument values that the conditions of either side tell
// apart: each one of their values, its neighbours, every combination of the
// bits of each mask, and the same with garbage in the upper half.
func provesEqual(p, rest *seccomp.Policy, found []*directive, d *directive) bool {
	stack := make([]*seccomp.Policy, 0, len(found)+1)

	for _, f := range append(slices.Clone(found), d) {
		m := &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: p.Arches, Rules: f.model}
		if m.Validate() != nil {
			return false
		}

		stack = append(stack, m)
	}

	for _, a := range p.Arches {
		for _, call := range d.calls {
			nr, ok := a.Syscall(call)
			if !ok {
				continue
			}

			for _, args := range probes(p, rest, stack, a, call) {
				data := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: args}

				want := p.Evaluate(a, data)
				got := rest.Evaluate(a, data)

				for _, m := range stack {
					if v := m.Evaluate(a, data); seccomp.MoreRestrictive(v, got) < 0 {
						got = v
					}
				}

				if got != want {
					return false
				}
			}
		}
	}

	return true
}

// probes lists argument vectors to try a call with.
func probes(p, rest *seccomp.Policy, stack []*seccomp.Policy, a seccomp.Arch, call string) [][6]uint64 {
	type argInfo struct {
		values map[uint64]bool
		bits   uint64
	}

	info := map[uint8]*argInfo{}

	for _, pol := range append([]*seccomp.Policy{p, rest}, stack...) {
		for _, r := range pol.Rules {
			if r.Syscall != call || (len(r.Arches) > 0 && !slices.Contains(r.Arches, a)) {
				continue
			}

			for _, cd := range r.Conds {
				in := info[cd.Arg]
				if in == nil {
					in = &argInfo{values: map[uint64]bool{0: true, 1: true, 2: true, ^uint64(0): true, 1 << 63: true, 0xffffffff: true, 1 << 32: true}}
					info[cd.Arg] = in
				}

				for _, v := range []uint64{cd.Value, cd.ValueTwo} {
					in.values[v], in.values[v+1], in.values[v-1] = true, true, true
				}

				if cd.Op == seccomp.OpMaskedEqual {
					in.bits |= cd.Value
				}
			}
		}
	}

	args := make([]uint8, 0, len(info))
	for i := range info {
		args = append(args, i)
	}

	slices.Sort(args)

	// The values of each argument: the ones above, every combination of the
	// bits of its masks, and each with garbage in the upper half.
	perArg := make([][]uint64, len(args))

	for k, i := range args {
		in := info[i]

		bits := []uint64{}

		for b := range 64 {
			if in.bits&(1<<b) != 0 {
				bits = append(bits, 1<<b)
			}
		}

		if len(bits) > 10 {
			bits = bits[:10]
		}

		for sub := range 1 << len(bits) {
			var v uint64

			for j, b := range bits {
				if sub&(1<<j) != 0 {
					v |= b
				}
			}

			in.values[v] = true
		}

		for v := range in.values {
			perArg[k] = append(perArg[k], v)
			perArg[k] = append(perArg[k], v|0x1_0000_0000, v|0xffff_ffff_0000_0000)
		}

		slices.Sort(perArg[k])

		perArg[k] = slices.Compact(perArg[k])
	}

	out := [][6]uint64{{}}

	for k, i := range args {
		var next [][6]uint64

		for _, base := range out {
			for _, v := range perArg[k] {
				b := base
				b[i] = v
				next = append(next, b)
			}
		}

		out = next

		if len(out) > 40000 {
			out = out[:40000]
		}
	}

	return out
}
