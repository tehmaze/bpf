package loadcheck

import (
	"fmt"
	"regexp"
	"strings"
	"syscall"

	"github.com/tehmaze/bpf/kernel"
)

// This file is the classifier of [Probe]: pure functions from what the kernel
// said to a state. Probes run the attempts and call these; the recordings of
// testdata/probe replay them offline.

// probeObs is the kernel's answer to one attempt: loading a program,
// creating a map, loading a BTF blob or calling bpf(2).
type probeObs struct {
	// Loaded reports that the attempt succeeded.
	Loaded bool `json:"loaded,omitempty"`

	// Errno is the errno of a failed attempt.
	Errno syscall.Errno `json:"errno,omitempty"`

	// Log is the tail of the verifier log: its last lines, cut short.
	Log string `json:"log,omitempty"`

	// TimedOut reports that the kernel did not answer in time. The attempt
	// says nothing.
	TimedOut bool `json:"timedOut,omitempty"`
}

// reached reports that the program got as far as the verifier: it loaded, or
// the verifier ran and logged. The checks that come before the verifier (the
// program type, the expected attach type, the flags) fail without a log.
func (o probeObs) reached() bool {
	return o.Loaded || strings.TrimSpace(o.Log) != ""
}

// tolerant errno lists, in one place.
func absentErrno(e syscall.Errno) bool {
	return e == syscall.EINVAL || e == syscall.E2BIG || e == errnoNotSupp || e == syscall.EOPNOTSUPP
}

// errnoNotSupp is the kernel's internal ENOTSUPP (524), which is not in
// package syscall.
const errnoNotSupp = syscall.Errno(524)

// String describes the attempt for the evidence.
func (o probeObs) String() string {
	switch {
	case o.Loaded:
		return "loaded"
	case strings.TrimSpace(o.Log) != "":
		return o.Errno.Error() + ": " + lastLine(o.Log)
	}
	return o.Errno.Error()
}

// lastLine returns the last non-empty line of a log.
func lastLine(log string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// Tail limits of a recorded log.
const (
	tailLines = 12
	tailBytes = 240
)

// logTail returns the last lines of a verifier log, each cut to a length that
// keeps the interesting start of it (register states are long). The
// explanation that Linux 7.3 adds after the error (from "Verification
// failed:" to the "processed N insns" summary) is left out first: it runs to
// some twenty lines, restates the error in other words and quotes the
// failing instruction, so the tail would hold it instead of the error line
// the probes classify.
func logTail(log string) string {
	log = strings.TrimRight(strings.ReplaceAll(log, "\x00", ""), "\n \t")
	if log == "" {
		return ""
	}
	lines := dropExplanation(strings.Split(log, "\n"))
	if len(lines) > tailLines {
		lines = lines[len(lines)-tailLines:]
	}
	for i, l := range lines {
		if len(l) > tailBytes {
			lines[i] = l[:tailBytes]
		}
	}
	return strings.Join(lines, "\n")
}

// dropExplanation removes the explanation blocks of a Linux 7.3 verifier
// log: each runs from a line starting "Verification failed:" up to, not
// including, the next "processed " summary line, or to the end.
func dropExplanation(lines []string) []string {
	out := lines[:0:0]
	skip := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "Verification failed:"):
			skip = true
		case skip && strings.HasPrefix(l, "processed "):
			skip = false
		}
		if !skip {
			out = append(out, l)
		}
	}
	return out
}

// namedObs is one attempt of a probe, by the role it plays.
type namedObs struct {
	Name string   `json:"name"`
	Obs  probeObs `json:"obs"`
}

// probeRecord is a probe with everything its classification needs: a
// recording of it can be replayed.
type probeRecord struct {
	// Key is the feature probed.
	Key string `json:"key"`

	// Kind selects the classifier.
	Kind string `json:"kind"`

	// Params are the static facts the classifier needs.
	Params map[string]string `json:"params,omitempty"`

	// Obs are the attempts, in order.
	Obs []namedObs `json:"obs"`

	// State and Value are the classification, the answer a replay must
	// reproduce. Value is the value of a limit.
	State string `json:"state"`
	Value uint64 `json:"value,omitempty"`

	// Why says why the state is Unknown, or what proves the others.
	Why string `json:"why,omitempty"`

	// Count and Keys are set on a recording that merged identical
	// evidence: Count probes had it, Keys names the first few.
	Count int      `json:"count,omitempty"`
	Keys  []string `json:"keys,omitempty"`
}

// obs returns the attempt with that name.
func (r probeRecord) obs(name string) (probeObs, bool) {
	for _, n := range r.Obs {
		if n.Name == name {
			return n.Obs, true
		}
	}
	return probeObs{}, false
}

// verdict is a state with the reason for it and a value for the limits.
type verdict struct {
	State kernel.State
	Why   string
	Value uint64
}

func unknown(format string, args ...any) verdict {
	return verdict{State: kernel.Unknown, Why: fmt.Sprintf(format, args...)}
}

func present(why string) verdict { return verdict{State: kernel.Present, Why: why} }
func absent(why string) verdict  { return verdict{State: kernel.Absent, Why: why} }

// Kinds of probe records.
const (
	kindProg      = "prog"
	kindAttach    = "attach"
	kindMap       = "map"
	kindMapFlag   = "mapflag"
	kindObjGet    = "objget"
	kindBTF       = "btf"
	kindISA       = "isa"
	kindLimit     = "limit"
	kindHelper    = "helper"
	kindHelperTyp = "helpertype"
)

// classify runs the classifier of the record.
func classify(r probeRecord) verdict {
	for _, n := range r.Obs {
		if n.Obs.TimedOut {
			return unknown("the %s attempt timed out", n.Name)
		}
	}
	switch r.Kind {
	case kindProg:
		return classifyProg(r)
	case kindAttach:
		return classifyAttach(r)
	case kindMap:
		return classifyMap(r)
	case kindMapFlag:
		return classifyMapFlag(r)
	case kindObjGet:
		return classifyObjGet(r)
	case kindBTF:
		return classifyBTF(r)
	case kindISA:
		return classifyISA(r)
	case kindLimit:
		return classifyLimit(r)
	case kindHelper:
		return classifyHelper(r)
	case kindHelperTyp:
		return classifyHelperType(r)
	}
	return unknown("no classifier for %q", r.Kind)
}

// classifyProg decides a program type from the load of a minimal program and
// of the control, a socket filter. A load that reached the verifier proves the
// type, whatever it then said about the program: the checks of the type and
// its attach type come first and fail without a log. Types that need an
// attach target (tracing, LSM, struct_ops, ext) always fail the verifier
// here, for the missing target, which is why this is the rule.
func classifyProg(r probeRecord) verdict {
	probe, _ := r.obs("probe")
	ctl, _ := r.obs("control")
	switch {
	case probe.Loaded:
		return present("loads")
	case probe.reached():
		return present("the verifier ran: " + probe.String())
	case !ctl.reached():
		return unknown("the control program was rejected too: %v", ctl)
	case absentErrno(probe.Errno):
		return absent("rejected before the verifier: " + probe.String())
	}
	return unknown("unexpected errno: %v", probe)
}

// classifyAttach decides an attach type from up to four attempts:
//
//   - "attach" is BPF_PROG_ATTACH with invalid file descriptors: EBADF means
//     the kernel knows the attach type (Params "attach" is "switch" for the
//     types whose case in bpf_prog_attach arrived with them, then EINVAL is
//     Absent).
//
//   - "load", "bogus" and "control" are loads of a program of the type that
//     uses the attach type with the attach type, with one that no kernel has,
//     and with a valid one. A kernel that rejects the bogus one checks the
//     attach type, so the answer for the attach type itself counts. When it
//     takes the bogus one too, it does not check, and Params "introduces"
//     says whether the checking came with the attach type, which makes the
//     missing check an absence.
//
//   - "prog" and "link" are the load of a program for the attach type and
//     BPF_LINK_CREATE with it, for the attach types made for links. The
//     arguments are chosen so that a kernel that knows the attach type
//     fails on them with an errno of its own (linkKnown); one that does not
//     know it says EINVAL, as do kernels without BPF_LINK_CREATE. EOPNOTSUPP
//     is the answer of a kernel that is built without these links, as an
//     arm64 kernel without CONFIG_FPROBE is for kprobe_multi.
//
//   - "vmap", "vmapctl", "prog" and "vupdate" are the program entries of a
//     devmap or cpumap: the map with a value that holds a program, the
//     control map with the old value, and the update of an entry with a
//     program of the attach type. A kernel that refuses the value and makes
//     the control map predates the attach type.
//
//   - "linkflag" and "linkflagctl" are a struct_ops map created with
//     BPF_F_LINK and without: the flag came with the attach type
//     BPF_STRUCT_OPS, the only user of maps made with it.
//
// Params "typeAbsent" is set when the program type of the attach type is
// absent, which the attach type is then too.
func classifyAttach(r probeRecord) verdict {
	if r.Params["typeAbsent"] == "1" {
		return absent("its program type is absent")
	}
	var byAttach, byLoad verdict
	byAttach = unknown("not probed with bpf(BPF_PROG_ATTACH)")
	byLoad = unknown("not probed by loading")
	if a, ok := r.obs("attach"); ok {
		switch {
		case a.Errno == syscall.EBADF:
			byAttach = present("BPF_PROG_ATTACH got as far as the descriptors: EBADF")
		case a.Errno == syscall.EINVAL && r.Params["attach"] == "switch":
			byAttach = absent("BPF_PROG_ATTACH does not know the attach type: EINVAL")
		default:
			byAttach = unknown("BPF_PROG_ATTACH: %v", a)
		}
	}
	if l, ok := r.obs("load"); ok {
		bogus, _ := r.obs("bogus")
		ctl, _ := r.obs("control")
		switch {
		case !ctl.reached():
			byLoad = unknown("the control program was rejected: %v", ctl)
		case bogus.reached():
			if r.Params["introduces"] == "1" && !l.reached() {
				byLoad = absent("the kernel does not check the attach type of this program type yet")
			} else {
				byLoad = unknown("the kernel does not check the expected attach type of this program type")
			}
		case l.reached():
			byLoad = present("the program loads with the attach type, and not with a bogus one")
		case absentErrno(l.Errno):
			byLoad = absent("the attach type is refused, and the control program loads: " + l.String())
		default:
			byLoad = unknown("unexpected errno: %v", l)
		}
	}
	all := []verdict{byAttach, byLoad}
	if v, ok := attachByLink(r); ok {
		all = append(all, v)
	}
	pick := func(st kernel.State) (verdict, bool) {
		for _, v := range all {
			if v.State == st {
				return v, true
			}
		}
		return verdict{}, false
	}
	whys := make([]string, len(all))
	for i, v := range all {
		whys[i] = v.Why
	}
	p, hasPresent := pick(kernel.Present)
	a, hasAbsent := pick(kernel.Absent)
	switch {
	case hasPresent && hasAbsent:
		return unknown("the probes disagree: %s", strings.Join(whys, "; "))
	case hasPresent:
		return p
	case hasAbsent:
		return a
	}
	return unknown("%s", strings.Join(whys, "; "))
}

// linkKnown are the errnos of BPF_LINK_CREATE that come from the arguments
// of a known attach type: the perf event descriptor (EBADF), the user memory
// of the symbols or the path (EFAULT), a path or a process that does not
// exist (ENOENT, ESRCH).
func linkKnown(e syscall.Errno) bool {
	return e == syscall.EBADF || e == syscall.EFAULT || e == syscall.ENOENT || e == syscall.ESRCH
}

// attachByLink decides an attach type from the attempts that are not
// BPF_PROG_ATTACH or the loads (see classifyAttach). It reports false when
// the record has none.
func attachByLink(r probeRecord) (verdict, bool) {
	prog, hasProg := r.obs("prog")
	if l, ok := r.obs("link"); ok || (hasProg && !hasObs(r, "vmap")) {
		switch {
		case !prog.Loaded:
			return unknown("the program for BPF_LINK_CREATE was rejected: %v", prog), true
		case l.Loaded:
			return present("BPF_LINK_CREATE made a link"), true
		case linkKnown(l.Errno):
			return present("BPF_LINK_CREATE got past the attach type to the arguments: " + l.String()), true
		case l.Errno == syscall.EINVAL:
			return absent("BPF_LINK_CREATE refuses the attach type: EINVAL"), true
		case l.Errno == syscall.EOPNOTSUPP:
			return absent("the kernel is built without the links of the attach type: " + l.String()), true
		}
		return unknown("BPF_LINK_CREATE: %v", l), true
	}
	if vmap, ok := r.obs("vmap"); ok {
		ctl, _ := r.obs("vmapctl")
		update, hasUpdate := r.obs("vupdate")
		switch {
		case hasUpdate && update.Loaded:
			return present("a map entry takes a program with the attach type"), true
		case !ctl.Loaded:
			return unknown("the control map was refused: %v", ctl), true
		case !vmap.Loaded && vmap.Errno == syscall.EINVAL:
			return absent("the map value cannot hold a program, the old value works: EINVAL"), true
		case !vmap.Loaded:
			return unknown("the map with a program value: %v", vmap), true
		case hasProg && !prog.Loaded:
			return unknown("the program for the map entry was rejected: %v", prog), true
		case hasUpdate:
			return unknown("the map entry with the program: %v", update), true
		}
		return unknown("the map entry was not tried"), true
	}
	if flag, ok := r.obs("linkflag"); ok {
		ctl, _ := r.obs("linkflagctl")
		if v, done := mapGood("structops", flag); done {
			return present("struct_ops maps take BPF_F_LINK, which came with the attach type: " + v.Why), true
		}
		if _, ok := mapGood("structops", ctl); !ok {
			return unknown("the struct_ops map was refused without BPF_F_LINK too: %v", ctl), true
		}
		if flag.Errno == syscall.EINVAL {
			return absent("struct_ops maps refuse BPF_F_LINK, which came with the attach type: EINVAL"), true
		}
		return unknown("the struct_ops map with BPF_F_LINK: %v", flag), true
	}
	return verdict{}, false
}

// hasObs reports whether the record has an attempt with that name.
func hasObs(r probeRecord, name string) bool {
	_, ok := r.obs(name)
	return ok
}

// classifyMap decides a map type from the creation of a map (a few attempts
// with other sizes for types whose allocation checks are not documented: the
// first that works decides) and of the control, an array. Params "mode" says
// what a good answer is:
//
//   - "" (plain): the map is created.
//   - "badfd": the map needs a second object (the BTF of a storage map, the
//     inner map of a map of maps), and the probe gives it an invalid file
//     descriptor: EBADF means the type got that far.
//   - "structops": the BTF value type is made up: ENOTSUPP means the type got
//     that far.
func classifyMap(r probeRecord) verdict {
	ctl, _ := r.obs("control")
	var last probeObs
	for _, n := range r.Obs {
		if n.Name == "control" {
			continue
		}
		if v, done := mapGood(r.Params["mode"], n.Obs); done {
			return v
		}
		last = n.Obs
	}
	if !ctl.Loaded {
		return unknown("the control map was refused too: %v", ctl)
	}
	if absentErrno(last.Errno) {
		return absent("map creation: " + last.String())
	}
	return unknown("unexpected errno: %v", last)
}

// mapGood tells whether an attempt to create a map proves the type.
func mapGood(mode string, o probeObs) (verdict, bool) {
	switch {
	case o.Loaded:
		return present("created"), true
	case mode == "badfd" && o.Errno == syscall.EBADF:
		return present("EBADF: past the checks of the type, at the invalid descriptor"), true
	case mode == "structops" && (o.Errno == errnoNotSupp || o.Errno == syscall.EBADF):
		return present(o.Errno.Error() + ": the type is there, the BTF value type is not"), true
	}
	return verdict{}, false
}

// classifyMapFlag decides a map flag from the creation of a map with it and
// without. Params "mode" is that of [classifyMap] and "gateAbsent" is set when
// the map type that the flag belongs to is absent, which makes the flag
// absent.
func classifyMapFlag(r probeRecord) verdict {
	probe, _ := r.obs("probe")
	ctl, _ := r.obs("control")
	if v, done := mapGood(r.Params["mode"], probe); done {
		return v
	}
	if r.Params["gateAbsent"] == "1" {
		return absent("the map type of the flag is absent")
	}
	if _, ok := mapGood(r.Params["mode"], ctl); !ok {
		return unknown("the control map was refused too: %v", ctl)
	}
	if absentErrno(probe.Errno) {
		return absent("map creation with the flag: " + probe.String())
	}
	return unknown("unexpected errno: %v", probe)
}

// classifyObjGet decides a flag of BPF_OBJ_GET from the call with it, on a
// path that does not exist and with an invalid directory descriptor: EBADF
// means the flag is understood. The control has no flag: ENOENT.
func classifyObjGet(r probeRecord) verdict {
	probe, _ := r.obs("probe")
	ctl, _ := r.obs("control")
	switch {
	case probe.Errno == syscall.EBADF:
		return present("EBADF: the flag is understood")
	case ctl.Errno != syscall.ENOENT:
		return unknown("the control call said %v, not ENOENT", ctl)
	case probe.Errno == syscall.EINVAL:
		return absent("EINVAL: the flag is refused")
	}
	return unknown("unexpected errno: %v", probe)
}

// classifyBTF decides a BTF kind from the load of a blob with a type of the
// kind and of the control, a blob with an integer only.
func classifyBTF(r probeRecord) verdict {
	probe, _ := r.obs("probe")
	ctl, _ := r.obs("control")
	switch {
	case probe.Loaded:
		return present("loads")
	case !ctl.Loaded:
		return unknown("the control blob was refused too: %v", ctl)
	case r.Params["layout"] == "bare":
		// A bare type of a kind the probe has no layout for: only the
		// kernel's refusal of the kind itself proves it absent.
		if probe.Errno == syscall.EINVAL &&
			(strings.Contains(probe.Log, "Invalid kind") || strings.Contains(probe.Log, "Invalid btf_info:")) {
			return absent("BPF_BTF_LOAD: " + lastLine(probe.Log))
		}
		return unknown("no layout for the kind, and the kernel did not refuse it as invalid: %v", probe)
	case probe.Errno == syscall.EINVAL:
		return absent("BPF_BTF_LOAD: EINVAL")
	}
	return unknown("unexpected errno: %v", probe)
}

// classifyISA decides an instruction set feature from the load of a program
// that uses it and of the control, the same program without it. Params:
// "present" is a regular expression that, matching the log of a rejection,
// proves the kernel knows the feature (a call of a kfunc that does not
// exist); "blocked" one that says the rejection is about something else (no
// JIT); "mapGated" is set for a feature whose program needs a map type that
// came with it, so that a kernel that cannot create the map lacks the
// feature.
func classifyISA(r probeRecord) verdict {
	probe, _ := r.obs("probe")
	ctl, _ := r.obs("control")
	switch {
	case probe.Loaded:
		return present("loads")
	case r.Params["mapGated"] == "1" && strings.HasPrefix(probe.Log, mapFailed):
		if absentErrno(probe.Errno) {
			return absent("the map type it needs is absent: " + probe.String())
		}
		return unknown("the map it needs cannot be created: %v", probe)
	case !ctl.Loaded:
		return unknown("the control program was rejected too: %v", ctl)
	case matches(r.Params["blocked"], probe.Log):
		return unknown("rejected for another reason: %v", probe)
	case matches(r.Params["present"], probe.Log):
		return present("rejected, but the kernel knows the feature: " + probe.String())
	}
	return absent(probe.String())
}

// mapFailed starts the log of an attempt that failed to create a map the
// program needs.
const mapFailed = "map creation failed"

// matches reports whether re, if set, matches s.
func matches(re, s string) bool {
	if re == "" {
		return false
	}
	return regexp.MustCompile(re).MatchString(s)
}

// Largest program sizes of a privileged load, from the limits table.
const (
	smallProgram = 4096
	largeProgram = 1_000_000
)

// classifyLimit decides the largest program: "ctl" is a program of 4096
// instructions, "plus1" one of 4097 and "max" one of 1,000,001. The state is
// that of ISALargePrograms, the value that of LimitMaxInsns. The limit is one
// of the two the table knows: only 4096 and 1,000,000 have existed.
func classifyLimit(r probeRecord) verdict {
	ctl, _ := r.obs("ctl")
	plus1, _ := r.obs("plus1")
	big, hasBig := r.obs("max")
	switch {
	case !ctl.Loaded:
		return unknown("the program of %d instructions was rejected: %v", smallProgram, ctl)
	case plus1.Loaded:
		v := present("a program of 4097 instructions loads")
		if hasBig && big.Errno == syscall.E2BIG && !big.Loaded {
			v.Value = largeProgram
		}
		return v
	case plus1.Errno == syscall.E2BIG:
		v := absent("a program of 4097 instructions is too big")
		v.Value = smallProgram
		return v
	}
	return unknown("unexpected errno: %v", plus1)
}

// Helper log signatures, from the verifier's check_helper_call.
var (
	// reInvalidFunc is the verifier's answer to a helper ID it has no
	// entry for, whatever the program type.
	reInvalidFunc = regexp.MustCompile(`invalid func`)

	// reNotHere is its answer to a helper that exists, but that the program
	// type may not call: no prototype ("unknown func"), or a prototype
	// whose allowed hook refuses the program.
	reNotHere = regexp.MustCompile(`unknown func|cannot use helper`)

	// reNamed picks the helper's name out of that answer. The verifier
	// prints the name it has for the ID, "unknown" when the ID is past the
	// end of its table, so a real name proves that the kernel has the ID
	// even though the type may not call it.
	reNamed = regexp.MustCompile(`(?:unknown func|cannot use helper) bpf_(\w+)#\d+`)

	// reCall is the verifier's trace of the call instruction: proof that it
	// got as far as the helper.
	reCall = regexp.MustCompile(`\(85\) call `)
)

// helperAttempt is what one load of "call helper; r0 = 0; exit" says about
// the helper and the program type.
type helperAttempt int

const (
	helperLoads      helperAttempt = iota // callable from this type
	helperNoID                            // the kernel has no such ID
	helperNotHere                         // the ID exists, this type cannot call it
	helperNotHereNam                      // the same, and the log names the helper
	helperTypeFailed                      // the verifier never reached the call
	helperReached                         // the verifier looked at the arguments
)

// attempt classifies the log of one helper load.
func attempt(o probeObs) helperAttempt {
	switch {
	case o.Loaded:
		return helperLoads
	case reInvalidFunc.MatchString(o.Log):
		return helperNoID
	case !reCall.MatchString(o.Log):
		return helperTypeFailed
	case reNotHere.MatchString(o.Log):
		if m := reNamed.FindStringSubmatch(o.Log); m != nil && m[1] != "unknown" {
			return helperNotHereNam
		}
		return helperNotHere
	}
	return helperReached
}

// classifyHelperType decides whether one program type can call a helper
// from the one load of it: it can when the verifier checks the arguments,
// whatever it then says about them. The attempts must come from a type that
// loads (the caller checks).
func classifyHelperType(r probeRecord) verdict {
	o, _ := r.obs("probe")
	switch attempt(o) {
	case helperLoads:
		return present("loads")
	case helperReached:
		return present("the verifier checked the arguments: " + o.String())
	case helperNotHere, helperNotHereNam:
		return absent("the program type cannot call it: " + o.String())
	case helperNoID:
		return absent("the kernel has no such helper: " + o.String())
	}
	return unknown("the verifier did not reach the call: %v", o)
}

// classifyHelper decides whether the kernel has a helper ID from its
// attempts, one per program type in the order tried: the first that says
// something decides. "invalid func" is absence for every type. A load, an
// error about the arguments, or a name in "unknown func bpf_name#id" is
// presence. The rest says nothing, and a helper that no type got to is
// Unknown.
func classifyHelper(r probeRecord) verdict {
	var skipped []string
	for _, n := range r.Obs {
		switch attempt(n.Obs) {
		case helperLoads:
			return present("callable from " + n.Name)
		case helperNoID:
			return absent("invalid func: " + n.Obs.String())
		case helperNotHereNam:
			return present("known to the kernel, not callable from " + n.Name + ": " + n.Obs.String())
		case helperReached:
			return present("callable from " + n.Name + ", the arguments are checked: " + n.Obs.String())
		default:
			skipped = append(skipped, n.Name+": "+n.Obs.String())
		}
	}
	return unknown("no program type got to the call: %s", strings.Join(skipped[:min(3, len(skipped))], "; "))
}
