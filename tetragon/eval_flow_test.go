package tetragon

import (
	"strings"
	"testing"
)

func hasNote(v *Verdict, sub string) bool {
	for _, n := range v.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}

	return false
}

// G1: the first matching selector decides, even when a later one would
// have killed.
func TestG1FirstMatchWins(t *testing.T) {
	p := policyOf("p", kprobe("fn", []Arg{arg(0, "int")},
		argSel(nil, af(0, OpGreaterThan, "0")),
		argSel([]Action{act(ActionSigkill)}, af(0, OpEqual, "5")),
	))

	v := evaluate(t, p, kev("fn", vInt(5)))
	if v.Selector != 0 || v.Killed || !v.Posted {
		t.Errorf("selector %d killed %v posted %v", v.Selector, v.Killed, v.Posted)
	}

	if len(v.Selectors) != 1 {
		t.Errorf("evaluation went on after the match: %d traces", len(v.Selectors))
	}

	v = evaluate(t, p, kev("fn", vInt(-5)))
	if v.Selector != -1 || v.Posted {
		t.Errorf("no selector should match: %d posted %v", v.Selector, v.Posted)
	}
}

// G2: no selectors posts everything; selectors that all fail post nothing,
// and a selector without matchArgs still needs its process filters.
func TestG2SelectorsAndPosting(t *testing.T) {
	none := policyOf("p", kprobe("fn", nil))

	v := evaluate(t, none, kev("fn"))
	if !v.Posted || v.Selector != -1 || len(v.Actions) != 1 || v.Actions[0].Name != ActionPost || v.Action != ActionPost {
		t.Errorf("hook without selectors: %+v", v)
	}

	bin := policyOf("p", kprobe("fn", nil, &Selector{
		MatchBinaries: []BinaryFilter{{Operator: OpIn, Values: []string{"/usr/bin/ls"}}},
	}))

	if v := evaluate(t, bin, kev("fn")); v.Posted || v.Selector != -1 {
		t.Errorf("binary mismatch must not post: %+v", v)
	}

	other := kev("fn")
	other.Process.Binary = "/usr/bin/ls"

	if v := evaluate(t, bin, other); !v.Posted || v.Selector != 0 {
		t.Errorf("binary match must post: %+v", v)
	}
}

func TestNoHook(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil), tracepoint("sched", "x", nil))

	for _, ev := range []*Event{kev("other"), tev("sched", "y")} {
		v := evaluate(t, p, ev)
		if v.Hook != nil || v.Selector != -1 || v.Posted {
			t.Errorf("event %v: %+v", ev.Function, v)
		}
	}

	if v := evaluate(t, p, tev("sched", "x")); v.Hook == nil || v.Hook.Kind != HookTracepoint {
		t.Error("tracepoint not found")
	}

	if v := evaluate(t, p, kev("fn")); v.Hook == nil || v.Hook.Kind != HookKprobe {
		t.Error("kprobe not found")
	}
}

func TestSyscallHookNames(t *testing.T) {
	sys := kprobe("sys_write", nil)
	sys.Syscall = true

	plain := kprobe("sys_write", nil)
	list := kprobe("list:x", nil)
	list.Calls = []string{"write", "read"}
	list.Syscall = true

	for _, tt := range []struct {
		name string
		hook *Hook
		fn   string
		want bool
	}{
		{"x64", sys, "__x64_sys_write", true},
		{"arm64", sys, "__arm64_sys_write", true},
		{"bare", sys, "sys_write", true},
		{"other call", sys, "__x64_sys_read", false},
		{"non-syscall hook wants the exact symbol", plain, "__x64_sys_write", false},
		{"non-syscall exact", plain, "sys_write", true},
		{"list entry without sys_", list, "__x64_sys_read", true},
		{"list miss", list, "__x64_sys_open", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := evaluate(t, policyOf("p", tt.hook), kev(tt.fn))
			if got := v.Hook != nil; got != tt.want {
				t.Errorf("hook found = %v, want %v", got, tt.want)
			}
		})
	}
}

// G3: the reported action is the last one that ran; monitor mode reports
// the action and enforces nothing.
func TestG3LastActionAndMonitor(t *testing.T) {
	mk := func(acts ...Action) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{MatchActions: acts}))
	}

	v := evaluate(t, mk(act(ActionSigkill), act(ActionPost)), kev("fn"))
	if v.Action != ActionPost || !v.Killed || !v.Posted {
		t.Errorf("[Sigkill Post]: %+v", v)
	}

	v = evaluate(t, mk(act(ActionPost), act(ActionSigkill)), kev("fn"))
	if v.Action != ActionSigkill || !v.Killed || !v.Posted {
		t.Errorf("[Post Sigkill]: %+v", v)
	}

	v = evaluate(t, mk(act(ActionNoPost), act(ActionSigkill)), kev("fn"))
	if v.Posted || !v.Killed {
		t.Errorf("[NoPost Sigkill]: %+v", v)
	}

	mon := mk(act(ActionSigkill), Action{Name: ActionOverride, ArgError: -1})
	mon.Spec.Options = []Option{{Name: "policy-mode", Value: "monitor"}}

	v = evaluate(t, mon, kev("fn"))
	if v.Killed || v.Override || v.Signal != 0 || !v.Monitor {
		t.Errorf("monitor mode enforced: %+v", v)
	}

	if v.Action != ActionOverride || !v.Posted {
		t.Errorf("monitor mode must still report the action: %+v", v)
	}

	if !hasNote(v, "monitor mode") {
		t.Errorf("no monitor note: %v", v.Notes)
	}
}

func TestActions(t *testing.T) {
	mk := func(acts ...Action) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{MatchActions: acts}))
	}

	v := evaluate(t, mk(Action{Name: ActionOverride, ArgError: -1}), kev("fn"))
	if !v.Override || v.Errno != -1 || v.Killed {
		t.Errorf("override: %+v", v)
	}

	v = evaluate(t, mk(Action{Name: ActionSignal, ArgSig: 15}), kev("fn"))
	if v.Signal != 15 || v.Killed {
		t.Errorf("signal 15: %+v", v)
	}

	v = evaluate(t, mk(Action{Name: ActionSignal, ArgSig: 9}), kev("fn"))
	if !v.Killed || v.Signal != 9 {
		t.Errorf("signal 9: %+v", v)
	}

	v = evaluate(t, mk(act(ActionSigkill)), kev("fn"))
	if !v.Killed || v.Signal != 9 {
		t.Errorf("sigkill: %+v", v)
	}

	// G22 and the other actions the evaluator cannot perform.
	for _, name := range []ActionName{ActionGetURL, ActionDNSLookup, ActionTrackSock, ActionNotifyEnforcer} {
		v = evaluate(t, mk(act(name)), kev("fn"))
		if !hasNote(v, string(name)) || !v.Posted || v.Action != name {
			t.Errorf("%s: %+v", name, v)
		}
	}

	rl := Action{Name: ActionPost, RateLimit: "1m"}
	if v = evaluate(t, mk(rl), kev("fn")); !hasNote(v, "rateLimit") || !v.Posted {
		t.Errorf("rate limit: %+v", v)
	}
}

// G4: size_t is a 32-bit unsigned compare; a negative value on an unsigned
// type does not compile.
func TestG4SizeT(t *testing.T) {
	big := uint64(1)<<32 + 5

	if v := oneArg(t, "size_t", af(0, OpEqual, "5"), vUint(big)); v.Selector != 0 {
		t.Error("size_t compares the low 32 bits")
	}

	if v := oneArg(t, "u64", af(0, OpEqual, "5"), vUint(big)); v.Selector == 0 {
		t.Error("u64 compares 64 bits")
	}

	if v := oneArg(t, "int", af(0, OpLessThan, "0"), vInt(-1)); v.Selector != 0 {
		t.Error("int is signed")
	}

	if v := oneArg(t, "u32", af(0, OpLessThan, "5"), vUint(0xffffffff)); v.Selector == 0 {
		t.Error("u32 is unsigned")
	}

	p := policyOf("p", kprobe("fn", []Arg{arg(0, "u32")}, argSel(nil, af(0, OpGreaterThan, "-1"))))
	if _, err := NewEvaluator(p); err == nil {
		t.Error("GT -1 on u32 must not compile")
	}
}

// G5: an empty path fails every file filter, negations included.
func TestG5EmptyPath(t *testing.T) {
	for _, op := range []Operator{OpEqual, OpNotEqual, OpPrefix, OpNotPrefix, OpPostfix, OpNotPostfix} {
		if v := oneArg(t, "file", af(0, op, "/x"), vPath("")); v.Selector == 0 {
			t.Errorf("file %s matched an empty path", op)
		}
	}

	for _, op := range []Operator{OpNotPrefix, OpNotPostfix} {
		if v := oneArg(t, "string", af(0, op, "/x"), vStr("")); v.Selector != 0 {
			t.Errorf("string %s should match an empty string", op)
		}
	}
}

// G6: filters that can never match.
func TestG6SilentNeverMatch(t *testing.T) {
	if v := oneArg(t, "int", af(0, OpSubString, "1"), vInt(1)); v.Selector == 0 {
		t.Error("SubString on an int matched")
	}

	tcp := Sock{Family: "AF_INET", Saddr: "10.0.0.1", Daddr: "10.0.0.2"}

	if v := oneArg(t, "sock", af(0, OpSAddr, "fe80::/10"), vSock(tcp)); v.Selector == 0 {
		t.Error("SAddr with only IPv6 networks matched an IPv4 socket")
	}

	if v := oneArg(t, "sock", af(0, OpNotSAddr, "fe80::/10"), vSock(tcp)); v.Selector != 0 {
		t.Error("NotSAddr with only IPv6 networks should match an IPv4 socket")
	}
}

// G7: an unknown or over-long binary path fails matchBinaries for In and
// NotIn alike.
func TestG7BinaryPaths(t *testing.T) {
	for _, op := range []Operator{OpIn, OpNotIn} {
		p := policyOf("p", kprobe("fn", nil, &Selector{
			MatchBinaries: []BinaryFilter{{Operator: op, Values: []string{"/usr/bin/ls"}}},
		}))

		for _, bin := range []string{"", "/" + strings.Repeat("a", 300)} {
			ev := kev("fn")
			ev.Process.Binary = bin

			if v := evaluate(t, p, ev); v.Selector == 0 {
				t.Errorf("%s matched binary of %d bytes", op, len(bin))
			}
		}
	}
}

// G8: only the first matchPIDs and matchCapabilities entry counts.
func TestG8FirstEntryOnly(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchPIDs: []PIDFilter{
			{Operator: OpIn, Values: []uint32{100}},
			{Operator: OpIn, Values: []uint32{999}},
		},
		MatchCapabilities: []CapabilityFilter{
			{Operator: OpIn, Values: []string{"CAP_KILL"}},
			{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}},
		},
	}))

	ev := kev("fn")
	ev.Process.Caps.Effective = []string{"CAP_KILL"}

	v := evaluate(t, p, ev)
	if v.Selector != 0 {
		t.Fatalf("the second entries must be ignored:\n%s", explainString(v))
	}

	if n := len(v.Selectors[0].Filters); n != 4 {
		t.Errorf("want 4 traces (2 ignored), got %d", n)
	}
}

// G9: a tracepoint filter's index is the format index, rewritten to the
// position; an unmatched index is already a position.
func TestG9TracepointIndex(t *testing.T) {
	args := []Arg{arg(4, "syscall64"), arg(5, "u64")}
	mk := func(idx uint32) *Policy {
		return policyOf("p", tracepoint("raw_syscalls", "sys_enter", args,
			argSel(nil, af(idx, OpEqual, "7"))))
	}

	ev := tev("raw_syscalls", "sys_enter", vUint(1), vUint(7))

	if v := evaluate(t, mk(5), ev); v.Selector != 0 {
		t.Error("format index 5 is the second argument")
	}

	if v := evaluate(t, mk(1), ev); v.Selector != 0 {
		t.Error("an index without a format match is the position")
	}

	if v := evaluate(t, mk(4), ev); v.Selector == 0 {
		t.Error("format index 4 is the first argument")
	}

	// Sequential rewriting: format index 1 of arg 0 turns an index 1 into
	// position 0 and then, as the next argument has format index 0, into 1.
	odd := policyOf("p", tracepoint("a", "b", []Arg{arg(1, "u64"), arg(0, "u64")},
		argSel(nil, af(1, OpEqual, "7"))))
	if v := evaluate(t, odd, tev("a", "b", vUint(7), vUint(8))); v.Selector == 0 {
		t.Error("the index is rewritten twice, so the filter reads the second argument (8)")
	}
}

// G10: args positions win over index.
func TestG10ArgsPosition(t *testing.T) {
	h := kprobe("fn", []Arg{arg(3, "int"), arg(1, "int")}, &Selector{
		MatchArgs: []ArgFilter{{Index: 3, Args: []uint32{1}, Operator: OpEqual, Values: []string{"9"}}},
	})

	if v := evaluate(t, policyOf("p", h), kev("fn", vInt(1), vInt(9))); v.Selector != 0 {
		t.Error("args: [1] reads the second argument")
	}

	h2 := kprobe("fn", []Arg{arg(3, "int"), arg(1, "int")}, argSel(nil, af(1, OpEqual, "9")))
	if v := evaluate(t, policyOf("p", h2), kev("fn", vInt(1), vInt(9))); v.Selector != 0 {
		t.Error("index 1 names the argument with index 1")
	}
}

// G12: NUL trimming of values.
func TestG12NulTrimming(t *testing.T) {
	if v := oneArg(t, "string", af(0, OpEqual, "abc\x00"), vStr("abc")); v.Selector != 0 {
		t.Error("string Equal trims trailing NULs of the value")
	}

	if v := oneArg(t, "char_buf", af(0, OpEqual, "abc\x00"), vBytes("abc")); v.Selector == 0 {
		t.Error("char_buf Equal keeps the NUL")
	}

	if v := oneArg(t, "char_buf", af(0, OpEqual, "abc\x00"), vBytes("abc\x00")); v.Selector != 0 {
		t.Error("char_buf Equal compares the NUL")
	}

	if v := oneArg(t, "string", af(0, OpPostfix, "bc\x00"), vStr("abc")); v.Selector != 0 {
		t.Error("string Postfix trims")
	}

	if v := oneArg(t, "char_buf", af(0, OpPostfix, "bc\x00"), vBytes("abc")); v.Selector == 0 {
		t.Error("char_buf Postfix does not trim")
	}

	if v := oneArg(t, "string", af(0, OpPrefix, "ab\x00"), vStr("abc")); v.Selector == 0 {
		t.Error("Prefix never trims")
	}
}

func TestStringLengthRules(t *testing.T) {
	long := strings.Repeat("a", 300)

	v := oneArg(t, "string", af(0, OpPrefix, "aaa"), vStr(long))
	if v.Selector != 0 || !hasNote(v, "cut to 255") {
		t.Errorf("Prefix cuts the argument: %+v", v.Notes)
	}

	if v := oneArg(t, "string", af(0, OpEqual, "x"), vStr(strings.Repeat("a", 5000))); v.Selector == 0 {
		t.Error("an over-long argument never matches Equal")
	}

	if v := oneArg(t, "string", af(0, OpNotEqual, "x"), vStr(strings.Repeat("a", 5000))); v.Selector == 0 {
		t.Error("an over-long argument matches no Equal-family operator")
	}
}

// G15: followForks defaults to false.
func TestG15FollowForks(t *testing.T) {
	mk := func(follow bool) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{
			MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{50}, FollowForks: follow}},
		}))
	}

	ev := kev("fn")
	ev.Parent = &Process{PID: 50}

	if v := evaluate(t, mk(false), ev); v.Selector == 0 {
		t.Error("without followForks the parent PID does not count")
	}

	if v := evaluate(t, mk(true), ev); v.Selector != 0 {
		t.Error("with followForks the parent PID counts")
	}

	notin := policyOf("p", kprobe("fn", nil, &Selector{
		MatchPIDs: []PIDFilter{{Operator: OpNotIn, Values: []uint32{50}, FollowForks: true}},
	}))
	if v := evaluate(t, notin, ev); v.Selector == 0 {
		t.Error("NotIn with followForks excludes the child of 50")
	}

	ns := policyOf("p", kprobe("fn", nil, &Selector{
		MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{7}, IsNamespacePID: true}},
	}))
	if v := evaluate(t, ns, kev("fn")); v.Selector != 0 {
		t.Error("isNamespacePID compares NSPID")
	}
}

func TestBinaries(t *testing.T) {
	mk := func(op Operator, follow bool, vals ...string) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{
			MatchBinaries: []BinaryFilter{{Operator: op, Values: vals, FollowChildren: follow}},
		}))
	}

	tests := []struct {
		name string
		p    *Policy
		want bool
	}{
		{"in", mk(OpIn, false, "/usr/bin/cat"), true},
		{"in miss", mk(OpIn, false, "/usr/bin/ls", "/bin/sh"), false},
		{"notin", mk(OpNotIn, false, "/usr/bin/ls"), true},
		{"notin hit", mk(OpNotIn, false, "/usr/bin/cat"), false},
		{"prefix", mk(OpPrefix, false, "/usr/"), true},
		{"notprefix", mk(OpNotPrefix, false, "/usr/"), false},
		{"postfix", mk(OpPostfix, false, "/cat"), true},
		{"follow in ancestor", mk(OpIn, true, "/usr/bin/bash"), true},
		{"follow in no ancestor", mk(OpIn, true, "/usr/bin/zsh"), false},
		{"nofollow ignores ancestor", mk(OpIn, false, "/usr/bin/bash"), false},
		{"follow notin ancestor", mk(OpNotIn, true, "/usr/bin/bash"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := kev("fn")
			ev.Parent = &Process{Binary: "/usr/bin/sshd"}
			ev.Ancestors = []string{"/usr/bin/sshd", "/usr/bin/bash"}

			if got := evaluate(t, tt.p, ev).Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

// G20: an unknown parent skips matchParentBinaries.
func TestG20ParentBinaries(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchParentBinaries: []BinaryFilter{{Operator: OpIn, Values: []string{"/usr/bin/bash"}}},
	}))

	ev := kev("fn")
	if v := evaluate(t, p, ev); v.Selector != 0 || !hasNote(v, "skips") {
		t.Errorf("unknown parent passes: %+v", v.Notes)
	}

	ev.Parent = &Process{Binary: "/usr/bin/zsh"}
	if v := evaluate(t, p, ev); v.Selector == 0 {
		t.Error("wrong parent matched")
	}

	ev.Parent = &Process{Binary: "/usr/bin/bash"}
	if v := evaluate(t, p, ev); v.Selector != 0 {
		t.Error("right parent did not match")
	}
}

func TestNamespaces(t *testing.T) {
	ev := kev("fn")
	ev.Process.Namespaces = map[string]Namespace{
		"mnt": {Inum: 4026531840, IsHost: true},
		"net": {Inum: 4026532000},
	}

	mk := func(ns string, op Operator, vals ...string) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{
			MatchNamespaces: []NamespaceFilter{{Namespace: ns, Operator: op, Values: vals}},
		}))
	}

	tests := []struct {
		name string
		p    *Policy
		want bool
	}{
		{"mnt host_ns in", mk("Mnt", OpIn, "host_ns"), true},
		{"net host_ns in", mk("Net", OpIn, "host_ns"), false},
		{"net notin host_ns", mk("Net", OpNotIn, "host_ns"), true},
		{"net inode", mk("Net", OpIn, "1", "4026532000"), true},
		{"net notin inode", mk("Net", OpNotIn, "4026532000"), false},
		{"unknown ns", mk("Uts", OpIn, "host_ns"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evaluate(t, tt.p, ev).Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	mk := func(f CapabilityFilter) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{MatchCapabilities: []CapabilityFilter{f}}))
	}

	ev := kev("fn")
	ev.Process.Caps = Capabilities{
		Effective: []string{"CAP_KILL"},
		Permitted: []string{"CAP_KILL", "CAP_SYS_ADMIN"},
	}

	tests := []struct {
		name string
		f    CapabilityFilter
		want bool
	}{
		{"effective in", CapabilityFilter{Operator: OpIn, Values: []string{"CAP_KILL", "CAP_NET_RAW"}}, true},
		{"effective in miss", CapabilityFilter{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}}, false},
		{"effective notin", CapabilityFilter{Operator: OpNotIn, Values: []string{"CAP_SYS_ADMIN"}}, true},
		{"permitted in", CapabilityFilter{Type: "Permitted", Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}}, true},
		{"inheritable in", CapabilityFilter{Type: "Inheritable", Operator: OpIn, Values: []string{"CAP_KILL"}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evaluate(t, mk(tt.f), ev).Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v", got, tt.want)
			}
		})
	}

	unknown := kev("fn")
	unknown.Process.CapsKnown = false

	v := evaluate(t, mk(CapabilityFilter{Operator: OpNotIn, Values: []string{"CAP_SYS_ADMIN"}}), unknown)
	if v.Selector == 0 || !isUnknown(v, "no capability sets") {
		t.Errorf("unknown capabilities must not read as an empty set: %v", v.Notes)
	}

	hostNS := kev("fn")
	hostNS.Process.Caps = ev.Process.Caps
	hostNS.Process.Namespaces = map[string]Namespace{"user": {IsHost: true}}

	if v := evaluate(t, mk(CapabilityFilter{Operator: OpIn, Values: []string{"CAP_KILL"}, IsNamespaceCapability: true}), hostNS); v.Selector == 0 {
		t.Error("isNamespaceCapability must reject the host user namespace")
	}
}

// A filter whose data the event lacks leaves the verdict unknown, and one that
// fails settles it.
func TestMissingProcessData(t *testing.T) {
	mnt := []NamespaceFilter{{Namespace: "Mnt", Operator: OpNotIn, Values: []string{"host_ns"}}}
	mntChange := []ChangesFilter{{Operator: OpNotIn, Values: []string{"Mnt"}}}
	kill := []CapabilityFilter{{Operator: OpNotIn, Values: []string{"CAP_KILL"}}}
	killNS := []CapabilityFilter{{Operator: OpNotIn, Values: []string{"CAP_KILL"}, IsNamespaceCapability: true}}

	bare := kev("fn", vInt(1))
	bare.Process.CapsKnown = false

	caps := kev("fn", vInt(1))
	caps.Process.CapsKnown, caps.Process.ExecCaps = true, &Capabilities{Effective: []string{"CAP_CHOWN"}}

	host := kev("fn", vInt(1))
	host.Process.CapsKnown = false
	host.Process.Namespaces = map[string]Namespace{"user": {IsHost: true}}

	tests := []struct {
		name string
		sel  Selector
		ev   *Event
		why  string
	}{
		{"matchNamespaces", Selector{MatchNamespaces: mnt}, bare, "no mnt namespace"},
		{"matchNamespaceChanges", Selector{MatchNamespaceChanges: mntChange}, bare, "namespaces both at exec and now"},
		{"matchCapabilities", Selector{MatchCapabilities: kill}, bare, "no capability sets"},
		{"matchCapabilityChanges", Selector{MatchCapabilityChanges: kill}, bare, "capability sets both at exec and now"},
		{"namespace capability without the user namespace", Selector{MatchCapabilities: killNS}, caps, "no user namespace"},
		{"namespace capability change without the user namespace", Selector{MatchCapabilityChanges: killNS}, caps, "no user namespace"},
		{"namespace capability in the host user namespace", Selector{MatchCapabilities: killNS}, host, ""},
		{"namespace capability change in the host user namespace", Selector{MatchCapabilityChanges: killNS}, host, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.sel.MatchActions = []Action{act(ActionSigkill)}

			v := evaluate(t, policyOf("p", kprobe("fn", []Arg{arg(0, "int")}, &tt.sel)), tt.ev)
			if v.Posted || v.Killed || (len(v.Unknown) > 0) != (tt.why != "") || tt.why != "" && !isUnknown(v, tt.why) {
				t.Errorf("want unknown for %q:\n%s", tt.why, explainString(v))
			}

			// Another filter of the selector fails.
			failing := tt.sel
			failing.MatchArgs = []ArgFilter{af(0, OpEqual, "2")}

			if v := evaluate(t, policyOf("p", kprobe("fn", []Arg{arg(0, "int")}, &failing)), tt.ev); len(v.Unknown) > 0 || v.Posted {
				t.Errorf("a selector that fails on an argument is no match:\n%s", explainString(v))
			}
		})
	}
}

func TestChangesFiltersAreNotEvaluable(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges:  []ChangesFilter{{Operator: OpIn, Values: []string{"Mnt"}}},
		MatchCapabilityChanges: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_KILL"}}},
	}))

	v := evaluate(t, p, kev("fn"))
	if v.Selector != -1 || len(v.Selectors[0].Filters) != 2 || len(v.Unknown) != 2 {
		t.Errorf("%+v", v)
	}
}

// A selector with a filter that cannot be evaluated offline leaves the verdict
// unknown, and the next selector does not get its turn.
func TestUnsupportedSelector(t *testing.T) {
	p := policyOf("p", kprobe("fn", []Arg{arg(0, "int")},
		&Selector{Unsupported: []string{"matchCEL"}, MatchActions: []Action{act(ActionSigkill)}},
		argSel(nil, af(0, OpEqual, "1")),
	))

	v := evaluate(t, p, kev("fn", vInt(1)))
	if len(v.Unknown) != 1 || !strings.Contains(v.Unknown[0], "matchCEL") || v.Selector != -1 || v.Posted || v.Killed || len(v.Actions) > 0 {
		t.Errorf("unknown %q selector %d posted %v killed %v", v.Unknown, v.Selector, v.Posted, v.Killed)
	}

	f := v.Selectors[0].Filters
	if v.Selectors[0].Matched || len(f) != 1 || f[0].Field != "matchCEL" || f[0].Observed != "not supported" || f[0].Matched {
		t.Errorf("trace: %+v", v.Selectors[0])
	}
}

// A filter that fails settles a selector whatever its unsupported filters say,
// but for macros, which can add values to it.
func TestUnsupportedSelectorSettled(t *testing.T) {
	for _, tc := range []struct {
		unsupported string
		arg         int64
		selector    int
		unknown     bool
	}{
		{"matchData", 1, -1, true},
		{"matchData", 2, 1, false},
		{"macros", 2, -1, true},
	} {
		first := argSel([]Action{act(ActionSigkill)}, af(0, OpEqual, "1"))
		first.Unsupported = []string{tc.unsupported}

		p := policyOf("p", kprobe("fn", []Arg{arg(0, "int")}, first, argSel(nil, af(0, OpGreaterThan, "0"))))

		v := evaluate(t, p, kev("fn", vInt(tc.arg)))
		if v.Selector != tc.selector || (len(v.Unknown) > 0) != tc.unknown || v.Posted == tc.unknown || v.Killed {
			t.Errorf("%s, arg %d: selector %d unknown %q posted %v killed %v", tc.unsupported, tc.arg, v.Selector, v.Unknown, v.Posted, v.Killed)
		}
	}
}

// Every filter of a failing selector is evaluated and traced.
func TestAllFiltersTraced(t *testing.T) {
	p := policyOf("p", kprobe("fn", []Arg{arg(0, "int"), arg(1, "int")}, &Selector{
		MatchBinaries: []BinaryFilter{{Operator: OpIn, Values: []string{"/bin/x"}}},
		MatchArgs:     []ArgFilter{af(0, OpEqual, "1"), af(1, OpEqual, "2")},
	}))

	v := evaluate(t, p, kev("fn", vInt(9), vInt(2)))

	f := v.Selectors[0].Filters
	if len(f) != 3 || f[0].Matched || f[1].Matched || !f[2].Matched || f[2].Value != 0 {
		t.Errorf("%+v", f)
	}

	if f[0].Field != "matchBinaries" || f[1].Arg != "arg 0 (int)" || f[1].Observed != "9" {
		t.Errorf("%+v", f)
	}
}

func TestMissingArgument(t *testing.T) {
	p := policyOf("p", kprobe("fn", []Arg{arg(0, "int"), arg(1, "nop"), arg(2, "int")},
		argSel(nil, af(2, OpEqual, "3"))))

	if v := evaluate(t, p, kev("fn", vInt(1), vInt(3))); v.Selector != 0 {
		t.Error("a nop argument is absent from the export")
	}

	if v := evaluate(t, p, kev("fn")); v.Selector == 0 {
		t.Error("an argument that was not captured fails its filters")
	}
}

// G21: a return probe needs entry and return; return filters and actions.
func TestG21ReturnProbes(t *testing.T) {
	h := kprobe("security_file_permission", []Arg{arg(0, "file")}, &Selector{
		MatchArgs:       []ArgFilter{af(0, OpEqual, "/etc/passwd")},
		MatchReturnArgs: []ArgFilter{af(0, OpLessThan, "0")},
		MatchActions:    []Action{act(ActionPost)},
		MatchReturnActions: []Action{
			act(ActionSigkill),
		},
	})
	h.Return = true
	h.ReturnArg = &Arg{Index: 0, Type: "int"}
	p := policyOf("p", h)

	ret := func(path string, r *Value) *Event {
		ev := kev("security_file_permission", vPath(path))
		ev.Return = r

		return ev
	}

	neg, pos := vInt(-13), vInt(0)

	v := evaluate(t, p, ret("/etc/passwd", &neg))
	if !v.Posted || !v.Killed || v.ReturnAction != ActionSigkill || v.Action != ActionPost {
		t.Errorf("failed call: %+v\n%s", v, explainString(v))
	}

	v = evaluate(t, p, ret("/etc/passwd", &pos))
	if v.Posted || v.Killed {
		t.Errorf("return filter fails: %+v", v)
	}

	if v = evaluate(t, p, ret("/etc/passwd", nil)); v.Posted {
		t.Error("an entry without its return emits nothing")
	}

	if v = evaluate(t, p, ret("/etc/shadow", &neg)); v.Posted || v.Killed {
		t.Error("entry filters fail")
	}

	// Override on the return side is ignored.
	h.Selectors[0].MatchReturnActions = []Action{{Name: ActionOverride, ArgError: -1}}

	v = evaluate(t, policyOf("p", h), ret("/etc/passwd", &neg))
	if v.Override || !hasNote(v, "return probe is ignored") {
		t.Errorf("return override: %+v", v)
	}
}

func TestReturnFilterCompileErrors(t *testing.T) {
	h := kprobe("fn", nil, &Selector{MatchReturnArgs: []ArgFilter{af(0, OpEqual, "1")}})
	if _, err := NewEvaluator(policyOf("p", h)); err == nil {
		t.Error("matchReturnArgs without return: true must fail")
	}

	h = kprobe("fn", nil, &Selector{MatchReturnArgs: []ArgFilter{af(3, OpEqual, "1")}})
	h.Return, h.ReturnArg = true, &Arg{Index: 0, Type: "int"}

	if _, err := NewEvaluator(policyOf("p", h)); err == nil {
		t.Error("a wrong return index must fail")
	}
}

func TestUnknownTypeAlwaysMatches(t *testing.T) {
	v := oneArg(t, "bpf_prog", af(0, OpEqual, "x"), Value{Kind: ValueOther})
	if v.Selector != 0 {
		t.Error("types Tetragon does not compare match")
	}
}
