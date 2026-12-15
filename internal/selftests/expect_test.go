package selftests

import (
	"math"
	"slices"
	"strings"
	"testing"
)

func mustParse(t *testing.T, tags ...string) *Expect {
	t.Helper()
	e, err := ParseExpect(tags)
	if err != nil {
		t.Fatalf("ParseExpect(%q): %v", tags, err)
	}
	return e
}

func TestParseExpectDefaults(t *testing.T) {
	t.Run("no tags run privileged and expect success", func(t *testing.T) {
		e := mustParse(t)
		if !e.RunPriv || e.RunUnpriv {
			t.Errorf("modes priv=%v unpriv=%v, want only priv", e.RunPriv, e.RunUnpriv)
		}
		if e.Priv.Failure || e.Unpriv.Failure {
			t.Error("a program without __success or __failure must expect success")
		}
		if e.Priv.HasRetval || e.Priv.WillExecute() {
			t.Error("a program without __retval is not run")
		}
		if !e.RunsOn("ARM64") || e.Load != LoadAny {
			t.Error("no __arch or load tags means every architecture and JIT setting")
		}
	})
	t.Run("tags outside the comment family are ignored", func(t *testing.T) {
		e := mustParse(t, "kernel_version", "other:thing")
		if len(e.Unrecognised) != 0 {
			t.Errorf("Unrecognised = %q", e.Unrecognised)
		}
	})
	t.Run("an unknown comment tag is listed", func(t *testing.T) {
		e := mustParse(t, "comment:something_new=1")
		if !slices.Equal(e.Unrecognised, []string{"comment:something_new=1"}) {
			t.Errorf("Unrecognised = %q", e.Unrecognised)
		}
	})
}

func TestParseExpectModes(t *testing.T) {
	tests := []struct {
		name               string
		tags               []string
		priv, unpriv       bool
		privFail, unprivFl bool
	}{
		{"failure", []string{"comment:test_expect_failure"}, true, false, true, true},
		{"success", []string{"comment:test_expect_success"}, true, false, false, false},
		{"unpriv only", []string{"comment:test_expect_success_unpriv"}, false, true, false, false},
		{"both, differing", []string{"comment:test_expect_success", "comment:test_expect_failure_unpriv"}, true, true, false, true},
		{"unpriv message selects unpriv", []string{"comment:test_expect_failure", "comment:test_expect_msg_unpriv=0=x"}, true, true, true, true},
		{"unpriv retval selects unpriv", []string{"comment:test_retval_unpriv=3"}, false, true, false, false},
		{"caps select unpriv", []string{"comment:test_caps_unpriv=39"}, false, true, false, false},
		{"a message alone selects priv", []string{"comment:test_expect_msg=0=x"}, true, false, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := mustParse(t, tc.tags...)
			if e.RunPriv != tc.priv || e.RunUnpriv != tc.unpriv {
				t.Errorf("modes priv=%v unpriv=%v, want %v %v", e.RunPriv, e.RunUnpriv, tc.priv, tc.unpriv)
			}
			if e.Priv.Failure != tc.privFail || e.Unpriv.Failure != tc.unprivFl {
				t.Errorf("failure priv=%v unpriv=%v, want %v %v", e.Priv.Failure, e.Unpriv.Failure, tc.privFail, tc.unprivFl)
			}
		})
	}
}

func TestParseExpectInheritance(t *testing.T) {
	e := mustParse(t,
		"comment:test_expect_failure",
		"comment:test_expect_msg=0=first",
		"comment:test_expect_not_msg=1=never",
		"comment:test_retval=7",
	)
	if len(e.Unpriv.Msgs) != 2 || e.Unpriv.Msgs[0].Raw != "first" || !e.Unpriv.Msgs[1].Negative {
		t.Errorf("unprivileged messages are not inherited: %+v", e.Unpriv.Msgs)
	}
	if !e.Unpriv.HasRetval || e.Unpriv.Retval != 7 {
		t.Errorf("unprivileged retval = %v/%d, want inherited 7", e.Unpriv.HasRetval, e.Unpriv.Retval)
	}

	e = mustParse(t,
		"comment:test_expect_success",
		"comment:test_expect_msg=0=priv text",
		"comment:test_expect_msg_unpriv=1=unpriv text",
		"comment:test_retval=1",
		"comment:test_retval_unpriv=2",
	)
	if len(e.Unpriv.Msgs) != 1 || e.Unpriv.Msgs[0].Raw != "unpriv text" {
		t.Errorf("own unprivileged messages must win: %+v", e.Unpriv.Msgs)
	}
	if e.Unpriv.Retval != 2 || e.Priv.Retval != 1 {
		t.Errorf("retvals priv=%d unpriv=%d, want 1 and 2", e.Priv.Retval, e.Unpriv.Retval)
	}
}

func TestParseExpectMessages(t *testing.T) {
	e := mustParse(t,
		"comment:test_expect_msg=0=R0 !read_ok",
		"comment:test_expect_msg=1=value=with=equals",
		"comment:test_expect_msg=2=foo{{[0-9]+}}",
	)
	var raws []string
	for _, m := range e.Priv.Msgs {
		raws = append(raws, m.Raw)
	}
	want := []string{"R0 !read_ok", "value=with=equals", "foo{{[0-9]+}}"}
	if !slices.Equal(raws, want) {
		t.Fatalf("messages %q, want %q", raws, want)
	}
	if e.Priv.Msgs[0].IsRegex() || !e.Priv.Msgs[2].IsRegex() {
		t.Error("only the pattern with {{...}} is a regular expression")
	}

	// test_loader needs the counter; a tag without a second "=" is not a message.
	e = mustParse(t, "comment:test_expect_msg=no counter here")
	if len(e.Priv.Msgs) != 0 {
		t.Errorf("a message tag without a counter was accepted: %+v", e.Priv.Msgs)
	}
	if len(e.Unrecognised) != 1 {
		t.Errorf("Unrecognised = %q, want the tag", e.Unrecognised)
	}
}

func TestParseExpectRetval(t *testing.T) {
	tests := []struct {
		val  string
		want int32
		bad  bool
	}{
		{"42", 42, false},
		{"-1", -1, false},
		{"0x10", 16, false},
		{"0xffffffff", -1, false}, // truncated to int, as test_loader does
		{"_INT_MIN", math.MinInt32, false},
		{"0xbadcafe", PointerValue, false}, // POINTER_VALUE after macro expansion
		{"64", TestDataLen, false},         // TEST_DATA_LEN
		{"(1 << 3)", 0, true},
		{"", 0, true},
		{"abc", 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.val, func(t *testing.T) {
			e, err := ParseExpect([]string{"comment:test_retval=" + tc.val})
			if tc.bad {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !e.Priv.HasRetval || e.Priv.Retval != tc.want {
				t.Errorf("retval = %v/%d, want %d", e.Priv.HasRetval, e.Priv.Retval, tc.want)
			}
		})
	}
}

func TestParseExpectFlagsArchLoad(t *testing.T) {
	e := mustParse(t,
		"comment:test_prog_flags=BPF_F_TEST_STATE_FREQ",
		"comment:test_prog_flags=BPF_F_SLEEPABLE",
		"comment:test_prog_flags=!BPF_F_SLEEPABLE",
		"comment:test_prog_flags=0x100",
		"comment:test_log_level=2",
		"comment:test_btf_path=/some/btf",
		"comment:test_caps_unpriv=12|39",
		"comment:load_mode=jited",
		"comment:test_description=a test",
		"comment:test_arch=ARM64",
		"comment:test_arch=X86_64",
	)
	if e.Flags != FlagTestStateFreq|0x100 || e.ClearFlags != FlagSleepable {
		t.Errorf("flags %#x clear %#x", e.Flags, e.ClearFlags)
	}
	if e.LogLevel != 2 || e.BTFPath != "/some/btf" || e.Description != "a test" || e.Load != LoadJITed {
		t.Errorf("scalars wrong: %+v", e)
	}
	if e.Unpriv.Caps != 1<<12|1<<39 {
		t.Errorf("caps = %#x", e.Unpriv.Caps)
	}
	if !e.RunsOn("X86_64") || !e.RunsOn("ARM64") || e.RunsOn("RISCV64") {
		t.Errorf("RunsOn wrong for %v", e.Arch)
	}
	if got := e.Name("prog", true); got != "a test @unpriv" {
		t.Errorf("Name = %q", got)
	}
	if got := mustParse(t).Name("prog", false); got != "prog" {
		t.Errorf("Name without description = %q", got)
	}
}

func TestParseExpectErrors(t *testing.T) {
	for _, tag := range []string{
		"comment:test_arch=MIPS",
		"comment:load_mode=sometimes",
		"comment:test_log_level=high",
		"comment:test_caps_unpriv=CAP_BPF",
		"comment:test_caps_unpriv=0",
		"comment:test_expect_msg=0=broken{{[}}",
		"comment:test_expect_msg=0=open {{ never closed",
		"comment:test_jited=0=before any arch",
	} {
		if _, err := ParseExpect([]string{tag}); err == nil {
			t.Errorf("ParseExpect(%q) succeeded, want an error", tag)
		}
	}
}

func TestParseExpectJited(t *testing.T) {
	jit := "comment:test_jited=0=endbr64"
	e := mustParse(t, "comment:test_arch=X86_64", jit)
	if len(e.Priv.Jited) != 1 {
		t.Errorf("host-arch __jited not recorded: %+v", e.Priv.Jited)
	}
	e = mustParse(t, "comment:test_arch=ARM64", jit)
	if len(e.Priv.Jited) != 0 {
		t.Errorf("__jited for another arch recorded: %+v", e.Priv.Jited)
	}
	if e.RunsOn(HostArch) {
		t.Error("a program with only an ARM64 tag must not run on x86_64")
	}
}

func TestParseExpectXlatedNextLine(t *testing.T) {
	e := mustParse(t,
		"comment:test_expect_xlated=0=0: r0 = 1",
		"comment:test_expect_xlated=1=1: exit",
		"comment:test_expect_xlated=2=...",
		"comment:test_expect_xlated=3=5: r1 = 2",
	)
	if len(e.Priv.Xlated) != 3 {
		t.Fatalf("got %d xlated patterns, want 3 (\"...\" is not one)", len(e.Priv.Xlated))
	}
	got := []bool{e.Priv.Xlated[0].OnNextLine, e.Priv.Xlated[1].OnNextLine, e.Priv.Xlated[2].OnNextLine}
	if !slices.Equal(got, []bool{true, true, false}) {
		t.Errorf("OnNextLine = %v, want [true true false]", got)
	}
	if !e.RunPriv {
		t.Error("an __xlated tag selects privileged mode")
	}
}

func TestParseExpectAuxiliary(t *testing.T) {
	e := mustParse(t, "comment:test_auxiliary")
	if !e.Auxiliary || !e.RunPriv {
		t.Errorf("auxiliary = %v priv = %v", e.Auxiliary, e.RunPriv)
	}
}

func TestMatchLog(t *testing.T) {
	log := strings.Join([]string{
		"0: (b7) r0 = 1",
		"1: (bf) r6 = r1",
		"2: R0 invalid mem access 'scalar'",
		"3: (95) exit",
	}, "\n") + "\n"
	mk := func(raw string, neg, next bool) Msg {
		m, err := compileMsg(raw, neg, next)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	tests := []struct {
		name string
		msgs []Msg
		ok   bool
	}{
		{"substring", []Msg{mk("invalid mem access", false, false)}, true},
		{"missing", []Msg{mk("misaligned", false, false)}, false},
		{"in order", []Msg{mk("r0 = 1", false, false), mk("exit", false, false)}, true},
		{"out of order", []Msg{mk("exit", false, false), mk("r0 = 1", false, false)}, false},
		{"regex", []Msg{mk("{{[0-9]+}}: R0 invalid mem access '{{scalar|ptr}}'", false, false)}, true},
		{"regex miss", []Msg{mk("R{{[5-9]}} invalid", false, false)}, false},
		{"regex part is not escaped, rest is literal", []Msg{mk("(b7) r0 = {{[0-9]}}", false, false)}, true},
		{"negative absent", []Msg{mk("misaligned", true, false)}, true},
		{"negative present", []Msg{mk("exit", true, false)}, false},
		{"negative before the positive that follows it", []Msg{mk("exit", true, false), mk("r0 = 1", false, false)}, true},
		{"negative inside its span", []Msg{mk("r0 = 1", false, false), mk("r6 = r1", true, false), mk("exit", false, false)}, false},
		{"negative outside its span", []Msg{mk("r0 = 1", false, false), mk("exit", true, false), mk("r6 = r1", false, false)}, true},
		{"next line", []Msg{mk("r0 = 1", false, true), mk("r6 = r1", false, true)}, true},
		{"not the next line", []Msg{mk("r0 = 1", false, true), mk("exit", false, true)}, false},
		{"no constraint on a skipped line", []Msg{mk("r0 = 1", false, true), mk("exit", false, false)}, true},
		{"no patterns", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := MatchLog(tc.msgs, log)
			if (err == nil) != tc.ok {
				t.Errorf("MatchLog = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestSectionType(t *testing.T) {
	tests := []struct {
		section string
		typ     ProgType
		attach  AttachType
	}{
		{"socket", ProgSocketFilter, AttachNone},
		{"tc", ProgSchedCLS, AttachNone},
		{"classifier", ProgSchedCLS, AttachNone},
		{"tc/ingress", ProgSchedCLS, AttachTCXIngress},
		{"action", ProgSchedACT, AttachNone},
		{"xdp", ProgXDP, AttachXDP},
		{"xdp.frags", ProgXDP, AttachXDP},
		{"xdp/devmap", ProgXDP, AttachXDPDevmap},
		{"cgroup/skb", ProgCgroupSKB, AttachNone},
		{"cgroup_skb/egress", ProgCgroupSKB, AttachCgroupInetEgress},
		{"cgroup/connect4", ProgCgroupSockAddr, AttachCgroupInet4Connect},
		{"cgroup/getsockopt", ProgCgroupSockopt, AttachCgroupGetsockopt},
		{"cgroup/sysctl", ProgCgroupSysctl, AttachCgroupSysctl},
		{"cgroup/dev", ProgCgroupDevice, AttachCgroupDevice},
		{"tracepoint/syscalls/sys_enter_read", ProgTracepoint, AttachNone},
		{"tp/sched/sched_switch", ProgTracepoint, AttachNone},
		{"raw_tp/sys_enter", ProgRawTracepoint, AttachNone},
		{"raw_tracepoint.w/x", ProgRawTracepointW, AttachNone},
		{"tp_btf/sys_enter", ProgTracing, AttachTraceRawTP},
		{"lsm/file_open", ProgLSM, AttachLSMMac},
		{"lsm.s/socket_connect", ProgLSM, AttachLSMMac},
		{"lsm_cgroup/x", ProgLSM, AttachLSMCgroup},
		{"syscall", ProgSyscall, AttachNone},
		{"sk_msg", ProgSKMsg, AttachSKMsgVerdict},
		{"sk_skb/stream_verdict", ProgSKSKB, AttachSKSKBStreamVerdict},
		{"netfilter", ProgNetfilter, AttachNetfilter},
		{"perf_event", ProgPerfEvent, AttachNone},
		{"lwt_xmit", ProgLWTXmit, AttachNone},
		{"iter/task", ProgTracing, AttachTraceIter},
		{"struct_ops/test_1", ProgStructOps, AttachNone},
		{"fentry/bpf_fentry_test1", ProgTracing, AttachTraceFentry},
		{"fexit/x", ProgTracing, AttachTraceFexit},
		{"fmod_ret/x", ProgTracing, AttachModifyReturn},
		{"flow_dissector", ProgFlowDissector, AttachFlowDissector},
		{"sockops", ProgSockOps, AttachCgroupSockOps},
		{"kprobe/do_sys_open", ProgKprobe, AttachNone},
		{"?raw_tp", ProgRawTracepoint, AttachNone},
		{"nonsense", ProgUnknown, AttachNone},
		{"socketfoo", ProgUnknown, AttachNone},
	}
	for _, tc := range tests {
		typ, attach := SectionType(tc.section)
		if typ != tc.typ || attach != tc.attach {
			t.Errorf("SectionType(%q) = %s, %q; want %s, %q", tc.section, typ, attach, tc.typ, tc.attach)
		}
	}
}

func TestParseExpectCurrentForm(t *testing.T) {
	t.Run("the counter prefix orders the tags", func(t *testing.T) {
		// BTF order is not source order; the prefix is.
		e := mustParse(t,
			"comment:2:test_expect_msg=second",
			"comment:10:test_expect_msg=tenth",
			"comment:1:test_expect_msg=first",
			"comment:3:test_expect_not_msg=never",
		)
		var raws []string
		for _, m := range e.Priv.Msgs {
			raws = append(raws, m.Raw)
		}
		if want := []string{"first", "second", "never", "tenth"}; !slices.Equal(raws, want) {
			t.Errorf("messages %q, want %q (numeric, not lexical, order)", raws, want)
		}
		if !e.Priv.Msgs[2].Negative {
			t.Error("__not_msg lost its sign")
		}
	})
	t.Run("results, retval, flags and description", func(t *testing.T) {
		e := mustParse(t,
			"comment:0:test_description=desc: with a colon",
			"comment:1:test_expect_failure",
			"comment:2:test_expect_msg=R0 max value is outside",
			"comment:3:test_expect_failure_unpriv",
			"comment:4:test_prog_flags=BPF_F_ANY_ALIGNMENT",
			"comment:5:test_retval=0xbadcafe",
			"comment:6:test_log_level=2",
		)
		if e.Description != "desc: with a colon" || !e.Priv.Failure || !e.Unpriv.Failure || !e.RunPriv || !e.RunUnpriv {
			t.Errorf("parsed %+v", e)
		}
		if len(e.Priv.Msgs) != 1 || e.Priv.Msgs[0].Raw != "R0 max value is outside" {
			t.Errorf("messages %+v", e.Priv.Msgs)
		}
		if e.Flags != FlagAnyAlignment || e.Priv.Retval != PointerValue || e.LogLevel != 2 {
			t.Errorf("flags %#x retval %#x log level %d", e.Flags, e.Priv.Retval, e.LogLevel)
		}
	})
	t.Run("a message may contain equals signs and colons", func(t *testing.T) {
		e := mustParse(t, "comment:1:test_expect_msg=r1=2: a=b")
		if len(e.Priv.Msgs) != 1 || e.Priv.Msgs[0].Raw != "r1=2: a=b" {
			t.Errorf("messages %+v", e.Priv.Msgs)
		}
	})
	t.Run("regex, xlated and jited", func(t *testing.T) {
		e := mustParse(t,
			"comment:1:test_expect_msg=foo{{[0-9]+}}",
			"comment:2:test_expect_xlated=0: r0 = 1",
			"comment:3:test_expect_xlated=...",
			"comment:4:test_expect_xlated=3: exit",
			"comment:5:test_arch=X86_64",
			"comment:6:test_jited=endbr64",
			"comment:7:test_jited_unpriv=nop",
		)
		if !e.Priv.Msgs[0].IsRegex() {
			t.Error("regex lost")
		}
		if len(e.Priv.Xlated) != 2 || e.Priv.Xlated[1].OnNextLine {
			t.Errorf("xlated %+v", e.Priv.Xlated)
		}
		if len(e.Priv.Jited) != 1 || len(e.Unpriv.Jited) != 1 || e.Unpriv.Jited[0].Raw != "nop" || !e.RunUnpriv {
			t.Errorf("jited priv %+v unpriv %+v", e.Priv.Jited, e.Unpriv.Jited)
		}
	})
	t.Run("new tags", func(t *testing.T) {
		e := mustParse(t,
			"comment:1:test_arch=LOONGARCH",
			"comment:2:test_btf_func_path=/f",
			"comment:3:test_linear_size=0",
			"comment:4:load_mode=no_jited",
			"comment:5:test_caps_unpriv=39",
			"comment:6:test_auxiliary_unpriv",
		)
		if !slices.Equal(e.Arch, []string{"LOONGARCH"}) || e.BTFFuncPath != "/f" || !e.HasLinearSize || e.LinearSize != 0 || e.Load != LoadNoJITed {
			t.Errorf("parsed %+v", e)
		}
		if e.Unpriv.Caps != 1<<39 || !e.Auxiliary || e.RunPriv {
			t.Errorf("caps %#x auxiliary %v priv %v", e.Unpriv.Caps, e.Auxiliary, e.RunPriv)
		}
	})
	t.Run("an unknown tag is listed without its counter", func(t *testing.T) {
		e := mustParse(t, "comment:1:test_something_new=1")
		if !slices.Equal(e.Unrecognised, []string{"comment:test_something_new=1"}) {
			t.Errorf("Unrecognised = %q", e.Unrecognised)
		}
	})
	t.Run("errors keep the original tag", func(t *testing.T) {
		_, err := ParseExpect([]string{"comment:4:test_retval=oops"})
		if err == nil || !strings.Contains(err.Error(), "comment:4:test_retval=oops") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("both forms in one list", func(t *testing.T) {
		e := mustParse(t, "comment:test_expect_failure", "comment:5:test_retval=3")
		if !e.Priv.Failure || e.Priv.Retval != 3 {
			t.Errorf("parsed %+v", e.Priv)
		}
	})
}
