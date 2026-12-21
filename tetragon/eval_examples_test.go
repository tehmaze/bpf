package tetragon

import (
	"strings"
	"testing"
)

// The policies below are written in Go but follow Tetragon's example
// policies of the same name (testdata/tetragon/v1.8.0).

// fileMonitoringFiltered follows filename_monitoring_filtered.yaml.
func fileMonitoringFiltered() *Policy {
	ret := func(h *Hook) *Hook {
		h.Return = true
		h.ReturnArg = &Arg{Index: 0, Type: "int"}

		return h
	}

	return policyOf("file-monitoring-filtered",
		ret(kprobe("security_file_permission",
			[]Arg{arg(0, "file"), arg(1, "int")},
			argSel(nil, af(0, OpEqual, "/etc/passwd"), af(1, OpEqual, "2")))),
		ret(kprobe("security_mmap_file",
			[]Arg{arg(0, "file"), arg(1, "uint32"), arg(2, "nop")},
			argSel(nil, af(0, OpEqual, "/etc/passwd"), af(1, OpMask, "2")))),
		ret(kprobe("security_path_truncate",
			[]Arg{arg(0, "path")},
			argSel(nil, af(0, OpEqual, "/etc/passwd")))),
	)
}

func withReturn(ev *Event, r int64) *Event {
	v := vInt(r)
	ev.Return = &v

	return ev
}

func TestExampleFilenameMonitoringFiltered(t *testing.T) {
	p := fileMonitoringFiltered()

	tests := []struct {
		name string
		ev   *Event
		want bool
	}{
		{"write passwd", withReturn(kev("security_file_permission", vPath("/etc/passwd"), vInt(2)), 0), true},
		{"read passwd", withReturn(kev("security_file_permission", vPath("/etc/passwd"), vInt(4)), 0), false},
		{"write other", withReturn(kev("security_file_permission", vPath("/etc/hosts"), vInt(2)), 0), false},
		{"mmap rw passwd", withReturn(kev("security_mmap_file", vPath("/etc/passwd"), vUint(3)), 0), true},
		{"mmap ro passwd", withReturn(kev("security_mmap_file", vPath("/etc/passwd"), vUint(1)), 0), false},
		{"truncate passwd", withReturn(kev("security_path_truncate", vPath("/etc/passwd")), -1), true},
		{"truncate other", withReturn(kev("security_path_truncate", vPath("/tmp/x")), 0), false},
		{"unhooked", kev("security_file_open", vPath("/etc/passwd")), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if v := evaluate(t, p, tt.ev); v.Posted != tt.want {
				t.Errorf("posted = %v, want %v\n%s", v.Posted, tt.want, explainString(v))
			}
		})
	}
}

// sysWrite follows write.yaml.
func sysWrite() *Policy {
	h := kprobe("sys_write",
		[]Arg{arg(0, "int"), {Index: 1, Type: "char_buf", SizeArgIndex: 3}, arg(2, "size_t")},
		&Selector{
			MatchPIDs: []PIDFilter{{Operator: OpNotIn, Values: []uint32{1}, FollowForks: true, IsNamespacePID: true}},
			MatchArgs: []ArgFilter{af(0, OpEqual, "1")},
		})
	h.Syscall = true

	return policyOf("sys-write", h)
}

func TestExampleSysWrite(t *testing.T) {
	p := sysWrite()

	mk := func(fn string, fd int64, nspid uint32, parentNS uint32) *Event {
		ev := kev(fn, vInt(fd), vBytes("hello"), vUint(5))
		ev.Process.NSPID = nspid
		ev.Parent = &Process{NSPID: parentNS}

		return ev
	}

	kthread := mk("__x64_sys_write", 1, 20, 19)
	kthread.Process.Binary = ""

	// With followForks, PID 1 is an ancestor of every user process, so
	// NotIn [1] never matches one: the real agent posts nothing for
	// write.yaml (testdata/oracle/v1.8.0/write).
	tests := []struct {
		name string
		ev   *Event
		want bool
	}{
		{"x64 stdout", mk("__x64_sys_write", 1, 20, 19), false},
		{"arm64 stdout", mk("__arm64_sys_write", 1, 20, 19), false},
		{"kernel thread", kthread, true},
		{"stderr", mk("__x64_sys_write", 2, 20, 19), false},
		{"pid 1 in namespace", mk("__x64_sys_write", 1, 1, 0), false},
		{"child of pid 1", mk("__x64_sys_write", 1, 20, 1), false},
		{"unknown nspid is rejected on the follow path", mk("__x64_sys_write", 1, 0, 5), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if v := evaluate(t, p, tt.ev); v.Posted != tt.want {
				t.Errorf("posted = %v, want %v\n%s", v.Posted, tt.want, explainString(v))
			}
		})
	}
}

// tcpConnectWithSelectors follows tcp-connect-with-selectors.yaml.
func tcpConnectWithSelectors() *Policy {
	sel := func() *Selector {
		return argSel(nil, af(0, OpDAddr, "127.0.0.1/8", "192.168.0.0/16"))
	}

	return policyOf("connect",
		kprobe("tcp_connect", []Arg{arg(0, "sock")}, sel()),
		kprobe("tcp_close", []Arg{arg(0, "sock")}, sel()),
		kprobe("tcp_sendmsg", []Arg{arg(0, "sock"), arg(2, "int")}, sel()),
	)
}

func TestExampleTCPConnectWithSelectors(t *testing.T) {
	p := tcpConnectWithSelectors()
	local := Sock{Family: "AF_INET", Saddr: "10.0.0.2", Daddr: "192.168.4.4", Dport: 80}
	remote := Sock{Family: "AF_INET", Saddr: "10.0.0.2", Daddr: "93.184.216.34", Dport: 443}

	for _, fn := range []string{"tcp_connect", "tcp_close"} {
		if v := evaluate(t, p, kev(fn, vSock(local))); !v.Posted || v.Selector != 0 {
			t.Errorf("%s to a private address must post", fn)
		}

		if v := evaluate(t, p, kev(fn, vSock(remote))); v.Posted {
			t.Errorf("%s to a public address must not post", fn)
		}
	}

	if v := evaluate(t, p, kev("tcp_sendmsg", vSock(local), vInt(100))); !v.Posted {
		t.Error("tcp_sendmsg to a private address must post")
	}
}

// hardlinkOverride follows hardlink-override.yaml: block links to files
// outside the user's control and kill the offender of a second selector.
func hardlinkOverride() *Policy {
	h := kprobe("security_path_link", []Arg{arg(0, "path"), arg(1, "path")},
		&Selector{
			MatchArgs: []ArgFilter{af(0, OpPrefix, "/etc/", "/boot/")},
			MatchActions: []Action{
				{Name: ActionOverride, Written: "Override", ArgError: -1},
			},
		},
		&Selector{
			MatchArgs:    []ArgFilter{af(1, OpPostfix, ".ko")},
			MatchActions: []Action{act(ActionSigkill)},
		},
	)

	return policyOf("hardlink-override", h)
}

func TestExampleEnforcement(t *testing.T) {
	p := hardlinkOverride()

	v := evaluate(t, p, kev("security_path_link", vPath("/etc/shadow"), vPath("/tmp/x")))
	if v.Selector != 0 || !v.Override || v.Errno != -1 || v.Killed || v.Action != ActionOverride || !v.Posted {
		t.Errorf("override: %+v", v)
	}

	v = evaluate(t, p, kev("security_path_link", vPath("/home/u/a"), vPath("/tmp/evil.ko")))
	if v.Selector != 1 || !v.Killed || v.Override || v.Action != ActionSigkill {
		t.Errorf("kill: %+v", v)
	}

	// The first selector decides when both would match.
	v = evaluate(t, p, kev("security_path_link", vPath("/etc/x"), vPath("/tmp/evil.ko")))
	if v.Selector != 0 || v.Killed {
		t.Errorf("first match wins: %+v", v)
	}

	v = evaluate(t, p, kev("security_path_link", vPath("/home/u/a"), vPath("/tmp/b")))
	if v.Posted || v.Killed || v.Override {
		t.Errorf("nothing matches: %+v", v)
	}
}

func TestExplainExamples(t *testing.T) {
	cases := map[string]*Verdict{}

	e1, _ := NewEvaluator(hardlinkOverride())
	cases["hardlink_override"], _ = e1.Evaluate(kev("security_path_link", vPath("/home/u/a"), vPath("/tmp/evil.ko")))

	e2, _ := NewEvaluator(fileMonitoringFiltered())
	cases["file_monitoring_return"], _ = e2.Evaluate(withReturn(kev("security_file_permission", vPath("/etc/passwd"), vInt(2)), -13))

	e3, _ := NewEvaluator(tcpConnectWithSelectors())
	cases["tcp_connect_miss"], _ = e3.Evaluate(kev("tcp_connect", vSock(Sock{Family: "AF_INET", Daddr: "8.8.8.8"})))
	cases["no_hook"], _ = e3.Evaluate(kev("nothing"))

	p := policyOf("monitor", kprobe("fn", []Arg{arg(0, "string")},
		&Selector{Unsupported: []string{"matchCEL"}},
		&Selector{
			MatchBinaries: []BinaryFilter{{Operator: OpIn, Values: []string{"/usr/bin/cat"}}},
			MatchArgs:     []ArgFilter{af(0, OpPrefix, "/etc", "/boot")},
			MatchActions:  []Action{act(ActionSigkill)},
		}))
	p.Spec.Options = []Option{{Name: "policy-mode", Value: "monitor"}}
	p.Spec.KProbes[0].Pos = Pos{File: "policy.yaml", Line: 8, Column: 5}

	e4, _ := NewEvaluator(p)
	cases["monitor_unsupported"], _ = e4.Evaluate(kev("fn", vStr("/etc/passwd")))

	p.Spec.KProbes[0].Selectors[0] = &Selector{MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{1}}}}

	e5, _ := NewEvaluator(p)
	cases["monitor"], _ = e5.Evaluate(kev("fn", vStr("/etc/passwd")))

	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			var sb strings.Builder
			if err := v.Explain(&sb); err != nil {
				t.Fatal(err)
			}

			golden(t, name, sb.String())
		})
	}
}

func BenchmarkEvaluate(b *testing.B) {
	e, err := NewEvaluator(hardlinkOverride())
	if err != nil {
		b.Fatal(err)
	}

	ev := kev("security_path_link", vPath("/home/u/a"), vPath("/tmp/evil.ko"))

	b.ReportAllocs()

	for b.Loop() {
		if _, err := e.Evaluate(ev); err != nil {
			b.Fatal(err)
		}
	}
}
