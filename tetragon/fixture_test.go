package tetragon

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func readFixtureFile(t *testing.T, name string) *EventSet {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}

	set, err := ReadFixtures(data, name)
	if err != nil {
		t.Fatalf("ReadFixtures(%s): %v", name, err)
	}

	return set
}

func TestReadFixturesShadow(t *testing.T) {
	set := readFixtureFile(t, "shadow.yaml")
	if len(set.Events) != 3 {
		t.Fatalf("got %d events", len(set.Events))
	}

	if set.Processes["YmFzaA=="] == nil || set.Processes["c3NoZA=="].Binary != "/usr/sbin/sshd" {
		t.Errorf("processes = %v", set.Processes)
	}

	ev := set.Events[0]
	if ev.Name != "cat reads shadow" || ev.Kind != EventKprobe || ev.Function != "security_file_permission" {
		t.Errorf("event = %+v", ev)
	}

	p := ev.Process
	if p.Binary != "/usr/bin/cat" || p.PID != 42 || p.TID != 42 || p.NSPID != 7 || p.Arguments != "/etc/shadow" ||
		p.Cwd != "/root" || p.Pod != "toolbox" || p.PodNamespace != "ops" || !p.CapsKnown {
		t.Errorf("process = %+v", p)
	}

	if !reflect.DeepEqual(p.Caps, Capabilities{
		Permitted: []string{"CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"},
		Effective: []string{"CAP_SYS_ADMIN"},
	}) {
		t.Errorf("caps = %+v", p.Caps)
	}

	wantNS := map[string]Namespace{"mnt": {IsHost: true}, "pid": {Inum: 4026531836}, "net": {Inum: 4026532100}}
	if !reflect.DeepEqual(p.Namespaces, wantNS) {
		t.Errorf("ns = %v", p.Namespaces)
	}

	if ev.Parent == nil || ev.Parent.Binary != "/bin/bash" || ev.Parent.ParentExecID != "c3NoZA==" ||
		!reflect.DeepEqual(ev.Ancestors, []string{"/bin/bash", "/usr/sbin/sshd"}) {
		t.Errorf("parent = %+v ancestors = %v", ev.Parent, ev.Ancestors)
	}

	if a := ev.Args[0]; a.Kind != ValuePath || a.Str != "/etc/shadow" || a.Permission != "-rw-r-----" {
		t.Errorf("arg 0 = %+v", a)
	}

	if a := ev.Args[1]; a.Kind != ValueInt || a.Int != 4 {
		t.Errorf("arg 1 = %+v", a)
	}

	if ev.Return == nil || ev.Return.Int != -1 {
		t.Errorf("return = %+v", ev.Return)
	}

	if want := time.Date(2024, 1, 2, 3, 4, 5, 500000000, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time = %v", ev.Time)
	}

	o := ev.Observed
	if o == nil || o.Selector == nil || *o.Selector != 1 || !reflect.DeepEqual(o.Actions, []ActionName{ActionSigkill}) ||
		o.Action != "Sigkill" || !o.Posted || o.PolicyName != "deny-shadow" ||
		!reflect.DeepEqual(o.Tags, []string{"credential-access"}) {
		t.Errorf("observed = %+v", o)
	}

	if ev.Pos != (Pos{File: "shadow.yaml", Line: 32, Column: 3}) {
		t.Errorf("pos = %v", ev.Pos)
	}
}

func TestReadFixturesExpectDefaults(t *testing.T) {
	set := readFixtureFile(t, "shadow.yaml")

	second := set.Events[1]
	if second.Process.Binary != "/usr/bin/less" || second.Process.PID != 42 || second.Process.Pod != "toolbox" {
		t.Errorf("use: process = %+v", second.Process)
	}

	// "use" copies the caps too.
	if !second.Process.CapsKnown {
		t.Error("use: lost the capabilities")
	}

	if o := second.Observed; o.Selector == nil || *o.Selector != -1 || o.Posted {
		t.Errorf("selector none: %+v", o)
	}

	if !reflect.DeepEqual(second.Ancestors, []string{"/bin/bash"}) {
		t.Errorf("default ancestors = %v", second.Ancestors)
	}

	third := set.Events[2]
	if third.Kind != EventTracepoint || third.Subsystem != "syscalls" || third.Event != "sys_enter_openat" {
		t.Errorf("tracepoint = %+v", third)
	}

	if o := third.Observed; o.Posted || o.Selector != nil || !reflect.DeepEqual(o.Actions, []ActionName{ActionNoPost}) {
		t.Errorf("NoPost: %+v", o)
	}

	want := []Value{
		{Kind: ValueInt, Type: "int", Int: -100},
		{Kind: ValueString, Type: "string", Str: "/tmp"},
		{Kind: ValueInt, Type: "long", Int: 16},
		{Kind: ValueUint, Type: "uint", Uint: 3},
		{Kind: ValueUint, Type: "size", Uint: 4096},
	}
	if !reflect.DeepEqual(third.Args, want) {
		t.Errorf("args = %+v", third.Args)
	}
}

func TestReadFixturesNetworkAndMultiDocument(t *testing.T) {
	set := readFixtureFile(t, "network.yaml")
	if len(set.Events) != 3 {
		t.Fatalf("got %d events", len(set.Events))
	}

	s := set.Events[0].Args[0]
	if s.Kind != ValueSock || s.Label != "sk" || !reflect.DeepEqual(s.Sock, &Sock{
		Family: "AF_INET", Type: "SOCK_STREAM", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT",
		Saddr: "10.244.0.17", Daddr: "104.18.26.120", Sport: 54312, Dport: 443,
	}) {
		t.Errorf("sock = %+v %+v", s, s.Sock)
	}

	bind := set.Events[1]
	if a := bind.Args[1]; a.Kind != ValueSock || a.Sock.Family != "AF_INET" || a.Sock.Daddr != "0.0.0.0" || a.Sock.Dport != 4444 {
		t.Errorf("sockaddr = %+v", a.Sock)
	}

	if bind.Return == nil || bind.Return.Int != 0 || bind.Observed != nil {
		t.Errorf("return = %+v observed = %+v", bind.Return, bind.Observed)
	}

	args := set.Events[2].Args
	if string(args[0].Bytes) != "hello" || string(args[1].Bytes) != "hello" || args[1].Kind != ValueBytes {
		t.Errorf("bytes = %q %q", args[0].Bytes, args[1].Bytes)
	}

	if c := args[2]; c.Kind != ValueCaps || !reflect.DeepEqual(c.Caps.Effective, []string{"CAP_NET_RAW"}) {
		t.Errorf("caps = %+v", c)
	}

	if c := args[3]; c.Kind != ValueInt || c.Int != 21 || c.Str != "CAP_SYS_ADMIN" {
		t.Errorf("capability = %+v", c)
	}

	if c := args[4]; c.Int != 12 || c.Str != "CAP_NET_ADMIN" {
		t.Errorf("capability number = %+v", c)
	}

	if o := args[5]; o.Kind != ValueOther || string(o.Raw) != `{"other":{"module":"kernel_module_hello","tainted":["OUT_OF_TREE"]}}` {
		t.Errorf("other = %s", o.Raw)
	}

	if k := args[6]; k.Kind != ValueSock || k.Sock.Protocol != "IPPROTO_UDP" || k.Sock.Dport != 53 || k.Type != "skb" {
		t.Errorf("skb = %+v", k)
	}

	if p := args[7]; p.Kind != ValuePath || p.Str != "/usr/bin/id" || p.Type != "path" {
		t.Errorf("path = %+v", p)
	}
}

func TestReadFixturesDiagnostics(t *testing.T) {
	const head = "apiVersion: tracing.maze.io/v1alpha1\nkind: TracingEvents\n"

	tests := []struct {
		name  string
		in    string
		code  string
		path  string
		line  int
		match string
	}{
		{"wrong version", "apiVersion: v1\nkind: TracingEvents\n", CodeEnvelope, "apiVersion", 1, "tracing.maze.io/v1alpha1"},
		{"wrong kind", "apiVersion: tracing.maze.io/v1alpha1\nkind: Other\n", CodeEnvelope, "kind", 2, "TracingEvents"},
		{"missing kind", "apiVersion: tracing.maze.io/v1alpha1\n", CodeEnvelope, "kind", 1, "missing kind"},
		{"unknown top field", head + "evnts: []\n", CodeStructure, "evnts", 3, `did you mean "events"`},
		{"misspelt arg field", head + "events:\n- kprobe: f\n  args:\n  - int: 1\n  - fiel: /etc\n", CodeStructure, "events[0].args[1].fiel", 7, `did you mean "file"`},
		{"unknown event field", head + "events:\n- kprobe: f\n- kprobe: f\n- kprobe: f\n- kprobe: f\n  prcess: {}\n", CodeStructure, "events[3].prcess", 8, `"process"`},
		{"no hook", head + "events:\n- name: x\n", CodeRequired, "events[0]", 4, "kprobe, tracepoint, lsm, uprobe or usdt"},
		{"both hooks", head + "events:\n- kprobe: f\n  tracepoint: a/b\n", CodeStructure, "events[0]", 4, "one of kprobe, tracepoint, lsm, uprobe or usdt"},
		{"bad tracepoint", head + "events:\n- tracepoint: nowhere\n", CodeValue, "events[0].tracepoint", 4, "subsystem/event"},
		{"bad int", head + "events:\n- kprobe: f\n  args: [{int: abc}]\n", CodeValue, "events[0].args[0].int", 5, "not an integer"},
		{"negative uint", head + "events:\n- kprobe: f\n  args: [{uint: -1}]\n", CodeValue, "events[0].args[0].uint", 5, "unsigned"},
		{"port range", head + "events:\n- kprobe: f\n  args: [{sock: {dport: 70000}}]\n", CodeValue, "events[0].args[0].sock.dport", 5, "16-bit"},
		{"two values", head + "events:\n- kprobe: f\n  args: [{int: 1, uint: 2}]\n", CodeStructure, "events[0].args[0]", 5, "int and uint"},
		{"no value", head + "events:\n- kprobe: f\n  args: [{label: x}]\n", CodeRequired, "events[0].args[0]", 5, "needs one of"},
		{"bad base64", head + "events:\n- kprobe: f\n  args: [{base64: '***'}]\n", CodeValue, "events[0].args[0].base64", 5, "base64"},
		{"unknown cap", head + "events:\n- kprobe: f\n  process: {caps: [CAP_NOPE]}\n", CodeValue, "events[0].process.caps[0]", 5, "CAP_NOPE"},
		{"unknown process name", head + "events:\n- kprobe: f\n  process: ghost\n", CodeRequired, "events[0].process", 5, "ghost"},
		{"unknown namespace", head + "events:\n- kprobe: f\n  process: {ns: {mount: host}}\n", CodeStructure, "events[0].process.ns.mount", 5, `"mnt"`},
		{"unknown action", head + "events:\n- kprobe: f\n  expect: {actions: [Explode]}\n", CodeAction, "events[0].expect.actions[0]", 5, "Explode"},
		{"bad bool", head + "events:\n- kprobe: f\n  expect: {posted: maybe}\n", CodeStructure, "events[0].expect.posted", 5, "true or false"},
		{"bad time", head + "events:\n- kprobe: f\n  time: noon\n", CodeValue, "events[0].time", 5, "RFC 3339"},
		{"duplicate key", head + "events:\n- kprobe: f\n  kprobe: g\n", CodeStructure, "events[0].kprobe", 5, "repeated"},
		{"events not a list", head + "events: {}\n", CodeStructure, "events", 3, "list"},
		{"event not a mapping", head + "events:\n- hello\n", CodeStructure, "events[0]", 4, "mapping"},
		{"yaml syntax", head + "events: [\n", CodeStructure, "", 0, "yaml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadFixtures([]byte(tt.in), "f.yaml")

			var diags Diagnostics
			if !errors.As(err, &diags) {
				t.Fatalf("err = %v, want Diagnostics", err)
			}

			for _, d := range diags {
				if d.Code == tt.code && d.Path == tt.path && strings.Contains(d.Message, tt.match) {
					if d.Pos.File != "f.yaml" || (tt.line != 0 && d.Pos.Line != tt.line) || d.Severity != SeverityError {
						t.Errorf("diagnostic = %v, want line %d", d, tt.line)
					}

					return
				}
			}

			t.Errorf("no %s at %q mentioning %q in:\n%v", tt.code, tt.path, tt.match, diags)
		})
	}
}

func TestReadFixturesCollectsEveryProblem(t *testing.T) {
	in := `apiVersion: tracing.maze.io/v1alpha1
kind: TracingEvents
events:
- kprobe: good
- kprobe: bad
  args: [{int: x}, {uint: y}]
- tracepoint: also/good
`

	set, err := ReadFixtures([]byte(in), "f.yaml")

	var diags Diagnostics
	if !errors.As(err, &diags) || len(diags) != 2 {
		t.Fatalf("err = %v", err)
	}

	if len(set.Events) != 2 {
		t.Errorf("kept %d events, want the 2 good ones", len(set.Events))
	}
}

func TestReadFixturesAnchorsAndMerge(t *testing.T) {
	in := `apiVersion: tracing.maze.io/v1alpha1
kind: TracingEvents
events:
- kprobe: a
  process: &p {binary: /bin/a, pid: 1}
- kprobe: b
  process: *p
- kprobe: c
  process:
    <<: *p
    pid: 2
`

	set, err := ReadFixtures([]byte(in), "f.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if set.Events[1].Process.Binary != "/bin/a" || set.Events[2].Process.Binary != "/bin/a" || set.Events[2].Process.PID != 2 {
		t.Errorf("processes = %+v %+v", set.Events[1].Process, set.Events[2].Process)
	}
}

func TestReadFixturesEmpty(t *testing.T) {
	for _, in := range []string{"", "# only a comment\n", "---\n---\n"} {
		set, err := ReadFixtures([]byte(in), "f.yaml")
		if err != nil || len(set.Events) != 0 {
			t.Errorf("%q: err = %v events = %d", in, err, len(set.Events))
		}
	}
}

func FuzzReadFixtures(f *testing.F) {
	entries, _ := filepath.Glob(filepath.Join("testdata", "fixtures", "*.yaml"))
	for _, e := range entries {
		if b, err := os.ReadFile(e); err == nil {
			f.Add(b)
		}
	}

	f.Add([]byte("apiVersion: tracing.maze.io/v1alpha1\nkind: TracingEvents\nevents:\n- kprobe: f\n  args: [{caps: {effective: [x]}}, {other: &a [*a]}]\n"))
	f.Add([]byte("a: &a [*a]\n---\n- \x00\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ReadFixtures(data, "fuzz.yaml")
		if set == nil {
			t.Fatal("nil set")
		}

		var diags Diagnostics
		if err != nil && !errors.As(err, &diags) {
			t.Fatalf("error is not Diagnostics: %v", err)
		}
	})
}
