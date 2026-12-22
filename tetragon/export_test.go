package tetragon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func readExportFile(t *testing.T, name string) *EventSet {
	t.Helper()

	f, err := os.Open(filepath.Join("testdata", "export", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	set, err := ReadExport(f, name)
	if err != nil {
		t.Fatalf("ReadExport(%s): %v", name, err)
	}

	return set
}

func TestReadExportFileReturn(t *testing.T) {
	set := readExportFile(t, "kprobe_file_return.jsonl")
	if len(set.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(set.Events))
	}

	ev := set.Events[0]
	if ev.Kind != EventKprobe || ev.Function != "security_file_permission" {
		t.Errorf("kind/function = %s/%s", ev.Kind, ev.Function)
	}

	if len(ev.Args) != 2 {
		t.Fatalf("got %d args", len(ev.Args))
	}

	if a := ev.Args[0]; a.Kind != ValuePath || a.Str != "/etc/passwd" || a.Permission != "-rw-r--r--" || a.Type != "file" {
		t.Errorf("arg 0 = %+v", a)
	}

	if a := ev.Args[1]; a.Kind != ValueInt || a.Int != 2 {
		t.Errorf("arg 1 = %+v", a)
	}

	if ev.Return == nil || ev.Return.Kind != ValueInt || ev.Return.Int != 0 {
		t.Errorf("return = %+v", ev.Return)
	}

	p := ev.Process
	if p.Binary != "/bin/vi" || p.PID != 64746 || p.TID != 64746 || p.Arguments != "/etc/passwd" ||
		p.Pod != "file-access" || p.PodNamespace != "default" {
		t.Errorf("process = %+v", p)
	}

	if p.NSPID != 12 {
		t.Errorf("NSPID = %d, want the container pid 12", p.NSPID)
	}

	if ev.Parent == nil || ev.Parent.Binary != "/bin/sh" || !reflect.DeepEqual(ev.Ancestors, []string{"/bin/sh"}) {
		t.Errorf("parent = %+v ancestors = %v", ev.Parent, ev.Ancestors)
	}

	o := ev.Observed
	if o == nil || !o.Posted || o.PolicyName != "file-monitoring" || o.Action != "KPROBE_ACTION_POST" ||
		o.ReturnAction != "KPROBE_ACTION_POST" || !reflect.DeepEqual(o.Actions, []ActionName{ActionPost}) {
		t.Errorf("observed = %+v", o)
	}

	if want := time.Date(2024, 4, 14, 2, 18, 14, 376304204, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time = %v", ev.Time)
	}

	if ev.Pos.File != "kprobe_file_return.jsonl" || ev.Pos.Line != 1 {
		t.Errorf("pos = %+v", ev.Pos)
	}
}

func TestReadExportArgKinds(t *testing.T) {
	tests := []struct {
		file  string
		event int
		arg   int
		check func(t *testing.T, v Value)
	}{
		{"read_truncated_bytes.jsonl", 0, 1, func(t *testing.T, v Value) {
			if v.Kind != ValueBytes || v.Type != "truncated_bytes" || v.Bytes != nil || v.Uint != 65536 {
				t.Errorf("truncated bytes = %+v", v)
			}
		}},
		{"read_truncated_bytes.jsonl", 0, 2, func(t *testing.T, v Value) {
			if v.Kind != ValueUint || v.Uint != 65536 || v.Type != "size" {
				t.Errorf("size = %+v", v)
			}
		}},
		{"write_bytes.jsonl", 0, 1, func(t *testing.T, v Value) {
			if v.Kind != ValueBytes || !bytes.HasPrefix(v.Bytes, []byte("daemon:x:2:2:daemon:/sbin:/sbin/nologin\n")) {
				t.Errorf("bytes = %q", v.Bytes)
			}
		}},
		{"setns_syscall.jsonl", 0, 1, func(t *testing.T, v Value) {
			if v.Kind != ValueInt || v.Int != 134217728 {
				t.Errorf("setns flags = %+v", v)
			}
		}},
		{"cap_capable.jsonl", 0, 0, func(t *testing.T, v Value) {
			if v.Kind != ValueOther || v.Type != "user_ns" || !strings.Contains(string(v.Raw), `"is_host":true`) {
				t.Errorf("user_ns = %+v", v)
			}
		}},
		{"cap_capable.jsonl", 0, 1, func(t *testing.T, v Value) {
			if v.Kind != ValueInt || v.Int != 34 || v.Str != "CAP_SYSLOG" {
				t.Errorf("capability = %+v", v)
			}
		}},
		{"commit_creds.jsonl", 0, 0, func(t *testing.T, v Value) {
			if v.Kind != ValueCaps || v.Caps == nil || !slices.Contains(v.Caps.Effective, "CAP_DAC_OVERRIDE") ||
				slices.Contains(v.Caps.Effective, "DAC_OVERRIDE") || len(v.Caps.Permitted) != 14 {
				t.Errorf("creds = %+v", v.Caps)
			}
		}},
		{"kernel_modules.jsonl", 2, 0, func(t *testing.T, v Value) {
			if v.Kind != ValueString || v.Str != "fs-xfs" {
				t.Errorf("string = %+v", v)
			}
		}},
		{"kernel_modules.jsonl", 1, 0, func(t *testing.T, v Value) {
			if v.Kind != ValueOther || v.Type != "module" || len(v.Raw) == 0 {
				t.Errorf("module = %+v", v)
			}
		}},
		{"ancestry_sock.jsonl", 0, 0, func(t *testing.T, v Value) {
			s := v.Sock
			if v.Kind != ValueSock || v.Label != "sk" || s == nil || s.Family != "AF_INET" || s.Type != "SOCK_STREAM" ||
				s.Protocol != "IPPROTO_TCP" || s.State != "TCP_SYN_SENT" || s.Saddr != "10.244.0.17" ||
				s.Daddr != "104.18.26.120" || s.Sport != 54312 || s.Dport != 443 {
				t.Errorf("sock = %+v %+v", v, s)
			}
		}},
		{"tracepoint.jsonl", 0, 2, func(t *testing.T, v Value) {
			if v.Kind != ValueInt || v.Int != 65 || v.Type != "long" {
				t.Errorf("quoted long = %+v", v)
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			set := readExportFile(t, tt.file)
			tt.check(t, set.Events[tt.event].Args[tt.arg])
		})
	}
}

func TestReadExportProcessFields(t *testing.T) {
	set := readExportFile(t, "cap_capable.jsonl")
	p := set.Events[0].Process

	want := map[string]Namespace{
		"uts":               {Inum: 4026534655},
		"ipc":               {Inum: 4026534656},
		"mnt":               {Inum: 4026534731},
		"pid":               {Inum: 4026534732},
		"pid_for_children":  {Inum: 4026534732},
		"net":               {Inum: 4026534512},
		"time":              {Inum: 4026531834, IsHost: true},
		"time_for_children": {Inum: 4026531834, IsHost: true},
		"cgroup":            {Inum: 4026534733},
		"user":              {Inum: 4026531837, IsHost: true},
	}
	if !reflect.DeepEqual(p.Namespaces, want) {
		t.Errorf("namespaces = %v", p.Namespaces)
	}

	if p.CapsKnown {
		t.Error("caps reported known for a process without cap")
	}

	if r := set.Events[0].Return; r == nil || r.Int != -1 {
		t.Errorf("return = %+v", r)
	}

	tp := readExportFile(t, "tracepoint.jsonl").Events[0]
	if tp.Kind != EventTracepoint || tp.Subsystem != "syscalls" || tp.Event != "sys_enter_openat" || tp.Function != "" {
		t.Errorf("tracepoint = %+v", tp)
	}

	c := tp.Process.Caps
	if !tp.Process.CapsKnown || !reflect.DeepEqual(c.Permitted, []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN"}) ||
		!reflect.DeepEqual(c.Effective, []string{"CAP_SYS_ADMIN"}) || c.Inheritable != nil {
		t.Errorf("caps = %+v", c)
	}

	if ns := tp.Process.Namespaces; !ns["mnt"].IsHost || ns["net"].IsHost || ns["net"].Inum != 4026532100 {
		t.Errorf("ns = %v", ns)
	}

	if tp.Observed.PolicyName != "openat-watch" || tp.Parent != nil {
		t.Errorf("observed = %+v parent = %+v", tp.Observed, tp.Parent)
	}
}

func TestReadExportEnforcement(t *testing.T) {
	set := readExportFile(t, "enforcement.jsonl")
	if len(set.Events) != 2 {
		t.Fatalf("got %d events", len(set.Events))
	}

	kill, ovr := set.Events[0].Observed, set.Events[1].Observed
	if kill.Action != "KPROBE_ACTION_SIGKILL" || !reflect.DeepEqual(kill.Actions, []ActionName{ActionSigkill}) ||
		kill.ReturnAction != "KPROBE_ACTION_POST" || kill.Message != "shadow read" ||
		!reflect.DeepEqual(kill.Tags, []string{"credential-access"}) {
		t.Errorf("sigkill = %+v", kill)
	}

	if !reflect.DeepEqual(ovr.Actions, []ActionName{ActionOverride}) || ovr.PolicyName != "deny-openat" || !ovr.Posted {
		t.Errorf("override = %+v", ovr)
	}

	if f := set.Events[1].Function; f != "__x64_sys_openat" {
		t.Errorf("function = %q", f)
	}

	if set.Events[0].Args[0].Flags != "O_RDONLY" {
		t.Errorf("flags = %q", set.Events[0].Args[0].Flags)
	}
}

func TestReadExportAncestry(t *testing.T) {
	set := readExportFile(t, "ancestry_sock.jsonl")
	if len(set.Events) != 2 {
		t.Fatalf("got %d events, want the two kprobes", len(set.Events))
	}

	if len(set.Processes) < 3 {
		t.Errorf("processes = %d", len(set.Processes))
	}

	// With and without the embedded parent object the result is the same:
	// bash, sshd, and init from sshd's embedded parent; the chain ends there.
	for i, ev := range set.Events {
		want := []string{"/bin/bash", "/usr/sbin/sshd", "/sbin/init"}
		if !reflect.DeepEqual(ev.Ancestors, want) {
			t.Errorf("event %d ancestors = %v, want %v", i, ev.Ancestors, want)
		}

		if ev.Parent == nil || ev.Parent.Binary != "/bin/bash" || ev.Process.Binary != "/usr/bin/curl" {
			t.Errorf("event %d parent = %+v", i, ev.Parent)
		}
	}

	if set.Events[0].Pos.Line != 4 || set.Events[1].Pos.Line != 5 {
		t.Errorf("positions = %v %v", set.Events[0].Pos, set.Events[1].Pos)
	}
}

func TestReadExportKernelParent(t *testing.T) {
	set := readExportFile(t, "kernel_modules.jsonl")

	// The modprobe events: parent <kernel> is its own parent.
	var found bool

	for _, ev := range set.Events {
		if ev.Process.Binary == "/sbin/modprobe" {
			found = true

			if !reflect.DeepEqual(ev.Ancestors, []string{"<kernel>"}) {
				t.Errorf("ancestors = %v", ev.Ancestors)
			}
		}
	}

	if !found {
		t.Fatal("no modprobe event")
	}
}

func TestReadExportSkipsOtherEvents(t *testing.T) {
	set := readExportFile(t, "process_lifecycle.jsonl")
	if len(set.Events) != 0 {
		t.Errorf("exec and exit gave %d events", len(set.Events))
	}

	if p := set.Processes["a2luZC1jb250cm9sLXBsYW5lOjExNDI4NjE1NjM2OTAxOjUxNTgz"]; p == nil || p.Binary != "/usr/bin/whoami" {
		t.Errorf("exec not recorded: %+v", p)
	}
}

func TestReadExportParentFromEarlierExec(t *testing.T) {
	in := `{"process_exec":{"process":{"exec_id":"A","pid":1,"binary":"/sbin/init","parent_exec_id":"A"}}}
{"process_exec":{"process":{"exec_id":"B","pid":2,"binary":"/bin/sh","parent_exec_id":"A"}}}
{"process_exec":{"process":{"exec_id":"C","pid":3,"binary":"/bin/cat","parent_exec_id":"B"}}}
{"process_loader":{"process":{"exec_id":"C"}}}
{"process_kprobe":{"process":{"exec_id":"C","pid":"3","binary":"/bin/cat","parent_exec_id":"B"},"function_name":"f","args":[{"uint_arg":7},{"size_arg":"8"},{"string_arg":"x"}]},"time":"2024-01-01T00:00:00Z"}
`

	set, err := ReadExport(strings.NewReader(in), "x")
	if err != nil {
		t.Fatal(err)
	}

	ev := set.Events[0]
	if ev.Parent == nil || ev.Parent.Binary != "/bin/sh" || !reflect.DeepEqual(ev.Ancestors, []string{"/bin/sh", "/sbin/init"}) {
		t.Errorf("parent %+v ancestors %v", ev.Parent, ev.Ancestors)
	}

	if ev.Process.PID != 3 || ev.Args[0].Uint != 7 || ev.Args[1].Uint != 8 {
		t.Errorf("event = %+v", ev)
	}

	if ev.Observed.Action != "" || len(ev.Observed.Actions) != 0 {
		t.Errorf("observed = %+v", ev.Observed)
	}
}

func TestReadExportEmbeddedAncestors(t *testing.T) {
	in := `{"process_kprobe":{"process":{"exec_id":"C","binary":"/bin/cat","parent_exec_id":"B"},"parent":{"exec_id":"B","binary":"/bin/sh","parent_exec_id":"A"},"ancestors":[{"exec_id":"A","binary":"/bin/bash","parent_exec_id":"Z"},{"exec_id":"Z","binary":"/sbin/init","parent_exec_id":"Y"}],"function_name":"f"}}`

	set, err := ReadExport(strings.NewReader(in), "x")
	if err != nil {
		t.Fatal(err)
	}

	if got := set.Events[0].Ancestors; !reflect.DeepEqual(got, []string{"/bin/sh", "/bin/bash", "/sbin/init"}) {
		t.Errorf("ancestors = %v", got)
	}

	if set.Processes["Z"] == nil {
		t.Error("embedded ancestor not recorded")
	}
}

func TestReadExportAncestorCycle(t *testing.T) {
	in := `{"process_exec":{"process":{"exec_id":"A","binary":"/a","parent_exec_id":"B"}}}
{"process_exec":{"process":{"exec_id":"B","binary":"/b","parent_exec_id":"A"}}}
{"process_kprobe":{"process":{"exec_id":"C","binary":"/c","parent_exec_id":"A"},"function_name":"f"}}
`

	set, err := ReadExport(strings.NewReader(in), "x")
	if err != nil {
		t.Fatal(err)
	}

	if got := set.Events[0].Ancestors; !reflect.DeepEqual(got, []string{"/a", "/b"}) {
		t.Errorf("ancestors = %v", got)
	}
}

func TestReadExportDiagnostics(t *testing.T) {
	in := `{"process_kprobe":{"process":{"binary":"/a"},"function_name":"ok"}}
not json
{"process_kprobe":{"process":{"binary":"/a"},"function_name":"f","args":[{"int_arg":"abc"}]}}

{"process_kprobe":{"function_name":"no process"}}
{"process_kprobe":{"process":{"binary":"/a"},"function_name":"f","args":[{"bytes_arg":"!!"}]}}
{"process_kprobe":{"process":{"binary":"/a"}},"time":"yesterday"}
[1,2]
{"process_kprobe":{"process":{"binary":"/a"},"function_name":"last"}}
`

	set, err := ReadExport(strings.NewReader(in), "bad.json")

	var diags Diagnostics
	if !errors.As(err, &diags) {
		t.Fatalf("err = %v, want Diagnostics", err)
	}

	lines := []int{2, 3, 5, 6, 7, 8}
	if len(diags) != len(lines) {
		t.Fatalf("got %d diagnostics:\n%v", len(diags), diags)
	}

	for i, d := range diags {
		if d.Code != CodeEvent || d.Severity != SeverityError || d.Pos.File != "bad.json" || d.Pos.Line != lines[i] {
			t.Errorf("diagnostic %d = %v", i, d)
		}
	}

	if len(set.Events) != 2 || set.Events[0].Function != "ok" || set.Events[1].Function != "last" {
		t.Errorf("events = %d", len(set.Events))
	}

	if set.Events[1].Pos.Line != 9 {
		t.Errorf("pos = %v", set.Events[1].Pos)
	}
}

func TestReadExportLongLine(t *testing.T) {
	big := strings.Repeat("a", 3<<20)
	in := `{"process_kprobe":{"process":{"binary":"/a"},"function_name":"f","args":[{"string_arg":"` + big + `"}]}}`

	set, err := ReadExport(strings.NewReader(in), "big")
	if err != nil || len(set.Events) != 1 || len(set.Events[0].Args[0].Str) != len(big) {
		t.Fatalf("err = %v", err)
	}
}

func FuzzReadExport(f *testing.F) {
	entries, _ := filepath.Glob(filepath.Join("testdata", "export", "*.jsonl"))
	for _, e := range entries {
		if b, err := os.ReadFile(e); err == nil {
			f.Add(b)
		}
	}

	f.Add([]byte(`{"process_kprobe":{"process":{"exec_id":"a","parent_exec_id":"a"},"args":[{"int_arg":"1"},{},{"cap_effective_arg":"zz"}],"return":null}}`))
	f.Add([]byte("\x00\n{\n[]\n\"\"\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ReadExport(bytes.NewReader(data), "fuzz")
		if set == nil {
			t.Fatal("nil set")
		}

		var diags Diagnostics
		if err != nil && !errors.As(err, &diags) {
			t.Fatalf("error is not Diagnostics: %v", err)
		}
	})
}

// TestReadExportNodes checks that a process gets the baseline of its own node
// when two nodes have a process of the same PID, also after one of them exits.
func TestReadExportNodes(t *testing.T) {
	line := func(kind, node, exec, ns, hook string) string {
		return fmt.Sprintf(`{%q:{"process":{"exec_id":%q,"pid":5,"binary":"/bin/x"%s}%s},"node_name":%q}`, kind, exec, ns, hook, node)
	}
	mnt := func(inum int) string { return fmt.Sprintf(`,"ns":{"mnt":{"inum":%d}}`, inum) }

	const call = `,"function_name":"f","policy_name":"p"`

	set, err := ReadExport(strings.NewReader(strings.Join([]string{
		line("process_exec", "n1", "a", mnt(111), ""),
		line("process_exec", "n2", "b", mnt(222), ""),
		line("process_kprobe", "n1", "a", "", call),
		line("process_exit", "n1", "a", "", ""),
		line("process_kprobe", "n2", "b", "", call),
	}, "\n")), "nodes.json")
	if err != nil {
		t.Fatal(err)
	}

	for i, want := range []struct {
		node string
		inum uint32
	}{{"n1", 111}, {"n2", 222}} {
		ev := set.Events[i]
		if got := ev.Process.ExecNamespaces["mnt"].Inum; ev.Node != want.node || got != want.inum {
			t.Errorf("event %d: node %q, mnt %d; want %q, %d", i, ev.Node, got, want.node, want.inum)
		}
	}
}
