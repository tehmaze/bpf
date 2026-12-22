package tetragon

import (
	"strings"
	"testing"
)

func nsMap(inums map[string]uint32) map[string]Namespace {
	m := map[string]Namespace{}
	for k, v := range inums {
		m[k] = Namespace{Inum: v}
	}

	return m
}

func nsChangeEvent(was, now map[string]uint32) *Event {
	ev := kev("fn")
	ev.Process.ExecNamespaces = nsMap(was)
	ev.Process.Namespaces = nsMap(now)

	return ev
}

func TestMatchNamespaceChanges(t *testing.T) {
	host := map[string]uint32{"uts": 1, "net": 2, "mnt": 3}
	newUTS := map[string]uint32{"uts": 11, "net": 2, "mnt": 3}
	newNet := map[string]uint32{"uts": 1, "net": 12, "mnt": 3}

	tests := []struct {
		name   string
		op     Operator
		values []string
		was    map[string]uint32
		now    map[string]uint32
		want   bool
	}{
		{"In listed type changed", OpIn, []string{"Uts"}, host, newUTS, true},
		{"In listed type unchanged", OpIn, []string{"Uts"}, host, newNet, false},
		{"In nothing changed", OpIn, []string{"Uts", "Net"}, host, host, false},
		{"In one of several changed", OpIn, []string{"Uts", "Net"}, host, newNet, true},
		{"In spelling is case-insensitive", OpIn, []string{"uTs"}, host, newUTS, true},
		{"NotIn: unlisted type changed", OpNotIn, []string{"Uts"}, host, newNet, true},
		{"NotIn: only the listed type changed", OpNotIn, []string{"Uts"}, host, newUTS, false},
		{"NotIn: nothing changed", OpNotIn, []string{"Uts"}, host, host, false},
		{"baseline 0 is skipped", OpIn, []string{"Uts"}, map[string]uint32{"uts": 0}, newUTS, false},
		{"type missing at exec is skipped", OpIn, []string{"Uts"}, map[string]uint32{"net": 2}, newUTS, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := policyOf("p", kprobe("fn", nil, &Selector{
				MatchNamespaceChanges: []ChangesFilter{{Operator: tt.op, Values: tt.values}},
			}))

			v := evaluate(t, p, nsChangeEvent(tt.was, tt.now))
			if v.Posted != tt.want {
				t.Errorf("posted = %v, want %v\n%s", v.Posted, tt.want, explainString(v))
			}
		})
	}
}

func TestMatchNamespaceChangesTrace(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges: []ChangesFilter{{Operator: OpIn, Values: []string{"Uts", "Net"}}},
	}))

	v := evaluate(t, p, nsChangeEvent(map[string]uint32{"uts": 1, "net": 2}, map[string]uint32{"uts": 1, "net": 9}))

	f := v.Selectors[0].Filters[0]
	if !f.Matched || f.Value != 1 || !strings.Contains(f.Observed, "uts 1 unchanged") || !strings.Contains(f.Observed, "net 2 -> 9") {
		t.Errorf("%+v", f)
	}
}

func TestMatchNamespaceChangesUnknownBaseline(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges: []ChangesFilter{{Operator: OpNotIn, Values: []string{"Uts"}}},
	}))

	ev := nsChangeEvent(nil, map[string]uint32{"net": 9})
	ev.Process.ExecNamespaces = nil

	v := evaluate(t, p, ev)
	if v.Posted || !isUnknown(v, "namespaces both at exec and now") || !strings.Contains(v.Selectors[0].Filters[0].Observed, "unknown") {
		t.Errorf("an unknown baseline must not read as unchanged:\n%s", explainString(v))
	}
}

func TestMatchNamespaceChangesCompile(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges: []ChangesFilter{{Operator: OpIn, Values: []string{"Uts", "Bogus"}}},
	}))

	if _, err := NewEvaluator(p); err == nil || !strings.Contains(err.Error(), "Bogus") {
		t.Errorf("an unknown namespace type must be refused: %v", err)
	}
}

func capsChangeEvent(was, now []string) *Event {
	ev := kev("fn")
	ev.Process.ExecCaps = &Capabilities{Effective: was}
	ev.Process.Caps = Capabilities{Effective: now}

	return ev
}

func TestMatchCapabilityChanges(t *testing.T) {
	all := []string{"CAP_KILL", "CAP_SYS_ADMIN", "CAP_NET_RAW"}
	noAdmin := []string{"CAP_KILL", "CAP_NET_RAW"}
	noRaw := []string{"CAP_KILL", "CAP_SYS_ADMIN"}

	tests := []struct {
		name   string
		op     Operator
		values []string
		was    []string
		now    []string
		want   bool
	}{
		{"In: listed capability lost", OpIn, []string{"CAP_SYS_ADMIN"}, all, noAdmin, true},
		{"In: listed capability gained", OpIn, []string{"CAP_SYS_ADMIN"}, noAdmin, all, true},
		{"In: all capabilities lost", OpIn, []string{"CAP_KILL"}, all, nil, true},
		{"In: only other capabilities changed", OpIn, []string{"CAP_KILL"}, all, noAdmin, false},
		{"In: no change", OpIn, []string{"CAP_SYS_ADMIN"}, all, all, false},
		{"NotIn: only other capabilities changed", OpNotIn, []string{"CAP_SYS_ADMIN"}, all, noRaw, true},
		{"NotIn: listed capability changed", OpNotIn, []string{"CAP_SYS_ADMIN"}, all, noAdmin, false},
		{"NotIn: no change", OpNotIn, []string{"CAP_SYS_ADMIN"}, all, all, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := policyOf("p", kprobe("fn", nil, &Selector{
				MatchCapabilityChanges: []CapabilityFilter{{Operator: tt.op, Values: tt.values}},
			}))

			v := evaluate(t, p, capsChangeEvent(tt.was, tt.now))
			if v.Posted != tt.want {
				t.Errorf("posted = %v, want %v\n%s", v.Posted, tt.want, explainString(v))
			}
		})
	}
}

func TestMatchCapabilityChangesSetsAndTrace(t *testing.T) {
	mk := func(typ string, op Operator, values ...string) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{
			MatchCapabilityChanges: []CapabilityFilter{{Type: typ, Operator: op, Values: values}},
		}))
	}

	ev := kev("fn")
	ev.Process.ExecCaps = &Capabilities{Effective: []string{"CAP_KILL"}, Permitted: []string{"CAP_KILL", "CAP_SYS_ADMIN"}}
	ev.Process.Caps = Capabilities{Effective: []string{"CAP_KILL"}, Permitted: []string{"CAP_KILL"}}

	if v := evaluate(t, mk("Effective", OpIn, "CAP_SYS_ADMIN"), ev); v.Posted {
		t.Errorf("the effective set did not change:\n%s", explainString(v))
	}

	v := evaluate(t, mk("Permitted", OpIn, "CAP_SYS_ADMIN"), ev)
	if !v.Posted {
		t.Fatalf("the permitted set lost CAP_SYS_ADMIN:\n%s", explainString(v))
	}

	if o := v.Selectors[0].Filters[0].Observed; !strings.Contains(o, "permitted at exec [CAP_KILL CAP_SYS_ADMIN], now [CAP_KILL]") || !strings.Contains(o, "lost [CAP_SYS_ADMIN]") {
		t.Errorf("observed: %s", o)
	}
}

func TestMatchCapabilityChangesUnknownBaseline(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchCapabilityChanges: []CapabilityFilter{{Operator: OpNotIn, Values: []string{"CAP_KILL"}}},
	}))

	ev := capsChangeEvent([]string{"CAP_KILL"}, nil)
	ev.Process.ExecCaps = nil

	if v := evaluate(t, p, ev); v.Posted || !isUnknown(v, "capability sets both at exec and now") {
		t.Errorf("an unknown baseline must not read as a change:\n%s", explainString(v))
	}
}

func TestMatchCapabilityChangesNamespaceCapability(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchCapabilityChanges: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_KILL"}, IsNamespaceCapability: true}},
	}))

	ev := capsChangeEvent([]string{"CAP_KILL"}, nil)
	ev.Process.Namespaces = map[string]Namespace{"user": {IsHost: true}}

	if v := evaluate(t, p, ev); v.Posted {
		t.Error("isNamespaceCapability must reject the host user namespace")
	}

	ev.Process.Namespaces = map[string]Namespace{"user": {Inum: 7}}

	if v := evaluate(t, p, ev); !v.Posted {
		t.Error("a process in another user namespace must be compared")
	}
}

func TestMatchCapabilityChangesCompile(t *testing.T) {
	for _, f := range []CapabilityFilter{
		{Operator: OpIn, Values: []string{"CAP_NOPE"}},
		{Operator: OpIn, Type: "Bounding", Values: []string{"CAP_KILL"}},
		{Operator: OpEqual, Values: []string{"CAP_KILL"}},
	} {
		p := policyOf("p", kprobe("fn", nil, &Selector{MatchCapabilityChanges: []CapabilityFilter{f}}))
		if _, err := NewEvaluator(p); err == nil {
			t.Errorf("%+v must be refused", f)
		}
	}
}

func TestChangesFiltersFromFixtures(t *testing.T) {
	const fixtures = `
apiVersion: tracing.maze.io/v1alpha1
kind: TracingEvents
events:
- name: unshared
  kprobe: fn
  process: {binary: /usr/bin/tvw, pid: 5,
            caps: {effective: [CAP_KILL]},
            exec_caps: {effective: [CAP_KILL, SYS_ADMIN]},
            ns: {uts: 12, net: host},
            exec_ns: {uts: host, net: host}}
- name: no baseline
  kprobe: fn
  process: {binary: /usr/bin/tvw, pid: 6, ns: {uts: 12}, caps: [CAP_KILL]}
`

	set, err := ReadFixtures([]byte(fixtures), "changes.yaml")
	if err != nil {
		t.Fatal(err)
	}

	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges:  []ChangesFilter{{Operator: OpIn, Values: []string{"Uts"}}},
		MatchCapabilityChanges: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}}},
	}))

	if v := evaluate(t, p, set.Events[0]); !v.Posted {
		t.Errorf("a process that left the host uts namespace and lost CAP_SYS_ADMIN:\n%s", explainString(v))
	}

	if v := evaluate(t, p, set.Events[1]); v.Posted || !isUnknown(v, "namespaces both at exec and now") || !isUnknown(v, "capability sets both at exec and now") {
		t.Errorf("without exec_ns and exec_caps the baseline is unknown:\n%s", explainString(v))
	}

	if _, err := ReadFixtures([]byte(strings.Replace(fixtures, "exec_caps", "exec_cap", 1)), "bad.yaml"); err == nil {
		t.Error("a misspelt key must be reported")
	}
}

func TestReadExportBaseline(t *testing.T) {
	const export = `{"process_exec":{"process":{"exec_id":"a","pid":5,"binary":"/usr/bin/tvw","cap":{"effective":["CAP_KILL","CAP_SYS_ADMIN"]},"ns":{"uts":{"inum":100,"is_host":true},"net":{"inum":200,"is_host":true}}}}}
{"process_kprobe":{"process":{"exec_id":"a","pid":5,"binary":"/usr/bin/tvw","cap":{"effective":["CAP_KILL","CAP_SYS_ADMIN"]},"ns":{"uts":{"inum":100,"is_host":true},"net":{"inum":200,"is_host":true}}},"function_name":"fn","policy_name":"p","action":"KPROBE_ACTION_POST"},"time":"2026-12-20T10:00:00.5Z"}
{"process_exec":{"process":{"exec_id":"b","pid":5,"binary":"/usr/bin/other","cap":{"effective":[]},"ns":{"uts":{"inum":300}}}}}
{"process_kprobe":{"process":{"exec_id":"b","pid":5,"binary":"/usr/bin/other","cap":{"effective":[]},"ns":{"uts":{"inum":300}}},"function_name":"fn","policy_name":"p","action":"KPROBE_ACTION_POST"}}
{"process_kprobe":{"process":{"exec_id":"c","pid":9,"binary":"/usr/bin/x"},"function_name":"fn","policy_name":"p","action":"KPROBE_ACTION_POST"}}
`

	const current = `{"exec_id":"a","time":"2026-12-20T10:00:00.5Z","ns":{"uts":{"inum":101}},"cap_masks":{"permitted":"0x0","effective":"0x1","inheritable":"0x0"}}
`

	set, err := ReadExport(strings.NewReader(export), "export.json")
	if err != nil {
		t.Fatal(err)
	}

	if err := set.ApplyCurrent(strings.NewReader(current), "current.jsonl"); err != nil {
		t.Fatal(err)
	}

	if len(set.Events) != 3 {
		t.Fatalf("%d events", len(set.Events))
	}

	first := set.Events[0].Process
	if first.ExecNamespaces["uts"].Inum != 100 || first.Namespaces["uts"].Inum != 101 || first.Namespaces["net"].Inum != 200 {
		t.Errorf("namespaces: exec %v, now %v", first.ExecNamespaces, first.Namespaces)
	}

	if first.ExecCaps == nil || len(first.ExecCaps.Effective) != 2 || len(first.Caps.Effective) != 1 || first.Caps.Effective[0] != "CAP_CHOWN" {
		t.Errorf("caps: exec %+v, now %+v", first.ExecCaps, first.Caps)
	}

	if first.StateAtExec {
		t.Error("an annotated event shows the state at the hook")
	}

	// A second exec of the same process keeps the baseline of the first.
	second := set.Events[1].Process
	if !second.StateAtExec {
		t.Error("an event without the annotation shows the state at exec")
	}

	if second.ExecNamespaces["uts"].Inum != 100 || second.ExecCaps == nil || len(second.ExecCaps.Effective) != 2 {
		t.Errorf("baseline after a second exec: %v %+v", second.ExecNamespaces, second.ExecCaps)
	}

	// The changes filters say why they see no change in such an event.
	same := *set.Events[1]
	same.Process.Namespaces = same.Process.ExecNamespaces

	p := policyOf("p", kprobe("fn", nil, &Selector{
		MatchNamespaceChanges: []ChangesFilter{{Operator: OpIn, Values: []string{"Uts"}}},
	}))
	if v := evaluate(t, p, &same); v.Posted || !isUnknown(v, "last exec") {
		t.Errorf("a change after exec cannot be seen in the export:\n%s", explainString(v))
	}

	// Without an exec event the baseline is unknown.
	if third := set.Events[2].Process; third.ExecNamespaces != nil || third.ExecCaps != nil {
		t.Errorf("unknown baseline: %v %+v", third.ExecNamespaces, third.ExecCaps)
	}

	// The export is what the agent wrote: the old inline annotation is
	// rejected, not silently ignored.
	line := `{"process_kprobe":{"process":{"pid":1},"function_name":"fn"},"tvm_current":{}}` + "\n"
	if _, err := ReadExport(strings.NewReader(line), "old.json"); err == nil || !strings.Contains(err.Error(), "current.jsonl") {
		t.Errorf("an inline tvm_current must be rejected with a pointer to the sidecar: %v", err)
	}
}

func TestApplyCurrentErrors(t *testing.T) {
	const export = `{"process_kprobe":{"process":{"exec_id":"a","pid":5},"function_name":"fn"},"time":"2026-12-20T10:00:00Z"}
{"process_kprobe":{"process":{"exec_id":"b","pid":6},"function_name":"fn"},"time":"2026-12-20T10:00:01Z"}
{"process_kprobe":{"process":{"exec_id":"b","pid":6},"function_name":"fn"},"time":"2026-12-20T10:00:01Z"}
`

	tests := map[string]string{
		"no such event":   `{"exec_id":"a","time":"2026-12-20T10:00:09Z","ns":{}}`,
		"unknown exec":    `{"exec_id":"zz","time":"2026-12-20T10:00:00Z","ns":{}}`,
		"ambiguous event": `{"exec_id":"b","time":"2026-12-20T10:00:01Z","ns":{}}`,
		"repeated line":   "{\"exec_id\":\"a\",\"time\":\"2026-12-20T10:00:00Z\"}\n{\"exec_id\":\"a\",\"time\":\"2026-12-20T10:00:00Z\"}",
		"missing time":    `{"exec_id":"a"}`,
		"bad mask":        `{"exec_id":"a","time":"2026-12-20T10:00:00Z","cap_masks":{"permitted":"zz","effective":"0","inheritable":"0"}}`,
		"unknown member":  `{"exec_id":"a","time":"2026-12-20T10:00:00Z","caps":{}}`,
		"not an object":   `[]`,
	}

	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			set, err := ReadExport(strings.NewReader(export), "export.json")
			if err != nil {
				t.Fatal(err)
			}

			if err := set.ApplyCurrent(strings.NewReader(in+"\n"), "current.jsonl"); err == nil {
				t.Error("no error")
			}
		})
	}

	// An error leaves the other lines applied and the other events at exec.
	set, err := ReadExport(strings.NewReader(export), "export.json")
	if err != nil {
		t.Fatal(err)
	}

	in := `{"exec_id":"a","time":"2026-12-20T10:00:00Z","ns":{"uts":{"inum":7}}}
{"exec_id":"zz","time":"2026-12-20T10:00:00Z"}
`
	if err := set.ApplyCurrent(strings.NewReader(in), "current.jsonl"); err == nil {
		t.Fatal("no error")
	}

	if e := set.Events[0]; e.Process.StateAtExec || e.Process.Namespaces["uts"].Inum != 7 {
		t.Errorf("annotated event: %+v", e.Process)
	}

	if !set.Events[1].Process.StateAtExec {
		t.Error("an event without a line shows the state at exec")
	}
}
