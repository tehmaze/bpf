package tetragonvm

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

const exportSample = `{"process_exec":{"process":{"pid":86,"binary":"/usr/bin/tvw","arguments":"open /x"}},"node_name":"tvm","time":"2026-12-20T14:30:52.964232810Z"}

{"process_kprobe":{"process":{"pid":86,"uid":0,"binary":"/usr/bin/tvw"},"function_name":"security_file_open","policy_name":"p","action":"KPROBE_ACTION_SIGKILL","args":[{"file_arg":{"path":"/x"}}]},"node_name":"tvm","time":"2026-12-20T14:30:53.121218128Z"}
{"process_exit":{"process":{"pid":86,"binary":"/usr/bin/tvw"},"signal":"SIGKILL"},"node_name":"tvm","time":"2026-12-20T14:30:53.139219164Z"}
`

func TestReadExport(t *testing.T) {
	evs, err := ReadExport(strings.NewReader(exportSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("%d events, want 3", len(evs))
	}
	wantTypes := []string{"process_exec", "process_kprobe", "process_exit"}
	for i, e := range evs {
		if e.Type != wantTypes[i] || e.NodeName != "tvm" || e.Time.IsZero() {
			t.Errorf("event %d: %+v", i, e)
		}
	}
	if !evs[1].Time.After(evs[0].Time) {
		t.Error("event times not parsed in order")
	}

	k, err := evs[1].Kprobe()
	if err != nil {
		t.Fatal(err)
	}
	if k.PolicyName != "p" || k.Action != "KPROBE_ACTION_SIGKILL" || k.FunctionName != "security_file_open" || k.Process.PID != 86 {
		t.Errorf("kprobe: %+v", k)
	}
	if _, err := evs[0].Kprobe(); err == nil {
		t.Error("Kprobe accepted a process_exec event")
	}
	p, err := evs[2].ProcessOf()
	if err != nil || p.Binary != "/usr/bin/tvw" {
		t.Errorf("ProcessOf: %+v, %v", p, err)
	}
}

func TestReadExportErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":      "nope\n",
		"two kinds":     `{"process_exec":{},"process_exit":{}}` + "\n",
		"no kind":       `{"node_name":"x"}` + "\n",
		"bad time":      `{"process_exec":{},"time":"yesterday"}` + "\n",
		"second broken": `{"process_exec":{}}` + "\n{\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadExport(strings.NewReader(doc)); err == nil {
				t.Error("no error")
			}
		})
	}
	// A last line without a newline still counts.
	evs, err := ReadExport(strings.NewReader(`{"process_exec":{}}`))
	if err != nil || len(evs) != 1 {
		t.Errorf("unterminated last line: %v, %d events", err, len(evs))
	}
}

func TestAnnotateCurrent(t *testing.T) {
	evs, err := ReadExport(strings.NewReader(exportSample))
	if err != nil {
		t.Fatal(err)
	}
	out := &scenario.Outcomes{Steps: []scenario.StepOutcome{{Name: "a", PID: 86, Result: &scenario.HelperResult{
		Op: "unshare",
		State: &scenario.ThreadState{
			NS:       map[string]scenario.Namespace{"uts": {Inum: 4026532500}},
			CapMasks: scenario.CapMasks{Permitted: "0x1", Effective: "0x1", Inheritable: "0x0"},
		},
	}}}}

	got, err := AnnotateCurrent(evs, out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[0].Raw) != string(evs[0].Raw) || string(got[2].Raw) != string(evs[2].Raw) {
		t.Error("only kprobe and tracepoint events are annotated")
	}
	want := `"tvm_current":{"ns":{"uts":{"inum":4026532500,"is_host":false}},"cap_masks":{"permitted":"0x1","effective":"0x1","inheritable":"0x0"}}}`
	if !strings.HasSuffix(string(got[1].Raw), want) {
		t.Errorf("annotation: %s", got[1].Raw)
	}
	// The annotated line is still one event of the same kind, and the input
	// is not changed.
	back, err := ParseEvent(got[1].Raw)
	if err != nil || back.Type != "process_kprobe" || strings.Contains(string(evs[1].Raw), CurrentKey) {
		t.Errorf("%+v, %v", back, err)
	}
	if k, err := back.Kprobe(); err != nil || k.FunctionName != "security_file_open" {
		t.Errorf("%+v, %v", k, err)
	}
}
