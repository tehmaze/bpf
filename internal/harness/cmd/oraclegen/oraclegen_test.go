package main

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

const sample4 = `{"suite":"selftests","feature":"a.bpf.o:ok","kernel":"4.19","loaded":true,"verdict":"present"}
{"suite":"selftests","feature":"a.bpf.o:bad","kernel":"4.19","errno":13,"verdict":"absent","detail":"insn 12: R3 invalid mem access 'scalar'"}
{"suite":"selftests","feature":"a.bpf.o:map","kernel":"4.19","verdict":"inconclusive","reason":"map-create-failed","detail":"x"}
{"suite":"verifier-clang","feature":"arith.bpfel.v1.socket","kernel":"4.19","loaded":true,"verdict":"present"}
{"suite":"helper-target","feature":"helper:fentry:bind","kernel":"4.19","errno":22,"verdict":"absent","detail":"x"}
`

const sample6 = `{"suite":"selftests","feature":"a.bpf.o:ok","kernel":"6.1","loaded":true,"verdict":"present"}
{"suite":"selftests","feature":"a.bpf.o:bad","kernel":"6.1","errno":13,"verdict":"absent","detail":"insn 7: R1 invalid mem access 'map_value_or_null'"}
{"suite":"selftests","feature":"a.bpf.o:bad","kernel":"6.1","errno":13,"verdict":"absent","detail":"insn 9: R0 !read_ok"}
`

func TestBuild(t *testing.T) {
	r4, err := Read(strings.NewReader(sample4))
	if err != nil {
		t.Fatal(err)
	}
	r6, err := Read(strings.NewReader(sample6))
	if err != nil {
		t.Fatal(err)
	}
	kernels := []Kernel{{"4.19", "4.19.322"}, {"5.4", "5.4.296"}, {"6.1", "6.1.194"}}
	tables, counts, err := Build(kernels, map[string][]loadcheck.Record{"4.19": r4, "6.1": r6})
	if err != nil {
		t.Fatal(err)
	}
	wantV := "#suite\tfeature\t4.19.322\t5.4.296\t6.1.194\n" +
		"selftests\ta.bpf.o:bad\tR:invalid-mem-access\t-\tR:read_ok\n" +
		"selftests\ta.bpf.o:map\tI:map-create-failed\t-\t-\n" +
		"selftests\ta.bpf.o:ok\tA\t-\tA\n" +
		"verifier-clang\tarith.bpfel.v1.socket\tA\t-\t-\n"
	if got := string(tables.Verdicts); got != wantV {
		t.Errorf("verdicts:\n%q\nwant\n%q", got, wantV)
	}
	wantM := "#suite\tfeature\tkernel\tmessage\n" +
		"selftests\ta.bpf.o:bad\t4.19\tinsn 12: R3 invalid mem access 'scalar'\n" +
		"selftests\ta.bpf.o:bad\t6.1\tinsn 9: R0 !read_ok\n"
	if got := string(tables.Messages); got != wantM {
		t.Errorf("messages:\n%q\nwant\n%q", got, wantM)
	}
	if c := counts["selftests"]["4.19"]; *c != (Counts{Accepted: 1, Rejected: 1, Inconclusive: 1}) {
		t.Errorf("counts 4.19 = %+v", *c)
	}
	if c := counts["selftests"]["5.4"]; c.Missing != 3 {
		t.Errorf("counts 5.4 = %+v", *c)
	}
}

func TestBuildUnpinned(t *testing.T) {
	r, _ := Read(strings.NewReader(sample4))
	if _, _, err := Build([]Kernel{{"6.1", "6.1.194"}}, map[string][]loadcheck.Record{"4.19": r}); err == nil {
		t.Error("results of an unpinned kernel were accepted")
	}
}

func TestKind(t *testing.T) {
	for in, want := range map[string]string{
		"insn 3: R1 invalid mem access 'scalar'":                    "invalid-mem-access",
		"R10 !read_ok":                                              "read_ok",
		"insn 5: invalid indirect read from stack off -8+0 size 16": "invalid-indirect-read-from-stack-off",
		"":                 "unknown",
		"Invalid argument": "invalid-argument",
	} {
		if got := Kind(in); got != want {
			t.Errorf("Kind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMessagePrefersFirstErrorLine(t *testing.T) {
	r := loadcheck.Record{
		Detail:         "insn 3: arithmetic, helper calls, or other operations that can invalidate it.",
		VerifierErrors: []string{"insn 3: R1 invalid mem access 'scalar'", "insn 3: arithmetic, helper calls, or other operations that can invalidate it."},
	}
	if got, want := Message(r), "insn 3: R1 invalid mem access 'scalar'"; got != want {
		t.Errorf("Message = %q, want %q", got, want)
	}
	r.VerifierErrors = nil
	if got := Message(r); got != r.Detail {
		t.Errorf("Message without VerifierErrors = %q, want Detail", got)
	}
}

func TestHarnessLimit(t *testing.T) {
	tests := []struct {
		name   string
		detail string
		errs   []string
		want   string
	}{
		{"spin lock map", "insn 5: map 'map_spin_lock' has to have BTF in order to use bpf_spin_lock", nil, loadcheck.ReasonNeedsBTF},
		{"timer map", "x", []string{"insn 5: map 'timer_map' has to have BTF in order to use bpf_timer"}, loadcheck.ReasonNeedsBTF},
		{"arg tag", "Arg#0 type PTR in subprog_mem_arg() is not supported yet.", nil, loadcheck.ReasonNeedsBTF},
		{"func info", "number of funcs in func_info doesn't match number of subprogs", nil, loadcheck.ReasonBTFUnsupported},
		{"arena", "arena must be set via map_extra or mmap", nil, loadcheck.ReasonNeedsArena},
		{"verifier", "insn 12: R3 invalid mem access 'scalar'", nil, ""},
	}
	for _, tt := range tests {
		r := loadcheck.Record{Verdict: loadcheck.VerdictAbsent, Detail: tt.detail, VerifierErrors: tt.errs}
		got, ok := HarnessLimit(r)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("%s: HarnessLimit = %q, %v", tt.name, got, ok)
		}
		cell := Cell(r)
		if tt.want != "" && cell != InconclusivePrefix+tt.want {
			t.Errorf("%s: cell %q", tt.name, cell)
		}
		if tt.want == "" && !strings.HasPrefix(cell, RejectedPrefix) {
			t.Errorf("%s: cell %q", tt.name, cell)
		}
	}
}

func TestHelpers(t *testing.T) {
	recs, err := Read(strings.NewReader(`{"suite":"helper-target","feature":"helper:fentry:bind","kernel":"6.1","errno":22,"verdict":"absent","detail":"x"}
{"suite":"helper-target","feature":"helper:fentry:ktime_get_ns","kernel":"6.1","errno":13,"verdict":"present"}
{"suite":"helper-target","feature":"helper:lsm:get_func_ip","kernel":"6.1","errno":524,"verdict":"present"}
{"suite":"selftests","feature":"a.bpf.o:ok","kernel":"6.1","loaded":true,"verdict":"present"}
`))
	if err != nil {
		t.Fatal(err)
	}
	kernels := []Kernel{{"5.10", "5.10.270"}, {"6.1", "6.1.194"}}
	got := string(Helpers(kernels, map[string][]loadcheck.Record{"6.1": recs}))
	want := "#kind\thelper\t5.10.270\t6.1.194\n" +
		"fentry\tbind\t-\tn\n" +
		"fentry\tktime_get_ns\t-\ty\n" +
		"lsm\tget_func_ip\t-\tn\n"
	if got != want {
		t.Errorf("helpers:\n%q\nwant\n%q", got, want)
	}
	if h := Helpers(kernels, map[string][]loadcheck.Record{}); h != nil {
		t.Errorf("no probes gave %q, want nil", h)
	}
}
