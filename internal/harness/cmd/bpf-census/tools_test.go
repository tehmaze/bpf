package main

import (
	"slices"
	"testing"
)

func TestToolRows(t *testing.T) {
	j := job{source: "tools/demo", object: "/o/demo.bpf.o", kernel: "6.1", notes: "n", load: -1}
	in := `{"programs": [
		{"name": "a", "type": "xdp", "results": [{"kernel": "6.1", "verdict": "accepted"}]},
		{"name": "b", "type": "kprobe", "results": [{"kernel": "6.1", "verdict": "refused",
			"reason": "bad\taccess", "insn": 3, "line": {"file": "b.c", "line": 7}}]},
		{"name": "c", "type": "tracing", "results": [{"kernel": "6.1", "verdict": "unverified",
			"reason": "no type", "missing": ["kernel BTF", "attach target"]}]}
	]}`

	got, err := toolRows(j, []byte(in), map[string]bool{"a": true})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"tools/demo\tdemo.bpf.o\ta\txdp\t6.1\tverified\t\tn; '?' section: the loader skips it unless asked\t",
		"tools/demo\tdemo.bpf.o\tb\tkprobe\t6.1\trefused by the verifier\tbad access\tn; at insn 3; b.c:7\t",
		"tools/demo\tdemo.bpf.o\tc\ttracing\t6.1\tunverified\tno type [missing: kernel BTF, attach target]\tn\t",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows:\n%q\nwant:\n%q", got, want)
	}

	if _, err := toolRows(j, []byte(`{"programs": [{"results": [{"verdict": "maybe"}]}]}`), nil); err == nil {
		t.Error("an unknown verdict gave no error")
	}
}
