package main

import (
	"strings"
	"testing"
)

const diffDir = lib + "/diff/"

func TestDiffCommand(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		out  []string
		err  string
	}{
		{
			name: "same",
			args: []string{"diff", diffDir + "size-equal.yaml", diffDir + "size-range.yaml"},
			code: exitOK,
			out:  []string{"no difference found over ", "not a proof"},
		},
		{
			name: "differs",
			args: []string{"diff", diffDir + "openat.yaml", diffDir + "openat-two-values.yaml"},
			code: exitError,
			out:  []string{"DIFFERS kprobe __x64_sys_openat: posted, action, killed, signal", `event: arg 1 (string) = "/etc/passwd"`, "A: spec.kprobes[0], not posted", "B: spec.kprobes[0], selector 0, posted, action Sigkill"},
		},
		{
			name: "verbose lists skips",
			args: []string{"diff", "-v", diffDir + "sock-curl.yaml", diffDir + "sock-wget.yaml"},
			code: exitError,
			out:  []string{"events generated for 1 hooks", "skipped: kprobe tcp_connect", "process.binary = \"/usr/bin/curl\""},
		},
		{
			name: "cap",
			args: []string{"diff", "-max", "2", diffDir + "size-equal.yaml", diffDir + "size-range.yaml"},
			code: exitOK,
			out:  []string{"stopped at 2 events"},
		},
		{name: "one file", args: []string{"diff", diffDir + "openat.yaml"}, code: exitUsage, err: "exactly two"},
		{name: "missing file", args: []string{"diff", diffDir + "nope.yaml", diffDir + "openat.yaml"}, code: exitUsage, err: "nope.yaml"},
		{name: "broken", args: []string{"diff", "testdata/broken.yaml", diffDir + "openat.yaml"}, code: exitUsage},
		{name: "bad release", args: []string{"diff", "-release", "v0", diffDir + "openat.yaml", diffDir + "openat.yaml"}, code: exitUsage, err: "-release"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := exec(t, "", tt.args...)
			if code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tt.code, out, errOut)
			}

			for _, want := range tt.out {
				if !strings.Contains(out, want) {
					t.Errorf("stdout lacks %q:\n%s", want, out)
				}
			}

			if !strings.Contains(errOut, tt.err) {
				t.Errorf("stderr lacks %q:\n%s", tt.err, errOut)
			}
		})
	}
}
