package main

import (
	"strings"
	"testing"
)

const (
	symdata  = "../../../kernel/symbols/testdata"
	lintdata = "../../lint/testdata"
)

func TestLint(t *testing.T) {
	synth := []string{"lint", "-kernel-profile", symdata + "/synthetic.json.gz", "-features", "mainline-6.12"}
	with := func(extra ...string) []string { return append(append([]string{}, synth...), extra...) }

	tests := []struct {
		name    string
		args    []string
		code    int
		stdout  []string
		stderr  []string
		noStdio []string // must not appear in stdout
	}{
		{
			name: "clean policy", args: with(lintdata + "/ok.yaml"), code: exitOK,
		},
		{
			name: "missing kprobe symbol", args: with(lintdata + "/missing-kprobe.yaml"), code: exitOK,
			stdout: []string{`warning missing-kprobe/kprobe no_such_function: cannot tell: function "no_such_function" is not in the kernel profile`, "recorded modules: nf_tables, xfs"},
		},
		{
			name: "missing tracepoint", args: with(lintdata + "/missing-tracepoint.yaml"), code: exitOK,
			stdout: []string{"warning missing-tracepoint/tracepoint sched/no_such_event: cannot tell: tracepoint sched:no_such_event is not in the kernel profile"},
		},
		{
			name: "override target not injectable", args: with(lintdata + "/override-not-injectable.yaml"), code: exitError,
			stdout: []string{"is not on the kernel's error-injection list"},
		},
		{
			name: "warning hidden without -W", args: with(lintdata + "/ignore-missing.yaml"), code: exitOK,
			noStdio: []string{"warning"},
		},
		{
			name: "warning shown with -W", args: with("-W", lintdata+"/ignore-missing.yaml"), code: exitOK,
			stdout: []string{`warning ignore-missing/kprobe no_such_function: function "no_such_function" is not in the kernel profile; callNotFound ignores it`},
		},
		{
			name: "what cannot be told is shown without -W", args: with(lintdata + "/override-ok.yaml"), code: exitOK,
			stdout: []string{"warning override-ok: cannot tell: Override on a system call needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE"},
		},
		{
			name: "system call that arm64 programs do not make", code: exitOK,
			args:   []string{"lint", "-profile", "oracle-9-uek8-arm64", lintdata + "/arm64-open.yaml"},
			stdout: []string{"warning arm64-open/kprobe sys_open: cannot tell whether the hook ever runs", "they use sys_openat"},
		},
		{
			name: "features of another architecture", code: exitOK,
			args:   []string{"lint", "-profile", "oracle-9-uek8-arm64", "-features", "oracle-9-uek8", lintdata + "/override-ok.yaml"},
			stdout: []string{"warning override-ok: cannot tell: the features are those of a kernel for x86_64 and the kernel profile is for arm64"},
		},
		{
			name: "syscall override on a kernel that has it", code: exitOK,
			args:    []string{"lint", "-profile", "oracle-9-uek8", lintdata + "/override-ok.yaml"},
			noStdio: []string{"warning", "error"},
		},
		{
			name: "tracepoint index of a mainline kernel on EL9", code: exitError,
			args:   []string{"lint", "-profile", "centos-stream-9", lintdata + "/syscall-index.yaml"},
			stdout: []string{"error syscall-index/tracepoint raw_syscalls/sys_enter: argument index 4 is the field common_preempt_lazy_count on this kernel"},
		},
		{
			name: "tracepoint index of a mainline kernel on UEK8", code: exitOK,
			args:    []string{"lint", "-profile", "oracle-9-uek8", lintdata + "/syscall-index.yaml"},
			noStdio: []string{"warning", "error"},
		},
		{
			name: "function of a module that was not recorded", code: exitOK,
			args:   []string{"lint", "-profile", "centos-stream-9", lintdata + "/module-kprobe.yaml"},
			stdout: []string{`warning module-kprobe/kprobe xfs_file_open: cannot tell: function "xfs_file_open"`, "no modules were recorded"},
		},
		{
			name: "function of a module that was recorded", code: exitOK,
			args:    []string{"lint", "-profile", "oracle-9-uek8", lintdata + "/module-kprobe.yaml"},
			noStdio: []string{"warning", "error"},
		},
		{
			name: "arm64 kernel with its own features", code: exitOK,
			args:    []string{"lint", "-profile", "oracle-9-uek8-arm64", lintdata + "/ok.yaml"},
			noStdio: []string{"warning", "error"},
		},
		{
			name: "unknown features profile", code: exitUsage,
			args:   []string{"lint", "-profile", "oracle-10-uek8", "-features", "none", lintdata + "/ok.yaml"},
			stderr: []string{`unknown profile "none"`},
		},
		{
			name: "old features profile", args: []string{"lint", "-kernel-profile", symdata + "/synthetic.json.gz", "-features", "mainline-4.19", lintdata + "/sigkill.yaml"},
			code:   exitError,
			stdout: []string{"error sigkill: Sigkill/Signal needs bpf_send_signal"},
		},
		{
			name: "no kprobe-multi", args: []string{"lint", "-no-kprobe-multi", "-kernel-profile", symdata + "/synthetic.json.gz", "-features", "mainline-4.19", lintdata + "/ok.yaml"},
			code: exitOK,
		},
		{
			name: "one bad file among good ones", args: with(lintdata+"/ok.yaml", lintdata+"/override-not-injectable.yaml"), code: exitError,
			stdout: []string{"override-not-injectable"}, noStdio: []string{"ok/"},
		},
		{
			name: "unparsable policy", args: with("testdata/broken.yaml"), code: exitError,
			stdout: []string{"error"},
		},
		{
			name: "unknown embedded profile", args: []string{"lint", "-profile", "no-such-kernel", lintdata + "/ok.yaml"}, code: exitUsage,
			stderr: []string{"unknown kernel profile", "no-such-kernel"},
		},
		{
			name: "unknown features profile", args: []string{"lint", "-kernel-profile", symdata + "/synthetic.json.gz", "-features", "no-such-features", lintdata + "/ok.yaml"}, code: exitUsage,
			stderr: []string{"no-such-features"},
		},
		{
			name: "missing kernel file", args: []string{"lint", "-kernel-profile", "testdata/absent.json.gz", "-features", "mainline-6.12", lintdata + "/ok.yaml"}, code: exitUsage,
			stderr: []string{"absent.json.gz"},
		},
		{
			name: "kernel file that is not a profile", args: []string{"lint", "-kernel-profile", "testdata/one.yaml", "-features", "mainline-6.12", lintdata + "/ok.yaml"}, code: exitUsage,
			stderr: []string{"one.yaml"},
		},
		{
			name: "USDT probe without its binary", args: with(lintdata + "/usdt.yaml"), code: exitOK,
			stdout: []string{"warning usdt/usdt /usr/bin/app app:request: cannot tell whether the binary has this probe"},
		},
		{
			name: "USDT probe with a file that has no probes", code: exitError,
			args:   with("-binary", "/usr/bin/other="+symdata, "-binary", "/usr/bin/app=testdata/one.yaml", lintdata+"/usdt.yaml"),
			stdout: []string{"error usdt/usdt /usr/bin/app app:request: the probes of the binary cannot be read"},
		},
		{
			name: "binary without a path", args: with("-binary", "testdata/one.yaml", lintdata+"/usdt.yaml"), code: exitUsage,
			stderr: []string{`-binary "testdata/one.yaml" is not PATH=FILE`},
		},
		{
			name: "missing binary", args: with("-binary", "/usr/bin/app=testdata/absent", lintdata+"/usdt.yaml"), code: exitUsage,
			stderr: []string{"testdata/absent"},
		},
		{name: "no -profile", args: []string{"lint", lintdata + "/ok.yaml"}, code: exitUsage, stderr: []string{"-profile"}},
		{name: "no files", args: []string{"lint", "-profile", "x"}, code: exitUsage, stderr: []string{"no policy files"}},
		{name: "unknown flag", args: []string{"lint", "-bogus"}, code: exitUsage},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := exec(t, "", tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, stdout, stderr)
			}

			for _, w := range tc.stdout {
				if !strings.Contains(stdout, w) {
					t.Errorf("stdout lacks %q:\n%s", w, stdout)
				}
			}

			for _, w := range tc.noStdio {
				if strings.Contains(stdout, w) {
					t.Errorf("stdout has %q:\n%s", w, stdout)
				}
			}

			for _, w := range tc.stderr {
				if !strings.Contains(stderr, w) {
					t.Errorf("stderr lacks %q:\n%s", w, stderr)
				}
			}
		})
	}
}

func TestLintInUsage(t *testing.T) {
	_, stdout, _ := exec(t, "", "help")
	for _, w := range []string{"  lint ", "-profile NAME", "-kernel-profile FILE"} {
		if !strings.Contains(stdout, w) {
			t.Errorf("usage lacks %q", w)
		}
	}
}
