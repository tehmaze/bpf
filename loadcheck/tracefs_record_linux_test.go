package loadcheck

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// tracefsEvents are the tracepoints whose format files the tracepoint
// contexts of package ebpf/ctx are checked against.
var tracefsEvents = []string{
	"raw_syscalls/sys_enter",
	"raw_syscalls/sys_exit",
	"syscalls/sys_enter_openat",
	"syscalls/sys_exit_openat",
	"syscalls/sys_enter_execve",
	"syscalls/sys_enter_write",
	"syscalls/sys_enter_connect",
	"sched/sched_process_exec",
	"sched/sched_process_fork",
	"sched/sched_process_exit",
	"sched/sched_switch",
	"task/task_rename",
}

// tracefsRoot returns the directory that holds events/, mounting tracefs, or
// debugfs, when neither is mounted.
func tracefsRoot(t *testing.T) string {
	t.Helper()
	for _, dir := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(filepath.Join(dir, "events")); err == nil {
			return dir
		}
	}
	if err := os.MkdirAll("/sys/kernel/tracing", 0o755); err == nil {
		if err := unix.Mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, ""); err == nil {
			return "/sys/kernel/tracing"
		}
	}
	if err := unix.Mount("debugfs", "/sys/kernel/debug", "debugfs", 0, ""); err != nil && !errors.Is(err, unix.EBUSY) {
		t.Skipf("neither tracefs nor debugfs can be mounted: %v", err)
	}
	dir := "/sys/kernel/debug/tracing"
	if _, err := os.Stat(filepath.Join(dir, "events")); err != nil {
		t.Skipf("no tracing directory: %v", err)
	}
	return dir
}

// TestRecordTracefsFormats copies the format files of tracefsEvents to
// $LOADCHECK_DUMP_LOGS/tracefs/<category>/<name>/format, where the
// coordinator collects them into ebpf/ctx/testdata/tracefs/<kernel series>.
// Events that this kernel lacks are skipped.
func TestRecordTracefsFormats(t *testing.T) {
	out := os.Getenv("LOADCHECK_DUMP_LOGS")
	if out == "" {
		t.Skip("LOADCHECK_DUMP_LOGS is not set")
	}
	root := tracefsRoot(t)
	wrote := 0
	for _, ev := range tracefsEvents {
		b, err := os.ReadFile(filepath.Join(root, "events", ev, "format"))
		if err != nil {
			t.Logf("skipping %s: %v", ev, err)
			continue
		}
		dst := filepath.Join(out, "tracefs", filepath.FromSlash(ev), "format")
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			t.Fatal(err)
		}
		wrote++
	}
	t.Logf("wrote %d of %d format files from %s", wrote, len(tracefsEvents), root)
	if wrote == 0 {
		t.Error("no format file could be read")
	}
}
