// Command tetragonkern-probe reads the kernel facts of a lint profile. It runs
// in a booted linux guest, started by tetragonkern-record, and exits with an
// error elsewhere.
//
// It reads available_filter_functions and available_events from tracefs,
// error_injection/list and kprobes/blacklist from debugfs, and writes their raw
// content to /tmp/kern as functions, events, errinj and blacklist; the host
// parses them. A kernel without CONFIG_FUNCTION_ERROR_INJECTION has no
// error-injection list, and one without a kprobe blacklist has none either;
// those files are then empty. A missing function or event list is an error.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const outDir = "/tmp/kern"

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "tetragonkern-probe:", err)
		os.Exit(1)
	}
}

func run() error {
	// The init mounts both; try again in case it did not and accept a mount
	// that is already there.
	mount("tracefs", "/sys/kernel/tracing")
	mount("debugfs", "/sys/kernel/debug")

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	jobs := []struct {
		out       string
		sources   []string
		mandatory bool
	}{
		{"functions", []string{"/sys/kernel/tracing/available_filter_functions", "/sys/kernel/debug/tracing/available_filter_functions"}, true},
		{"events", []string{"/sys/kernel/tracing/available_events", "/sys/kernel/debug/tracing/available_events"}, true},
		{"errinj", []string{"/sys/kernel/debug/error_injection/list"}, false},
		{"blacklist", []string{"/sys/kernel/debug/kprobes/blacklist"}, false},
	}

	for _, j := range jobs {
		data, err := read(j.sources)

		switch {
		case err == nil:
		case !j.mandatory && errors.Is(err, os.ErrNotExist):
			data = nil
			_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: %s: not present, writing an empty file\n", j.out)
		default:
			return fmt.Errorf("%s: %w", j.out, err)
		}

		if j.mandatory && len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("%s: %s is empty", j.out, j.sources[0])
		}

		if err := os.WriteFile(filepath.Join(outDir, j.out), data, 0o644); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: %s: %d bytes\n", j.out, len(data))
	}

	return nil
}

func mount(fstype, target string) {
	if err := syscall.Mount(fstype, target, fstype, 0, ""); err != nil && !errors.Is(err, syscall.EBUSY) {
		_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: mount %s: %v\n", target, err)
	}
}

// read returns the raw content of the first source that opens.
func read(sources []string) ([]byte, error) {
	var first error

	for _, p := range sources {
		data, err := os.ReadFile(p)
		if err != nil {
			if first == nil {
				first = err
			}

			if errors.Is(err, os.ErrNotExist) {
				continue
			}
		}

		return data, err
	}

	return nil, first
}
