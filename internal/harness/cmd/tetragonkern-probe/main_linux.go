// Command tetragonkern-probe reads the kernel facts of a lint profile. It runs
// in a booted linux guest, started by tetragonkern-record, and exits with an
// error elsewhere.
//
// It reads available_filter_functions and available_events from tracefs,
// error_injection/list from debugfs, and writes three files to /tmp/kern, one
// sorted name per line: functions, events and errinj. A kernel without
// CONFIG_FUNCTION_ERROR_INJECTION has no error-injection list; errinj is then
// empty. A missing function or event list is an error.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
		pick      func(string) string
		sources   []string
		mandatory bool
	}{
		{"functions", filterFunction, []string{"/sys/kernel/tracing/available_filter_functions", "/sys/kernel/debug/tracing/available_filter_functions"}, true},
		{"events", event, []string{"/sys/kernel/tracing/available_events", "/sys/kernel/debug/tracing/available_events"}, true},
		{"errinj", injectable, []string{"/sys/kernel/debug/error_injection/list"}, false},
	}

	for _, j := range jobs {
		list, err := read(j.sources, j.pick)

		switch {
		case err == nil:
		case !j.mandatory && errors.Is(err, os.ErrNotExist):
			list = nil
			_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: %s: not present, writing an empty list\n", j.out)
		default:
			return fmt.Errorf("%s: %w", j.out, err)
		}

		if j.mandatory && len(list) == 0 {
			return fmt.Errorf("%s: %s is empty", j.out, j.sources[0])
		}

		data := strings.Join(list, "\n")
		if len(list) > 0 {
			data += "\n"
		}

		if err := os.WriteFile(filepath.Join(outDir, j.out), []byte(data), 0o644); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: %s: %d names\n", j.out, len(list))
	}

	return nil
}

func mount(fstype, target string) {
	if err := syscall.Mount(fstype, target, fstype, 0, ""); err != nil && !errors.Is(err, syscall.EBUSY) {
		_, _ = fmt.Fprintf(os.Stderr, "tetragonkern-probe: mount %s: %v\n", target, err)
	}
}

// read returns the names of the first source that opens.
func read(sources []string, pick func(string) string) ([]string, error) {
	var first error

	for _, p := range sources {
		f, err := os.Open(p)
		if err != nil {
			if first == nil {
				first = err
			}

			continue
		}

		list, err := names(f, pick)
		_ = f.Close()

		return list, err
	}

	return nil, first
}
