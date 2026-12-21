//go:build linux

package loadcheck

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/support/kernel"
)

// This file gives the tests of package loadcheck_test (the oracles) access to
// the shared seccomp and system call probes.

// RunSeccompProbe runs the seccomp part of [Probe] alone.
func RunSeccompProbe(ctx context.Context) ([]ProbeResult, *kernel.Set, error) {
	p := newProber(ctx, ProbeOptions{})
	if err := p.probeSeccompPart(); err != nil {
		return nil, nil, err
	}
	return p.report.Results, p.b.Set(), nil
}

// RunSyscallProbe runs the system call part of [Probe] alone with a method.
func RunSyscallProbe(ctx context.Context, method SyscallMethod) ([]ProbeResult, *kernel.Set, error) {
	p := newProber(ctx, ProbeOptions{Syscalls: method})
	if err := p.probeSyscallsPart(); err != nil {
		return nil, nil, err
	}
	return p.report.Results, p.b.Set(), nil
}

// SeccompEvidence returns the raw evidence of the seccomp and system call
// probes of this kernel as the files of testdata/probe-seccomp/<kernel>:
// the list of actions, the system call events of tracefs and the entry
// point symbols of kallsyms (names only: no addresses, no other symbols),
// and the results the probes made of them.
func SeccompEvidence(ctx context.Context) (map[string][]byte, error) {
	files := map[string][]byte{}
	if raw, err := os.ReadFile(seccompActionsPath); err == nil {
		files["actions_avail.txt"] = raw
	}
	arch, ok := archOf(goArchName())
	if !ok {
		return nil, fmt.Errorf("no system call table for %s", goArchName())
	}
	events, _, err := readTracefsEvents()
	if err != nil {
		return nil, err
	}
	var names []string
	for n := range events {
		names = append(names, "sys_enter_"+n)
	}
	files["tracefs_events.txt"] = lines(names)
	syms, err := readKallsyms(arch)
	if err != nil {
		return nil, err
	}
	var strong, weak []string
	for n, k := range syms {
		if k == symStrong {
			strong = append(strong, n)
		} else {
			weak = append(weak, n)
		}
	}
	files["kallsyms_strong.txt"], files["kallsyms_weak.txt"] = lines(strong), lines(weak)

	res, _, err := RunSeccompProbe(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range res {
		out = append(out, fmt.Sprintf("%s %s %d", r.Key, r.State, int(r.Errno)))
	}
	files["seccomp.txt"] = lines(out)
	for _, m := range []SyscallMethod{SyscallTracefs, SyscallKallsyms} {
		res, _, err := RunSyscallProbe(ctx, m)
		if err != nil {
			return nil, err
		}
		out = out[:0]
		for _, r := range res {
			out = append(out, r.Key+" "+r.State.String())
		}
		files["syscalls_"+m.String()+".txt"] = lines(out)
	}
	return files, nil
}

// lines sorts and joins names, one per line.
func lines(names []string) []byte {
	names = slices.Clone(names)
	sort.Strings(names)
	if len(names) == 0 {
		return nil
	}
	return []byte(strings.Join(names, "\n") + "\n")
}

// SyscallTable returns the names of the system calls of the running
// architecture that the probe looks at, with whether the table says the
// kernel never implements them.
func SyscallTable() map[string]bool {
	m := map[string]bool{}
	if arch, ok := archOf(goArchName()); ok {
		for _, c := range since.Syscalls(arch) {
			m[c.Name] = c.Never
		}
	}
	return m
}
