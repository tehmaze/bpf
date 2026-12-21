package seccomp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// FuzzSystemdDirectives: whatever text parses must encode (the model only
// builds what systemd can express, apart from a few corner cases that must
// fail cleanly) and decode back to the same policy.
func FuzzSystemdDirectives(f *testing.F) {
	testenv.SkipUnderRace(f)
	files, _ := filepath.Glob("testdata/systemd/units/*.conf")
	if len(files) == 0 {
		f.Fatal("no seed files match testdata/systemd/units/*.conf")
	}

	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}

		for i := range SystemdReleases() {
			f.Add(byte(i), byte(0), b)
		}
	}

	f.Fuzz(func(t *testing.T, relIdx, flags byte, data []byte) {
		rels := SystemdReleases()
		opts := SystemdOptions{
			Release: rels[int(relIdx)%len(rels)],
			Groups:  flags&1 != 0,
		}

		if b := SystemdBuilds(opts.Release); flags&8 != 0 && len(b) > 0 {
			opts.Build = b[0]
		}

		if flags&2 != 0 {
			opts.Native = ArchAARCH64
		}

		p, err := ParseSystemd(data, opts)
		if err != nil {
			return
		}

		out, err := p.MarshalSystemd(opts)
		if err != nil {
			if errors.Is(err, ErrNotRepresentable) {
				// Decoded policies are representable except where the
				// model and the encoder disagree; none is known.
				t.Fatalf("decoded policy not representable: %v\ninput:\n%s", err, data)
			}

			t.Fatal(err)
		}

		q, err := ParseSystemd(out, opts)
		if err != nil {
			t.Fatalf("reparse: %v\n%s", err, out)
		}

		if diff, ok := sdSame(p, q); !ok {
			t.Fatalf("round trip differs at %s\ninput:\n%s\noutput:\n%s", diff, data, out)
		}
	})
}

// FuzzSystemdPolicy: whatever policy encodes without ErrNotRepresentable
// must decode back to a policy that agrees on every named call.
func FuzzSystemdPolicy(f *testing.F) {
	f.Add(byte(2), byte(0), []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add(byte(5), byte(1), []byte{9, 9, 0, 0, 1, 1, 200, 3, 4})
	f.Add(byte(0), byte(3), []byte("systemd seccomp policy seed"))

	pool := []string{
		"read", "write", "openat", "close", "mount", "umount2", "ptrace", "socket", "execve", "exit_group",
		"chown", "fchown", "setuid", "clone", "unshare", "bpf", "perf_event_open", "kexec_load", "reboot",
		"swapon", "futex", "nanosleep", "getpid", "mmap", "munmap", "mprotect", "openat2", "statx", "io_uring_setup",
		"not_a_call",
	}

	actions := []Action{ActAllow, ActAllow, ActErrno(1), ActErrno(13), ActErrno(38), ActKillProcess, ActLog, ActKillThread, ActTrap}

	f.Fuzz(func(t *testing.T, relIdx, flags byte, data []byte) {
		rels := SystemdReleases()
		opts := SystemdOptions{
			Release: rels[int(relIdx)%len(rels)],
			Groups:  flags&1 != 0,
			Lossy:   flags&4 != 0,
		}

		if b := SystemdBuilds(opts.Release); flags&8 != 0 && len(b) > 0 {
			opts.Build = b[0]
		}

		arches := []Arch{ArchX86_64, ArchX32, ArchI386}
		if flags&2 != 0 {
			opts.Native = ArchAARCH64
			arches = []Arch{ArchAARCH64, ArchARM}
		}

		p := &Policy{DefaultAction: actions[0], Arches: arches}

		if len(data) > 0 {
			p.DefaultAction = actions[int(data[0])%len(actions)]
			data = data[1:]
		}

		for len(data) >= 2 {
			p.Rules = append(p.Rules, Rule{
				Syscall: pool[int(data[0])%len(pool)],
				Action:  actions[int(data[1])%len(actions)],
			})
			data = data[2:]
		}

		out, err := p.MarshalSystemd(opts)
		if err != nil {
			if !errors.Is(err, ErrNotRepresentable) {
				t.Fatal(err)
			}

			return
		}

		q, err := ParseSystemd(out, opts)
		if err != nil {
			t.Fatalf("reparse: %v\n%s", err, out)
		}

		// Agreement on every named call; lossy output may only be stricter.
		for _, a := range p.Arches {
			for n, nr := range a.Syscalls() {
				d := &Data{NR: nr, Arch: a.AuditArch()}
				want, got := p.Evaluate(a, d), q.Evaluate(a, d)

				switch {
				case want == got:
				case opts.Lossy && permits(got) <= permits(want):
				case opts.Release >= 255 && want.Kind() == ActErrnoBase && got == ActErrno(38):
				default:
					t.Fatalf("%v %s: policy %v, systemd %v\npolicy %+v\n%s", a, n, want, got, p, out)
				}
			}
		}
	})
}

// FuzzParseSystemdGroups: no listing may panic the parser, and a table it
// accepts has @default, lists only groups it can expand, and names every
// group it lists.
func FuzzParseSystemdGroups(f *testing.F) {
	files, _ := filepath.Glob("testdata/systemd/*/*/syscall-filter.txt")
	if len(files) == 0 {
		f.Fatal("no seed files match testdata/systemd/*/*/syscall-filter.txt")
	}

	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}

		f.Add(b)
	}

	f.Add([]byte("@default\n    @default\n"))
	f.Add([]byte("\x1b[1m@default\x1b[0m\n    \x1b[0mexecve\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		tab, err := ParseSystemdGroups(data)
		if err != nil {
			if !errors.Is(err, ErrSystemdGroups) {
				t.Fatalf("error does not wrap ErrSystemdGroups: %v", err)
			}

			return
		}

		groups := tab.Groups()
		if !slices.Contains(groups, "@default") {
			t.Fatalf("no @default in %v", groups)
		}

		for _, g := range groups {
			if _, err := tab.Group(g); err != nil {
				t.Fatalf("%s: %v", g, err)
			}
		}
	})
}
