package seccomp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/testenv"
)

// sdSame reports the first call on which two policies differ, over every
// number of every architecture (the tables, and a few more).
func sdSame(a, b *Policy) (string, bool) {
	arches := append(append([]Arch{ArchRISCV64}, a.Arches...), b.Arches...)

	for i, arch := range arches {
		if slices.Contains(arches[:i], arch) {
			continue
		}

		for _, nr := range sdProbe(arch) {
			d := sdData(arch, nr)

			x, y := a.Evaluate(arch, d), b.Evaluate(arch, d)
			if x != y {
				name, _ := arch.SyscallName(nr)

				return fmt.Sprintf("%v nr %d (%s): %v vs %v", arch, nr, name, x, y), false
			}
		}
	}

	return "", true
}

func fixtureUnits(t testing.TB) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/systemd/units/*.conf")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixture units: %v", err)
	}

	var out []string

	for _, f := range files {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".conf"))
	}

	return out
}

// TestSystemdRoundTripFixtures decodes every fixture unit under every
// pinned release, encodes the policy back and decodes that again: the two
// policies must agree on every call.
func TestSystemdRoundTripFixtures(t *testing.T) {
	testenv.SkipUnderRace(t)
	type table struct {
		rel   int
		build string
	}

	var tables []table

	for _, rel := range SystemdReleases() {
		tables = append(tables, table{rel, ""})

		for _, b := range SystemdBuilds(rel) {
			tables = append(tables, table{rel, b})
		}
	}

	for _, tb := range tables {
		rel := tb.rel

		for _, native := range []Arch{ArchX86_64, ArchAARCH64} {
			if native == ArchAARCH64 && rel != 252 && rel != 259 {
				continue
			}

			for _, unit := range fixtureUnits(t) {
				conf, since := readUnit(t, unit)
				// The "since" of a unit is the first release that has what
				// it uses. A release without an oracle row is read from its
				// sources, where the unit may be older than that, so those
				// releases run every unit.
				if since > rel && slices.Contains(oracleReleases(t), rel) {
					continue
				}

				name := fmt.Sprintf("v%d%s/%v/%s", rel, tb.build, native, unit)

				t.Run(name, func(t *testing.T) {
					opts := SystemdOptions{Release: rel, Build: tb.build, Native: native}

					p, err := ParseSystemd([]byte(conf), opts)
					if err != nil {
						t.Fatal(err)
					}

					for _, groups := range []bool{false, true} {
						if groups && native != ArchX86_64 {
							continue
						}

						opts.Groups = groups

						out, err := p.MarshalSystemd(opts)
						if err != nil {
							t.Fatalf("groups=%v: %v", groups, err)
						}

						q, err := ParseSystemd(out, opts)
						if err != nil {
							t.Fatalf("groups=%v: reparse: %v\n%s", groups, err, out)
						}

						if diff, ok := sdSame(p, q); !ok {
							t.Fatalf("groups=%v: round trip differs at %s\n%s", groups, diff, out)
						}
					}
				})
			}
		}
	}
}

func TestSystemdGroupAPI(t *testing.T) {
	rels := SystemdReleases()
	if len(rels) < 6 || rels[0] != 245 {
		t.Fatalf("releases %v", rels)
	}

	for _, r := range rels {
		gs, err := SystemdGroups(r)
		if err != nil || len(gs) < 25 {
			t.Fatalf("v%d: %d groups, %v", r, len(gs), err)
		}

		names, err := SystemdGroup(r, "@system-service")
		if err != nil || len(names) < 200 {
			t.Fatalf("v%d @system-service: %d names, %v", r, len(names), err)
		}
	}

	if _, err := SystemdGroups(244); !errors.Is(err, ErrSystemdRelease) {
		t.Errorf("release 244: %v", err)
	}

	if _, err := SystemdGroup(252, "@nope"); !errors.Is(err, ErrSystemdGroup) {
		t.Errorf("unknown group: %v", err)
	}

	if a, err := SystemdGroup(0, "@mount"); err != nil || len(a) == 0 {
		t.Errorf("release 0: %v %v", a, err)
	}
}

func TestSystemdSemantics(t *testing.T) {
	type call struct {
		arch Arch
		name string
		want Action
	}

	const ar = ArchX86_64

	tests := []struct {
		name  string
		rel   int
		conf  string
		calls []call
	}{
		{"deny list kills", 252, "SystemCallFilter=~mount", []call{{ar, "mount", ActKillProcess}, {ar, "read", ActAllow}}},
		{"deny list errno", 252, "SystemCallFilter=~mount\nSystemCallErrorNumber=EPERM", []call{{ar, "mount", ActErrno(1)}}},
		{"per word errno", 252, "SystemCallFilter=~mount:EACCES ptrace", []call{{ar, "mount", ActErrno(13)}, {ar, "ptrace", ActKillProcess}}},
		{"kill suffix", 249, "SystemCallFilter=~mount:kill\nSystemCallErrorNumber=EPERM", []call{{ar, "mount", ActKillProcess}}},
		{"plain line re-allows in a deny list", 252, "SystemCallFilter=~mount ptrace\nSystemCallFilter=mount", []call{{ar, "mount", ActAllow}, {ar, "ptrace", ActKillProcess}}},
		{"allow list has @default", 252, "SystemCallFilter=read", []call{{ar, "read", ActAllow}, {ar, "execve", ActAllow}, {ar, "mount", ActKillProcess}}},
		{"allow list removal", 252, "SystemCallFilter=@basic-io\nSystemCallFilter=~read", []call{{ar, "read", ActKillProcess}, {ar, "write", ActAllow}}},
		{"allow list errno entry", 252, "SystemCallFilter=@basic-io\nSystemCallFilter=~read:EIO", []call{{ar, "read", ActErrno(5)}}},
		{"v245 allow list errno entry removes", 245, "SystemCallFilter=@basic-io\nSystemCallFilter=~read:EIO", []call{{ar, "read", ActKillProcess}}},
		{"reset decides the mode again", 252, "SystemCallFilter=read\nSystemCallFilter=\nSystemCallFilter=~mount", []call{{ar, "mount", ActKillProcess}, {ar, "open", ActAllow}}},
		{"allow list ENOSYS from v255", 255, "SystemCallFilter=read\nSystemCallErrorNumber=EPERM", []call{{ar, "mount", ActErrno(1)}, {ar, "read", ActAllow}}},
		{"unknown numbers fail with the error before v255", 252, "SystemCallFilter=read\nSystemCallErrorNumber=EPERM", []call{{ar, "mount", ActErrno(1)}}},
		{"log list", 252, "SystemCallLog=ptrace", []call{{ar, "ptrace", ActLog}, {ar, "read", ActAllow}}},
		{"log beats nothing, errno beats log", 252, "SystemCallFilter=~ptrace:EPERM\nSystemCallLog=ptrace read", []call{{ar, "ptrace", ActErrno(1)}, {ar, "read", ActLog}}},
		{"log ~ list", 252, "SystemCallLog=~read", []call{{ar, "read", ActAllow}, {ar, "write", ActLog}}},
		{"architectures kill others", 252, "SystemCallArchitectures=native", []call{{ArchI386, "read", ActKillThread}, {ar, "read", ActAllow}}},
		{"write exempt from v256", 256, "SystemCallFilter=read", []call{{ar, "write", ActAllow}}},
		{"write not exempt in v255", 255, "SystemCallFilter=read", []call{{ar, "write", ActKillProcess}}},
		{"write cannot be denied from v256", 257, "SystemCallFilter=~write", []call{{ar, "write", ActAllow}}},
		{"continuation and comments", 252, "# c\nSystemCallFilter=~mount \\\n  ptrace\n; x\n", []call{{ar, "ptrace", ActKillProcess}, {ar, "mount", ActKillProcess}}},
		{"other sections are ignored", 252, "[Unit]\nSystemCallFilter=~mount\n[Service]\nSystemCallFilter=~ptrace", []call{{ar, "mount", ActAllow}, {ar, "ptrace", ActKillProcess}}},
		{"socket section", 252, "[Socket]\nSystemCallFilter=~ptrace", []call{{ar, "ptrace", ActKillProcess}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseSystemd([]byte(tt.conf), SystemdOptions{Release: tt.rel})
			if err != nil {
				t.Fatal(err)
			}

			for _, c := range tt.calls {
				nr, ok := c.arch.Syscall(c.name)
				if !ok {
					t.Fatalf("no %s on %v", c.name, c.arch)
				}

				if got := p.Evaluate(c.arch, &Data{NR: nr, Arch: c.arch.AuditArch()}); got != c.want {
					t.Errorf("%v %s: got %v, want %v", c.arch, c.name, got, c.want)
				}
			}
		})
	}
}

func TestSystemdParseErrorsAndWarnings(t *testing.T) {
	var warns []string

	opts := SystemdOptions{Release: 252, Warn: func(line int, msg string) { warns = append(warns, fmt.Sprintf("%d %s", line, msg)) }}

	conf := "SystemCallFilter=~@nope bogus read:EPERM\nSystemCallFilter=~x:BAD\nSystemCallErrorNumber=0\nSystemCallErrorNumber=EWHAT\nSystemCallArchitectures=sparc99\nSystemCallFilter=\nSystemCallFilter=~ptrace:EPERM\n"
	if _, err := ParseSystemd([]byte(conf), opts); err != nil {
		t.Fatal(err)
	}

	if len(warns) < 6 {
		t.Errorf("expected warnings, got %q", warns)
	}

	opts.Strict = true
	if _, err := ParseSystemd([]byte(conf), opts); err == nil {
		t.Error("strict mode accepted warnings")
	}

	// SystemCallLog= does not exist in 245.
	opts = SystemdOptions{Release: 245, Strict: true}
	if _, err := ParseSystemd([]byte("SystemCallLog=ptrace"), opts); err == nil {
		t.Error("v245 accepted SystemCallLog=")
	}

	if _, err := ParseSystemd([]byte("SystemCallFilter=read"), SystemdOptions{Release: 244}); !errors.Is(err, ErrSystemdRelease) {
		t.Errorf("release 244: %v", err)
	}

	if _, err := ParseSystemd([]byte("[Service"), SystemdOptions{}); err == nil {
		t.Error("accepted a broken section header")
	}

	if _, err := ParseSystemd(nil, SystemdOptions{Native: ArchX32 + 1}); err == nil {
		t.Error("accepted an unknown native architecture")
	}
}

func TestSystemdEncode(t *testing.T) {
	read := Rule{Syscall: "read", Action: ActAllow}

	t.Run("allow list", func(t *testing.T) {
		p := &Policy{
			DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64, ArchI386, ArchX32},
			Rules: []Rule{read, {Syscall: "write", Action: ActAllow}, {Syscall: "openat", Action: ActAllow}},
		}

		out, err := p.MarshalSystemd(SystemdOptions{Release: 252, Comment: "test"})
		if err != nil {
			t.Fatal(err)
		}

		s := string(out)
		for _, want := range []string{"# test\n[Service]\n", "SystemCallFilter=\n", "SystemCallFilter=openat read write\n", "SystemCallErrorNumber=EPERM\n"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q in\n%s", want, s)
			}
		}
	})

	t.Run("deny list with groups", func(t *testing.T) {
		mount, _ := SystemdGroup(252, "@mount")

		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32}}
		for _, n := range mount {
			p.Rules = append(p.Rules, Rule{Syscall: n, Action: ActErrno(1)})
		}

		out, err := p.MarshalSystemd(SystemdOptions{Release: 252, Groups: true, NoReset: true})
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(out), "SystemCallFilter=~@mount\n") || strings.Contains(string(out), "=\n") {
			t.Errorf("got\n%s", out)
		}
	})

	t.Run("not representable", func(t *testing.T) {
		base := func() *Policy {
			return &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32}}
		}

		cases := map[string]func(*Policy){
			"conditions": func(p *Policy) {
				p.Rules = []Rule{{Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 2}}}}
			},
			"kill thread":   func(p *Policy) { p.Rules = []Rule{{Syscall: "mount", Action: ActKillThread}} },
			"trap":          func(p *Policy) { p.Rules = []Rule{{Syscall: "mount", Action: ActTrap}} },
			"notify":        func(p *Policy) { p.Rules = []Rule{{Syscall: "mount", Action: ActNotify}} },
			"write denied":  func(p *Policy) { p.Rules = []Rule{{Syscall: "write", Action: ActErrno(1)}} },
			"one arch only": func(p *Policy) { p.Rules = []Rule{{Syscall: "mount", Action: ActErrno(1), Arches: []Arch{ArchI386}}} },
			"errno range":   func(p *Policy) { p.Rules = []Rule{{Syscall: "mount", Action: ActErrno(5000)}} },
			"foreign arch":  func(p *Policy) { p.Arches = []Arch{ArchAARCH64} },
			"native killed": func(p *Policy) { p.Arches = []Arch{ArchI386}; p.BadArchAction = ActKillThread },
			"bad arch": func(p *Policy) {
				p.Arches = []Arch{ArchX86_64}
				p.BadArchAction = ActErrno(1)
			},
		}

		for name, mod := range cases {
			t.Run(name, func(t *testing.T) {
				p := base()
				mod(p)

				_, err := p.MarshalSystemd(SystemdOptions{Release: 257})
				if !errors.Is(err, ErrNotRepresentable) {
					t.Fatalf("got %v, want ErrNotRepresentable", err)
				}
			})
		}
	})

	t.Run("lossy never widens", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32}, Rules: []Rule{
			{Syscall: "socket", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 2}}},
			{Syscall: "mount", Action: ActKillThread},
			{Syscall: "ptrace", Action: ActNotify},
			{Syscall: "unshare", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}},
		}}

		out, err := p.MarshalSystemd(SystemdOptions{Release: 257, Lossy: true})
		if err != nil {
			t.Fatal(err)
		}

		q, err := ParseSystemd(out, SystemdOptions{Release: 257})
		if err != nil {
			t.Fatal(err)
		}

		for _, n := range []string{"socket", "mount", "ptrace"} {
			nr, _ := ArchX86_64.Syscall(n)
			if q.Evaluate(ArchX86_64, &Data{NR: nr, Arch: ArchX86_64.AuditArch()}).Kind() == ActAllow {
				t.Errorf("lossy output allows %s:\n%s", n, out)
			}
		}

		// A kill-process for other architectures would become systemd's
		// kill-thread, which kills less, so it stays an error.
		p = &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, BadArchAction: ActKillProcess}
		if _, err := p.MarshalSystemd(SystemdOptions{Release: 257, Lossy: true}); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("lossy kill-process bad arch: %v", err)
		}

		// An errno for other architectures may become kill-thread.
		p = &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, BadArchAction: ActErrno(1)}
		if _, err := p.MarshalSystemd(SystemdOptions{Release: 257, Lossy: true}); err != nil {
			t.Errorf("lossy errno bad arch: %v", err)
		}

		// Denying write stays an error even then.
		p = &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32}, Rules: []Rule{{Syscall: "write", Action: ActErrno(1)}}}
		if _, err := p.MarshalSystemd(SystemdOptions{Release: 257, Lossy: true}); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("lossy write deny: %v", err)
		}
	})

	t.Run("architectures", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, BadArchAction: ActKillThread,
			Rules: []Rule{{Syscall: "mount", Action: ActErrno(1)}}}

		out, err := p.MarshalSystemd(SystemdOptions{Release: 257})
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(out), "SystemCallArchitectures=native\n") {
			t.Errorf("got\n%s", out)
		}
	})

	t.Run("log", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32},
			Rules: []Rule{{Syscall: "ptrace", Action: ActLog}}}

		out, err := p.MarshalSystemd(SystemdOptions{Release: 257})
		if err != nil || !strings.Contains(string(out), "SystemCallLog=ptrace\n") {
			t.Fatalf("%v\n%s", err, out)
		}

		if _, err := p.MarshalSystemd(SystemdOptions{Release: 245}); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("v245 log: %v", err)
		}
	})

	t.Run("old releases", func(t *testing.T) {
		// Two errnos in an allow list need the suffix of v249.
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64, ArchI386, ArchX32},
			Rules: []Rule{read, {Syscall: "mount", Action: ActErrno(2)}}}
		if _, err := p.MarshalSystemd(SystemdOptions{Release: 245}); !errors.Is(err, ErrNotRepresentable) {
			t.Errorf("v245: %v", err)
		}

		if _, err := p.MarshalSystemd(SystemdOptions{Release: 249}); err != nil {
			t.Errorf("v249: %v", err)
		}
	})
}

// TestSystemdKernelOption: systemd ignores the names its libseccomp lacks.
func TestSystemdKernelOption(t *testing.T) {
	opts := SystemdOptions{Release: 257, Kernel: bpf.KernelVersion{Major: 5, Minor: 4}}

	p, err := ParseSystemd([]byte("SystemCallFilter=~openat2"), opts)
	if err != nil {
		t.Fatal(err)
	}

	nr, _ := ArchX86_64.Syscall("openat2")
	if got := p.Evaluate(ArchX86_64, &Data{NR: nr, Arch: ArchX86_64.AuditArch()}); got != ActAllow {
		t.Errorf("openat2 on an old libseccomp: %v", got)
	}

	// Denying it then cannot be written.
	q := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchI386, ArchX32}, Rules: []Rule{{Syscall: "openat2", Action: ActErrno(1)}}}
	if _, err := q.MarshalSystemd(opts); !errors.Is(err, ErrNotRepresentable) {
		t.Errorf("deny of an unknown call: %v", err)
	}
}

var _ = os.Stat
