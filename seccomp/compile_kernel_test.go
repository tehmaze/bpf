package seccomp

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

func kver(major, minor uint16) bpf.KernelVersion {
	return bpf.KernelVersion{Major: major, Minor: minor}
}

func TestActionSince(t *testing.T) {
	for _, tc := range []struct {
		a    Action
		want bpf.KernelVersion
	}{
		{ActAllow, kver(3, 5)}, {ActKillThread, kver(3, 5)}, {ActTrap, kver(3, 5)},
		{ActErrno(7), kver(3, 5)}, {ActTrace(2), kver(3, 5)},
		{ActKillProcess, kver(4, 14)}, {ActLog, kver(4, 14)}, {ActNotify, kver(5, 0)},
	} {
		if got := ActionSince(tc.a); got != tc.want {
			t.Errorf("ActionSince(%v) = %v, want %v", tc.a, got, tc.want)
		}
	}
}

func TestFallbackError(t *testing.T) {
	p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "read", Action: ActNotify}}}
	for _, k := range []bpf.KernelVersion{kver(4, 19), kver(4, 14)} {
		_, err := p.CompileWith(CompileOptions{Kernel: k})
		if !errors.Is(err, ErrActionUnsupported) {
			t.Fatalf("kernel %v: err = %v", k, err)
		}
		for _, want := range []string{"NOTIFY", "5.0", k.String(), "read"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("kernel %v: error %q lacks %q", k, err, want)
			}
		}
		if _, err := p.EvaluateWith(ArchX86_64, &bpf.SeccompData{}, CompileOptions{Kernel: k}); !errors.Is(err, ErrActionUnsupported) {
			t.Errorf("EvaluateWith: %v", err)
		}
	}
	for _, k := range []bpf.KernelVersion{kver(5, 0), kver(6, 1), {}} {
		if _, err := p.CompileWith(CompileOptions{Kernel: k}); err != nil {
			t.Errorf("kernel %v: %v", k, err)
		}
	}
	// The default and bad-architecture actions count too.
	for _, q := range []*Policy{
		{DefaultAction: ActKillProcess, Arches: []Arch{ArchX86_64}},
		{DefaultAction: ActAllow, BadArchAction: ActLog, Arches: []Arch{ArchX86_64}},
	} {
		if _, err := q.CompileWith(CompileOptions{Kernel: kver(4, 13)}); !errors.Is(err, ErrActionUnsupported) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	if _, err := p.CompileWith(CompileOptions{ActionFallback: 9}); err == nil {
		t.Error("unknown fallback accepted")
	}
	if _, err := p.CompileWith(CompileOptions{UnknownSyscalls: 9}); err == nil {
		t.Error("unknown UnknownSyscalls mode accepted")
	}
}

func TestFallbackDowngrade(t *testing.T) {
	mk := func(def, bad, rule Action, rule2 Action) *Policy {
		return &Policy{
			DefaultAction: def, BadArchAction: bad, Arches: []Arch{ArchX86_64},
			Rules: []Rule{{Syscall: "read", Action: rule}, {Syscall: "write", Action: rule2}, {Syscall: "write", Action: ActErrno(3), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}}},
		}
	}
	p := mk(ActKillProcess, ActLog, ActNotify, ActLog)
	for _, tc := range []struct {
		k    bpf.KernelVersion
		want *Policy
	}{
		{kver(4, 13), mk(ActKillThread, ActKillThread, ActKillThread, ActKillThread)},
		{kver(4, 14), mk(ActKillProcess, ActLog, ActKillThread, ActLog)},
		{kver(4, 19), mk(ActKillProcess, ActLog, ActKillThread, ActLog)},
		{kver(5, 0), p},
		{bpf.KernelVersion{}, p},
	} {
		opts := CompileOptions{Kernel: tc.k, ActionFallback: FallbackDowngrade, ByteOrder: binary.LittleEndian}
		got, err := p.CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		want, err := tc.want.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("kernel %v: downgraded program differs from the one of the replaced policy", tc.k)
		}
		for _, nr := range []int32{0, 1, 2, 500} {
			d := bpf.SeccompData{NR: nr, Arch: uint32(ArchX86_64), Args: [6]uint64{1}}
			ev, err := p.EvaluateWith(ArchX86_64, &d, opts)
			if err != nil {
				t.Fatal(err)
			}
			if vm := runProg(t, got, binary.LittleEndian, &d); vm != ev {
				t.Errorf("kernel %v nr %d: filter %v, EvaluateWith %v", tc.k, nr, vm, ev)
			}
		}
	}
	// The input policy is left alone.
	if p.DefaultAction != ActKillProcess || p.Rules[0].Action != ActNotify {
		t.Errorf("policy modified: %+v", p)
	}
}

// apiLevelKernels maps libseccomp API levels to the kernel that introduces
// the level's feature, per seccomp_api_get(3) and libseccomp's own probing
// (src/api.c, _seccomp_api_update): level 1 is the base (seccomp filters,
// Linux 3.5), 2 adds the seccomp(2) syscall and TSYNC (3.17), 3 adds the LOG
// filter attribute and SCMP_ACT_LOG, and libseccomp 2.5.5 gates
// SCMP_ACT_KILL_PROCESS with it (4.14), 4 SSB (4.17), 5 SCMP_ACT_NOTIFY (5.0)
// and 6 TSYNC with notify (5.7).
var apiLevelKernels = map[int]bpf.KernelVersion{
	1: kver(3, 5), 2: kver(3, 17), 3: kver(4, 14), 4: kver(4, 17), 5: kver(5, 0), 6: kver(5, 7),
}

type probeRow struct {
	level      int
	action     string
	init, rule bool
}

var probeActions = map[string]Action{
	"ALLOW": ActAllow, "KILL_THREAD": ActKillThread, "KILL_PROCESS": ActKillProcess,
	"TRAP": ActTrap, "ERRNO": ActErrno(5), "TRACE": ActTrace(7), "LOG": ActLog, "NOTIFY": ActNotify,
}

func loadProbe(t testing.TB) []probeRow {
	t.Helper()
	f, err := os.Open("testdata/kernel/actions.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var rows []probeRow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		if len(c) != 4 {
			t.Fatalf("bad line %q", sc.Text())
		}
		lv, err := strconv.Atoi(c[0])
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, probeRow{lv, c[1], c[2] == "ok", c[3] == "ok"})
	}
	if len(rows) != 6*len(probeActions) {
		t.Fatalf("%d probe rows", len(rows))
	}
	return rows
}

// TestKernelActionsAgainstLibseccomp checks, for every libseccomp API level
// (which makes libseccomp 2.5.5 act as on an older kernel) and every action,
// that Compile with the matching Kernel accepts the action exactly where
// libseccomp does, as the default action and as a rule action.
func TestKernelActionsAgainstLibseccomp(t *testing.T) {
	for _, row := range loadProbe(t) {
		act, ok := probeActions[row.action]
		if !ok {
			t.Fatalf("unknown action %q", row.action)
		}
		k := apiLevelKernels[row.level]
		opts := CompileOptions{Kernel: k}
		_, errDef := (&Policy{DefaultAction: act, Arches: []Arch{ArchX86_64}}).CompileWith(opts)
		_, errRule := (&Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "read", Action: act}}}).CompileWith(opts)
		if (errDef == nil) != row.init {
			t.Errorf("level %d (kernel %v) default %s: libseccomp accepts=%v, Compile err=%v", row.level, k, row.action, row.init, errDef)
		}
		if (errRule == nil) != row.rule {
			t.Errorf("level %d (kernel %v) rule %s: libseccomp accepts=%v, Compile err=%v", row.level, k, row.action, row.rule, errRule)
		}
	}
}

// kernelPolicy is the policy of testdata/kernel/gen.c with the actions for
// which keep is true.
func kernelPolicy(keep func(string) bool) *Policy {
	p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}}
	for _, r := range []struct {
		call, act string
	}{
		{"lseek", "ALLOW"}, {"getpid", "KILL_THREAD"}, {"read", "KILL_PROCESS"}, {"close", "TRAP"},
		{"fstat", "ERRNO"}, {"getppid", "TRACE"}, {"write", "LOG"}, {"openat", "NOTIFY"},
	} {
		if keep(r.act) {
			p.Rules = append(p.Rules, Rule{Syscall: r.call, Action: probeActions[r.act]})
		}
	}
	return p
}

// TestKernelPolicyAgainstLibseccomp compiles the generator's policy for the
// kernel of each API level and checks the verdicts of libseccomp's
// scmp_bpf_sim on libseccomp's own filter against ours: the subset of the
// actions libseccomp accepts must behave identically, and the full policy
// must be rejected iff libseccomp rejected an action (FallbackError) or
// compile to the kernel's own treatment of the action (FallbackDowngrade).
func TestKernelPolicyAgainstLibseccomp(t *testing.T) {
	rows := loadProbe(t)
	for level := 1; level <= 6; level++ {
		t.Run("level"+strconv.Itoa(level), func(t *testing.T) {
			k := apiLevelKernels[level]
			ok := map[string]bool{}
			for _, r := range rows {
				if r.level == level && r.rule {
					ok[r.action] = true
				}
			}
			sub := kernelPolicy(func(a string) bool { return ok[a] })
			full := kernelPolicy(func(string) bool { return true })

			golden := loadKernelGolden(t, fmt.Sprintf("level%d", level))
			for _, order := range orders {
				prog, err := sub.CompileWith(CompileOptions{Kernel: k, ByteOrder: order})
				if err != nil {
					t.Fatal(err)
				}
				vm, err := bpf.NewRaw(prog, bpf.WithSeccomp(order))
				if err != nil {
					t.Fatal(err)
				}
				for _, g := range golden {
					d := g.d
					got, err := vm.RunSeccomp(&d)
					if err != nil {
						t.Fatal(err)
					}
					if got&g.mask != g.want&g.mask {
						t.Errorf("order %v: %s: got %#x, libseccomp %#x", order, g.text, got, g.want)
					}
					if ev, err := sub.EvaluateWith(Arch(d.Arch), &d, CompileOptions{Kernel: k}); err != nil || uint32(ev)&g.mask != g.want&g.mask {
						t.Errorf("EvaluateWith: %s: got %v (%v), libseccomp %#x", g.text, ev, err, g.want)
					}
				}
			}

			rejected := len(ok) != len(probeActions)
			_, err := full.CompileWith(CompileOptions{Kernel: k})
			if rejected != (err != nil) {
				t.Errorf("full policy: libseccomp rejects an action=%v, Compile err=%v", rejected, err)
			}
			if _, err := full.CompileWith(CompileOptions{Kernel: k, ActionFallback: FallbackDowngrade}); err != nil {
				t.Errorf("downgrade: %v", err)
			}
		})
	}
}

type kernelGolden struct {
	d    bpf.SeccompData
	text string
	want uint32
	mask uint32
}

func loadKernelGolden(t testing.TB, name string) []kernelGolden {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata/kernel", name+".golden"))
	if err != nil {
		t.Fatal(err)
	}
	var out []kernelGolden
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		f := strings.Fields(line)
		if len(f) != 10 {
			t.Fatalf("%s.golden: bad line %q", name, line)
		}
		arch, err1 := strconv.ParseUint(f[0], 0, 32)
		nr, err2 := strconv.ParseInt(f[1], 0, 32)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s.golden: bad line %q", name, line)
		}
		g := kernelGolden{d: bpf.SeccompData{NR: int32(nr), Arch: uint32(arch)}, text: line}
		if f[9] == "NOTIFY" { // scmp_bpf_sim cannot print it; see gen.sh
			g.want, g.mask = bpf.SeccompRetUserNotif, ^uint32(0)
		} else {
			g.want, g.mask = parseWant(t, f[9])
		}
		out = append(out, g)
	}
	return out
}

// --- unknown syscalls (ENOSYS stub) ---

func enosysPolicy(def Action, arches []Arch, names ...string) *Policy {
	p := &Policy{DefaultAction: def, Arches: arches}
	for _, n := range names {
		p.Rules = append(p.Rules, Rule{Syscall: n, Action: ActAllow})
	}
	return p
}

// TestClone3Enosys is the motivating scenario: a profile that predates
// clone3 with default ERRNO(EPERM) makes glibc's clone3 fail with EPERM and
// not fall back to clone; with the stub it gets ENOSYS.
func TestClone3Enosys(t *testing.T) {
	eperm, enosys := ActErrno(1), ActErrno(38)
	for _, arch := range []Arch{ArchX86_64, ArchAARCH64} {
		clone3, ok := arch.Syscall("clone3")
		if !ok {
			t.Fatalf("%v: no clone3", arch)
		}
		p := enosysPolicy(eperm, []Arch{arch}, "read", "write", "clone", "exit_group")
		// The highest number among the rules: exit_group on x86_64, clone on aarch64.
		var exitGroup int32
		for _, r := range p.Rules {
			nr, _ := arch.Syscall(r.Syscall)
			exitGroup = max(exitGroup, nr)
		}
		for _, order := range orders {
			plain, err := p.CompileWith(CompileOptions{Kernel: kver(5, 2), ByteOrder: order})
			if err != nil {
				t.Fatal(err)
			}
			with, err := p.CompileWith(CompileOptions{Kernel: kver(5, 2), ByteOrder: order, UnknownSyscalls: UnknownSyscallsErrno})
			if err != nil {
				t.Fatal(err)
			}
			call := func(nr int32) *bpf.SeccompData { return &bpf.SeccompData{NR: nr, Arch: arch.AuditArch()} }
			for _, tc := range []struct {
				nr          int32
				plain, with Action
			}{
				{clone3, eperm, enosys},
				{exitGroup, ActAllow, ActAllow},
				{exitGroup + 1, eperm, enosys},
				{exitGroup - 1, eperm, eperm}, // below the limit: the filter's default
				{0x3fffffff, eperm, enosys},
				{-1, eperm, enosys},
			} {
				if arch == ArchX86_64 && tc.nr == -1 {
					continue // x86_64 sends -1 to the filter, see TestUnknownSyscallsX32
				}
				if got := runProg(t, plain, order, call(tc.nr)); got != tc.plain {
					t.Errorf("%v nr %d without stub: %v, want %v", arch, tc.nr, got, tc.plain)
				}
				if got := runProg(t, with, order, call(tc.nr)); got != tc.with {
					t.Errorf("%v nr %d with stub: %v, want %v", arch, tc.nr, got, tc.with)
				}
				ev, err := p.EvaluateWith(arch, call(tc.nr), CompileOptions{Kernel: kver(5, 2), UnknownSyscalls: UnknownSyscallsErrno})
				if err != nil || ev != tc.with {
					t.Errorf("%v nr %d EvaluateWith: %v (%v), want %v", arch, tc.nr, ev, err, tc.with)
				}
			}
		}
	}
}

func TestUnknownSyscallsOptions(t *testing.T) {
	d := func(arch Arch, nr int32) *bpf.SeccompData { return &bpf.SeccompData{NR: nr, Arch: arch.AuditArch()} }
	run := func(p *Policy, opts CompileOptions, nr int32) Action {
		t.Helper()
		opts.ByteOrder = binary.LittleEndian
		prog, err := p.CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		return runProg(t, prog, binary.LittleEndian, d(ArchX86_64, nr))
	}
	on := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno}

	// Custom errno.
	p := enosysPolicy(ActKillProcess, []Arch{ArchX86_64}, "read", "write")
	if got := run(p, CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, UnknownSyscallErrno: 95}, 400); got != ActErrno(95) {
		t.Errorf("custom errno: %v", got)
	}
	// Allow, log and trace defaults: no stub (runc's isAllowAction).
	for _, def := range []Action{ActAllow, ActLog, ActTrace(1)} {
		if got := run(enosysPolicy(def, []Arch{ArchX86_64}, "read", "write"), on, 400); got != def {
			t.Errorf("default %v: %v", def, got)
		}
	}
	// A default that already is the stub's action: nothing changes.
	if got := run(enosysPolicy(ActErrno(38), []Arch{ArchX86_64}, "read", "write"), on, 400); got != ActErrno(38) {
		t.Errorf("default ENOSYS: %v", got)
	}
	// Without rules naming a syscall of the architecture there is no limit.
	if got := run(enosysPolicy(ActErrno(1), []Arch{ArchX86_64}, "bogus"), on, 400); got != ActErrno(1) {
		t.Errorf("no known syscalls: %v", got)
	}
	// The stub beats a rule above it: only possible for a name the kernel
	// lacks, which the limit ignores.
	pOpenat2 := enosysPolicy(ActErrno(1), []Arch{ArchX86_64}, "read", "write", "openat2")
	openat2, _ := ArchX86_64.Syscall("openat2")
	if got := run(pOpenat2, CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, Kernel: kver(5, 2)}, openat2); got != ActErrno(38) {
		t.Errorf("openat2 on 5.2: %v", got)
	}
	if got := run(pOpenat2, CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, Kernel: kver(5, 6)}, openat2); got != ActAllow {
		t.Errorf("openat2 on 5.6: %v", got)
	}
	if got := run(pOpenat2, on, openat2); got != ActAllow {
		t.Errorf("openat2 on latest: %v", got)
	}
	// Syscall availability is not applied to rules: a rule for a call the
	// kernel lacks still matches its number (the filter runs before the
	// kernel's table lookup).
	if got := run(pOpenat2, CompileOptions{Kernel: kver(5, 2)}, openat2); got != ActAllow {
		t.Errorf("openat2 rule dropped for 5.2: %v", got)
	}
}

// TestUnknownSyscallsX32 covers the x86_64 and x32 split as runc does.
func TestUnknownSyscallsX32(t *testing.T) {
	for _, arches := range [][]Arch{{ArchX86_64}, {ArchX32}, {ArchX86_64, ArchX32}, {ArchX86_64, ArchX32, ArchI386, ArchAARCH64}} {
		p := enosysPolicy(ActKillThread, arches, "read", "write", "exit_group", "futex")
		for _, nr := range []int32{-1, 0, 1, 231, 232, 435, 0x3fffffff, 0x40000000, 0x40000000 + 202, 0x40000000 + 203, 0x40000000 + 435, 0x7fffffff} {
			for _, a := range arches {
				runcDiff(t, p, a, nr)
			}
		}
	}
}

// runcDiff compares our stub with the port of runc's on one call, in both
// byte orders.
func runcDiff(t testing.TB, p *Policy, arch Arch, nr int32) Action {
	t.Helper()
	d := bpf.SeccompData{NR: nr, Arch: arch.AuditArch()}
	var last Action
	for _, order := range orders {
		ref := runProg(t, runcFilter(t, p, CompileOptions{ByteOrder: order}), order, &d)
		prog, err := p.CompileWith(CompileOptions{ByteOrder: order, UnknownSyscalls: UnknownSyscallsErrno})
		if err != nil {
			t.Fatal(err)
		}
		if got := runProg(t, prog, order, &d); got != ref {
			t.Fatalf("policy %+v arch %v nr %#x: compiled %v, runc reference %v", p, arch, nr, got, ref)
		}
		ev, err := p.EvaluateWith(arch, &d, CompileOptions{UnknownSyscalls: UnknownSyscallsErrno})
		if err != nil || ev != ref {
			t.Fatalf("policy %+v arch %v nr %#x: EvaluateWith %v (%v), runc reference %v", p, arch, nr, ev, err, ref)
		}
		last = ref
	}
	return last
}

// TestUnknownSyscallsAgainstRunc compares random policies and calls with the
// ported runc stub in front of the plain filter.
func TestUnknownSyscallsAgainstRunc(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 8))
	for range 600 {
		p := randomPolicy(rng)
		// The kernel-specific actions are irrelevant here and would need a
		// Kernel; keep the default away from "allow-like" half the time.
		for range 12 {
			arch, d := randomCall(rng, p)
			if rng.IntN(3) == 0 {
				d.NR = int32(rng.IntN(600)) | int32(rng.IntN(2))<<30
			}
			runcDiff(t, p, arch, d.NR)
		}
	}
}

// TestRuncStubSanity checks the port itself on a case worked out by hand.
func TestRuncStubSanity(t *testing.T) {
	p := enosysPolicy(ActErrno(1), []Arch{ArchX86_64}, "read", "exit_group")
	for _, tc := range []struct {
		nr   int32
		want Action
	}{{231, ActAllow}, {0, ActAllow}, {232, ActErrno(38)}, {435, ActErrno(38)}, {230, ActErrno(1)}, {0x40000000, ActKillThread}} {
		d := bpf.SeccompData{NR: tc.nr, Arch: uint32(ArchX86_64)}
		if got := runProg(t, runcFilter(t, p, CompileOptions{ByteOrder: binary.LittleEndian}), binary.LittleEndian, &d); got != tc.want {
			t.Errorf("nr %d: %v, want %v", tc.nr, got, tc.want)
		}
	}
}
