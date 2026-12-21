package seccomp

import (
	"encoding/binary"
	"testing"
)

func ipcPolicy(rules ...Rule) *Policy {
	return &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchI386}, Rules: rules}
}

func ipcData(call uint64) *Data {
	return &Data{NR: int32(i386IPC), Arch: ArchI386.AuditArch(), Args: [6]uint64{call, 1, 2, 3}}
}

// runCompiled runs the program compiled from p with opts on d.
func runCompiled(t *testing.T, p *Policy, opts CompileOptions, d *Data) Action {
	t.Helper()
	opts.ByteOrder = binary.LittleEndian
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	return runProg(t, prog, binary.LittleEndian, d)
}

// TestIPCVersionBits: the kernel dispatches ipc on the low 16 bits of
// args[0], so an unconditional rule on a SysV IPC call must hold whatever
// the version bits are.
func TestIPCVersionBits(t *testing.T) {
	p := ipcPolicy(Rule{Syscall: "shmget", Action: ActKillProcess})
	for _, tc := range []struct {
		call uint64
		want Action
	}{
		{0x17, ActKillProcess}, {0x10017, ActKillProcess}, {0x20017, ActKillProcess},
		{0xffff0017, ActKillProcess}, {24, ActAllow}, {0x10018, ActAllow},
	} {
		if got := p.Evaluate(ArchI386, ipcData(tc.call)); got != tc.want {
			t.Errorf("Evaluate ipc(%#x): %v, want %v", tc.call, got, tc.want)
		}
		if got := runCompiled(t, p, CompileOptions{}, ipcData(tc.call)); got != tc.want {
			t.Errorf("program ipc(%#x): %v, want %v", tc.call, got, tc.want)
		}
		if got, err := p.EvaluateWith(ArchI386, ipcData(tc.call), CompileOptions{}); err != nil || got != tc.want {
			t.Errorf("EvaluateWith ipc(%#x): %v %v, want %v", tc.call, got, err, tc.want)
		}
	}
}

// TestIPCVersionBitsLibseccomp documents the gap of MultiplexLibseccomp,
// which compares all of args[0] as libseccomp does: version bits bypass the
// rule, for unconditional rules and for rules with conditions alike.
func TestIPCVersionBitsLibseccomp(t *testing.T) {
	opts := CompileOptions{Multiplexed: MultiplexLibseccomp}
	cond := Rule{Syscall: "shmget", Action: ActKillProcess, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 1}}}
	for name, p := range map[string]*Policy{
		"unconditional": ipcPolicy(Rule{Syscall: "shmget", Action: ActKillProcess}),
		"conditional":   ipcPolicy(cond),
	} {
		d := ipcData(0x17)
		if got := runCompiled(t, p, opts, d); got != ActKillProcess {
			t.Errorf("%s: ipc(0x17): %v, want KILL_PROCESS", name, got)
		}
		// The gap: with version bits the rule no longer matches ipc.
		d = ipcData(0x10017)
		if got := runCompiled(t, p, opts, d); got != ActAllow {
			t.Errorf("%s: program ipc(0x10017): %v, want ALLOW (documented gap)", name, got)
		}
		if got, err := p.EvaluateWith(ArchI386, d, opts); err != nil || got != ActAllow {
			t.Errorf("%s: EvaluateWith ipc(0x10017): %v %v, want ALLOW (documented gap)", name, got, err)
		}
	}
}

// TestIPCDecompileRoundTrip: the default-mode program folds back into rules
// on the named calls and recompiles to an equivalent program; the exact
// compare of libseccomp's program is refused rather than widened.
func TestIPCDecompileRoundTrip(t *testing.T) {
	p := ipcPolicy(Rule{Syscall: "shmget", Action: ActKillProcess}, Rule{Syscall: "shmat", Action: ActErrno(1)})
	prog, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decompile(prog)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got.Rules {
		if r.Syscall == "ipc" {
			t.Errorf("rule on ipc left: %+v", r)
		}
	}
	back, err := got.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	if eq, w, err := Equivalent(prog, back); err != nil || !eq {
		t.Fatalf("not equivalent: %v %+v %v", eq, w, err)
	}

	exact, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decompile(exact); err == nil {
		t.Error("Decompile of the exact ipc compare succeeded; a named rule would widen it")
	}
}
