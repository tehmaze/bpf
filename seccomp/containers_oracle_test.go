package seccomp_test

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

var update = flag.Bool("update", false, "rewrite the encoder fixtures of testdata/containers")

const containersDir = "testdata/containers"

// containersCaps are the capability sets of the oracle generator; nil
// means the spec had no capabilities at all.
var containersCaps = map[string][]string{
	"nocaps": nil,
	"default": {"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
		"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT"},
	"sysadmin": {"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
		"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT", "CAP_SYS_ADMIN"},
	"empty": {},
}

var containersArch = map[string]seccomp.Arch{"amd64": seccomp.ArchX86_64, "arm64": seccomp.ArchAARCH64}

func verdicts(t testing.TB, p *seccomp.Policy) func(*seccomp.Data) seccomp.Action {
	t.Helper()
	prog, err := p.CompileWith(seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp, ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	return func(d *seccomp.Data) seccomp.Action {
		a, err := f.Run(d)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
}

// compareOnly compares two policies on every system call of arch, with
// argument values taken from the conditions of both.
func compareOnly(t testing.TB, label string, arch seccomp.Arch, a, b *seccomp.Policy) {
	t.Helper()
	vals := map[uint64]bool{0: true, 1: true, 2: true, 0xffffffff: true, 0x100000000: true, ^uint64(0): true}
	for _, p := range []*seccomp.Policy{a, b} {
		for _, r := range p.Rules {
			for _, c := range r.Conds {
				for _, v := range []uint64{c.Value, c.ValueTwo} {
					vals[v], vals[v+1], vals[v-1], vals[^v] = true, true, true, true
				}
			}
		}
	}
	va, vb := verdicts(t, a), verdicts(t, b)
	var nrs []int32
	for _, nr := range arch.Syscalls() {
		nrs = append(nrs, nr)
	}
	nrs = append(nrs, -1, nrs[len(nrs)-1]+1, 1000)
	checked, bad := 0, 0
	for _, nr := range nrs {
		try := func(args [6]uint64) {
			d := seccomp.Data{NR: nr, Arch: arch.AuditArch(), Args: args}
			checked++
			if x, y := va(&d), vb(&d); x != y {
				if bad++; bad <= 5 {
					name, _ := arch.SyscallName(nr)
					t.Errorf("%s: %s(%d) %#x: oracle %v, decoded %v", label, name, nr, args, x, y)
				}
			}
		}
		try([6]uint64{})
		for v := range vals {
			for i := range 6 {
				var args [6]uint64
				args[i] = v
				try(args)
			}
		}
	}
	t.Logf("%s: %d calls checked", label, checked)
}

// TestContainersOracle compares ParseDocker in containers-common mode with
// containers-common's own conversion of the same profile (the *.oci.json
// files, made by testdata/containers/oracle).
func TestContainersOracle(t *testing.T) {
	for _, fixture := range []string{"containers-common-seccomp", "extensions", "encoded", "encoded-moby"} {
		data, err := os.ReadFile(filepath.Join(containersDir, fixture+".json"))
		if err != nil {
			t.Fatal(err)
		}
		for goarch, arch := range containersArch {
			for caps, set := range containersCaps {
				name := fmt.Sprintf("%s.%s.%s", fixture, goarch, caps)
				t.Run(name, func(t *testing.T) {
					golden, err := os.ReadFile(filepath.Join(containersDir, name+".oci.json"))
					if err != nil {
						t.Fatal(err)
					}
					want, err := seccomp.ParseOCI(golden)
					if err != nil {
						t.Fatal(err)
					}
					got, err := seccomp.ParseDocker(data, seccomp.DockerOptions{Arch: arch, Caps: set, ContainersCommon: true})
					if err != nil {
						t.Fatal(err)
					}
					if got.DefaultAction != want.DefaultAction {
						t.Errorf("default %v, want %v", got.DefaultAction, want.DefaultAction)
					}
					if len(got.Arches) != len(want.Arches) {
						// "architectures" given: both read it; archMap: both resolve it.
						t.Errorf("arches %v, want %v", got.Arches, want.Arches)
					}
					compareOnly(t, name, arch, want, got)
				})
			}
		}
	}
}

// encoderPolicy is a policy MarshalDocker can write, with per-architecture
// rules and every kind of action.
func encoderPolicy() *seccomp.Policy {
	return &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(38),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "close", Action: seccomp.ActAllow},
			{Syscall: "chown", Action: seccomp.ActErrno(13)},
			{Syscall: "ptrace", Action: seccomp.ActKillProcess},
			{Syscall: "kill", Action: seccomp.ActTrap},
			{Syscall: "getpid", Action: seccomp.ActLog},
			{Syscall: "prctl", Action: seccomp.ActTrace(5)},
			{Syscall: "socket", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1}}},
			{Syscall: "clone", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpMaskedEqual, Value: 0x7e020000}}},
			{Syscall: "mmap", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 3, Op: seccomp.OpEqual, Value: 0x22, Width: 32}}},
			{Syscall: "arch_prctl", Action: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32}},
			{Syscall: "epoll_pwait", Action: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchAARCH64}},
			{Syscall: "mknod", Action: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32}},
		},
	}
}

// TestDockerEncoderOracle writes a policy with MarshalDocker (moby and
// containers-common forms), checks the text against the committed fixtures
// and reads them with containers-common: its OCI result must behave like
// the policy on the native architecture of each run.
func TestDockerEncoderOracle(t *testing.T) {
	p := encoderPolicy()
	for fixture, opts := range map[string]seccomp.DockerMarshalOptions{
		"encoded":      {ContainersCommon: true},
		"encoded-moby": {},
	} {
		data, err := p.MarshalDockerWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(containersDir, fixture+".json")
		if *update {
			if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(data, '\n'), want) {
			t.Errorf("%s differs from the encoder output (go test -update, then oracle/gen.sh)", path)
		}
		for goarch, arch := range containersArch {
			golden, err := os.ReadFile(filepath.Join(containersDir, fixture+"."+goarch+".default.oci.json"))
			if err != nil {
				t.Fatal(err)
			}
			oci, err := seccomp.ParseOCI(golden)
			if err != nil {
				t.Fatal(err)
			}
			// containers-common keeps the "architectures" of the profile and
			// filters the rules by its native architecture, so compare on
			// the native one against the policy cut down to it.
			cut := &seccomp.Policy{DefaultAction: p.DefaultAction, Arches: p.Arches}
			for _, r := range p.Rules {
				if len(r.Arches) == 0 || containsArch(r.Arches, arch) {
					r.Arches = nil
					cut.Rules = append(cut.Rules, r)
				}
			}
			// The OCI form of a width-32 condition is the masked equality.
			compareOnly(t, fixture+"."+goarch, arch, oci, cut)
		}
	}
}

func containsArch(list []seccomp.Arch, a seccomp.Arch) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}
