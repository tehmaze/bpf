package seccomp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/testenv"
)

// determinismRuns is the number of compilations per case.
const determinismRuns = 50

type determinismPolicy struct {
	name string
	p    *Policy
}

// determinismPolicies returns policies of realistic shape: a Docker profile
// and a hand-written deny list with conditional rules, width-32 conditions
// and per-rule architectures.
func determinismPolicies(t *testing.T) []determinismPolicy {
	t.Helper()
	data, err := os.ReadFile("testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}
	var out []determinismPolicy
	for _, a := range []Arch{ArchX86_64, ArchAARCH64} {
		p, err := ParseDocker(data, DockerOptions{Arch: a, Caps: DockerDefaultCapabilities()})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, determinismPolicy{"docker-" + a.String(), p})
	}

	deny := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchX32, ArchI386, ArchAARCH64, ArchARM, ArchRISCV64},
		Rules: []Rule{
			{Syscall: "ptrace", Action: ActErrno(1)},
			{Syscall: "mount", Action: ActErrno(1)},
			{Syscall: "umount2", Action: ActErrno(1)},
			{Syscall: "reboot", Action: ActKillProcess},
			{Syscall: "kexec_load", Action: ActKillProcess},
			{Syscall: "openat", Action: ActErrno(13), Conds: []Cond{{Arg: 2, Op: OpMaskedEqual, Value: 0x3, ValueTwo: 0x2, Width: 32}}},
			{Syscall: "socket", Action: ActErrno(97), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17, Width: 32}}, Arches: []Arch{ArchX86_64, ArchAARCH64, ArchRISCV64, ArchARM}},
			{Syscall: "socket", Action: ActErrno(97), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 16, Width: 32}}, Arches: []Arch{ArchX86_64, ArchAARCH64}},
			{Syscall: "personality", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpNotEqual, Value: 0, Width: 32}, {Arg: 0, Op: OpNotEqual, Value: 8, Width: 32}}},
			{Syscall: "clone", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 0x7e020000, ValueTwo: 0x7e020000}}, Arches: []Arch{ArchX86_64, ArchX32, ArchI386}},
			{Syscall: "mmap", Action: ActErrno(1), Conds: []Cond{{Arg: 2, Op: OpMaskedEqual, Value: 0x6, ValueTwo: 0x6}}},
			{Syscall: "ioctl", Action: ActTrap, Conds: []Cond{{Arg: 1, Op: OpGreaterEqual, Value: 0x5400}, {Arg: 1, Op: OpLessThan, Value: 0x5500}}},
			{Syscall: "prctl", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 22, Width: 32}}},
		},
	}
	allow := &Policy{
		DefaultAction: ActErrno(1),
		Arches:        []Arch{ArchX86_64, ArchI386, ArchAARCH64},
	}
	for _, s := range []string{"read", "write", "close", "exit_group", "futex", "brk", "rt_sigreturn", "mmap", "munmap", "fstat", "getpid", "nanosleep", "epoll_wait", "epoll_ctl", "accept", "clock_gettime"} {
		allow.Rules = append(allow.Rules, Rule{Syscall: s, Action: ActAllow})
	}
	allow.Rules = append(allow.Rules,
		Rule{Syscall: "openat", Action: ActAllow, Conds: []Cond{{Arg: 2, Op: OpEqual, Value: 0, Width: 32}}},
		Rule{Syscall: "ioctl", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 0x5401}}},
	)
	return append(out, determinismPolicy{"deny-list", deny}, determinismPolicy{"allow-list", allow})
}

// encodeProgram serializes prog the way the kernel reads it: Op, Jt, Jf and K
// in the given byte order.
func encodeProgram(prog []cbpf.RawInstruction, order binary.ByteOrder) []byte {
	b := make([]byte, 8*len(prog))
	for i, ins := range prog {
		w := b[8*i:]
		order.PutUint16(w, ins.Op)
		w[2], w[3] = ins.Jt, ins.Jf
		order.PutUint32(w[4:], ins.K)
	}
	return b
}

func determinismOptions() []struct {
	name string
	opts CompileOptions
} {
	var out []struct {
		name string
		opts CompileOptions
	}
	for _, o := range []struct {
		name  string
		order binary.ByteOrder
	}{{"le", binary.LittleEndian}, {"be", binary.BigEndian}} {
		for _, l := range []struct {
			name   string
			layout Layout
		}{{"tree", LayoutTree}, {"compact", LayoutCompact}} {
			for _, u := range []struct {
				name string
				mode UnknownSyscallMode
			}{{"default", UnknownSyscallsDefault}, {"enosys", UnknownSyscallsErrno}} {
				out = append(out, struct {
					name string
					opts CompileOptions
				}{
					o.name + "/" + l.name + "/" + u.name,
					CompileOptions{ByteOrder: o.order, Layout: l.layout, UnknownSyscalls: u.mode, Multiplexed: MultiplexLibseccomp},
				})
			}
		}
	}
	return out
}

func compileDigest(t *testing.T, p *Policy, opts CompileOptions) [sha256.Size]byte {
	t.Helper()
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(encodeProgram(prog, opts.ByteOrder))
}

// shuffled returns a copy of p with its rules in a random order.
func shuffled(p *Policy, rng *rand.Rand) *Policy {
	q := *p
	q.Rules = slices.Clone(p.Rules)
	rng.Shuffle(len(q.Rules), func(i, j int) { q.Rules[i], q.Rules[j] = q.Rules[j], q.Rules[i] })
	return &q
}

// TestDeterminismRepeat compiles the same policy repeatedly and requires the
// same program every time.
func TestDeterminismRepeat(t *testing.T) {
	for _, pol := range determinismPolicies(t) {
		for _, o := range determinismOptions() {
			t.Run(pol.name+"/"+o.name, func(t *testing.T) {
				want := compileDigest(t, pol.p, o.opts)
				for i := 1; i < determinismRuns; i++ {
					if got := compileDigest(t, pol.p, o.opts); got != want {
						t.Fatalf("run %d: digest %x, want %x", i, got, want)
					}
				}
			})
		}
	}
}

// TestDeterminismRuleOrder compiles the policy with its rules shuffled
// (Policy.Rules documents that their order does not matter) and requires the
// same program every time.
func TestDeterminismRuleOrder(t *testing.T) {
	testenv.SkipUnderRace(t)
	for _, pol := range determinismPolicies(t) {
		for _, o := range determinismOptions() {
			t.Run(pol.name+"/"+o.name, func(t *testing.T) {
				want := compileDigest(t, pol.p, o.opts)
				rng := rand.New(rand.NewPCG(1, 2))
				for i := 0; i < determinismRuns; i++ {
					if got := compileDigest(t, shuffled(pol.p, rng), o.opts); got != want {
						t.Fatalf("shuffle %d: digest %x, want %x", i, got, want)
					}
				}
			})
		}
	}
}

// TestDeterminismGolden pins the SHA-256 of some compiled programs, so that
// a run on another GOOS or GOARCH (make test-32bit, make cross) notices output
// that depends on the platform. After an intended change of the compiler,
// refresh the digests from the "got" lines of a failing run.
func TestDeterminismGolden(t *testing.T) {
	golden := map[string]string{
		"docker-x86_64/le/tree/enosys":  "66b902c349d8687af12e8b90f86fa2b2aab0b11f6d4093ff85efad7eee52486f",
		"docker-aarch64/be/tree/enosys": "44a61da8b60fb54535bb0f990f526dcfa70888b137b164a2c023c22d53d4f4d5",
		"deny-list/le/compact/default":  "087e05cdf643c272a288169e3924c02caeeb71b301f0a0d346870ef068843962",
		"deny-list/be/tree/enosys":      "232e220adb4a4be43d886e332fe461efcab1ae6bb55f5a5483c2668dc1ec94d7",
		"allow-list/le/tree/default":    "bfbe11e76a7948021e7b752eb324ebc29da3d8dabe72a4fdeb5771331100e61f",
	}
	pols := map[string]*Policy{}
	for _, pol := range determinismPolicies(t) {
		pols[pol.name] = pol.p
	}
	opts := map[string]CompileOptions{}
	for _, o := range determinismOptions() {
		opts[o.name] = o.opts
	}
	for _, c := range []struct{ policy, opts string }{
		{"docker-x86_64", "le/tree/enosys"},
		{"docker-aarch64", "be/tree/enosys"},
		{"deny-list", "le/compact/default"},
		{"deny-list", "be/tree/enosys"},
		{"allow-list", "le/tree/default"},
	} {
		name := c.policy + "/" + c.opts
		t.Run(name, func(t *testing.T) {
			d := compileDigest(t, pols[c.policy], opts[c.opts])
			got := hex.EncodeToString(d[:])
			if want := golden[name]; got != want {
				t.Errorf("got %s, want %s\n\t%q: %q,", got, want, name, got)
			}
		})
	}
}
