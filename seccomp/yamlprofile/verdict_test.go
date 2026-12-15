package yamlprofile_test

import (
	"encoding/binary"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// verdictFunc is what a filter decides for a call.
type verdictFunc func(d *seccomp.Data) seccomp.Action

// policyVerdicts compiles p and returns its verdicts on the VM. The
// libseccomp reading of i386 multiplexed calls is used, as the profiles of
// the tools do not know about the difference.
func policyVerdicts(t testing.TB, p *seccomp.Policy) verdictFunc {
	t.Helper()
	prog, err := p.CompileWith(seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp, ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return filterVerdicts(t, prog)
}

func filterVerdicts(t testing.TB, prog []cbpf.RawInstruction) verdictFunc {
	t.Helper()
	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	return func(d *seccomp.Data) seccomp.Action {
		a, err := f.Run(d)
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		return a
	}
}

// loadBPF reads a raw little-endian instruction file.
func loadBPF(t testing.TB, path string) []cbpf.RawInstruction {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := cbpf.Decode(raw, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// probeValues are the argument values worth trying against p: the edges of
// the integer ranges and every value a condition compares with, with its
// neighbours and bit flips.
func probeValues(p *seccomp.Policy) []uint64 {
	set := map[uint64]bool{0: true, 1: true, 2: true, 3: true, 4: true, 8: true, 0x40: true, 0xff: true,
		0x7fffffff: true, 0x80000000: true, 0xffffffff: true, 0x100000000: true, 0x100000001: true,
		1<<63 - 1: true, 1 << 63: true, ^uint64(0): true}
	for _, r := range p.Rules {
		for _, c := range r.Conds {
			for _, v := range []uint64{c.Value, c.ValueTwo} {
				set[v], set[v+1], set[v-1], set[^v] = true, true, true, true
				for b := range 64 {
					if v>>b&1 != 0 {
						set[uint64(1)<<b] = true
						set[v^(uint64(1)<<b)] = true
					}
				}
			}
		}
	}
	vals := make([]uint64, 0, len(set))
	for v := range set {
		vals = append(vals, v)
	}
	slices.Sort(vals)
	return vals
}

// compareVerdicts runs every system call of every architecture in arches
// through want and got, with the probe values as arguments, and reports the
// first disagreements. nrs, if not nil, replaces the numbers of the
// architecture's own table.
func compareVerdicts(t testing.TB, label string, arches []seccomp.Arch, vals []uint64, want, got verdictFunc) {
	t.Helper()
	checked, bad := 0, 0
	for _, arch := range arches {
		var nrs []int32
		for _, nr := range arch.Syscalls() {
			nrs = append(nrs, nr)
		}
		hi := nrs[len(nrs)-1]
		nrs = append(nrs, -1, hi+1, hi+100, 1000, 0x3fffffff)
		for _, nr := range nrs {
			base := nr
			if arch == seccomp.ArchX32 && nr >= 0 && nr < seccomp.X32SyscallBit {
				base = nr | seccomp.X32SyscallBit
			}
			try := func(args [6]uint64) {
				d := seccomp.Data{NR: base, Arch: arch.AuditArch(), Args: args}
				checked++
				if w, g := want(&d), got(&d); w != g {
					if bad++; bad <= 5 {
						name, _ := arch.SyscallName(nr)
						t.Errorf("%s: %v %s(%d) args %#x: want %v, got %v", label, arch, name, nr, args, w, g)
					}
				}
			}
			try([6]uint64{})
			for _, v := range vals {
				try([6]uint64{v, v, v, v, v, v})
				for i := range 6 {
					var a [6]uint64
					a[i] = v
					try(a)
				}
			}
		}
	}
	if bad > 5 {
		t.Errorf("%s: %d more disagreements", label, bad-5)
	}
	t.Logf("%s: %d calls checked", label, checked)
}

// pool is a set of system call names every architecture the tests use has.
var pool = []string{"read", "write", "close", "mmap", "mprotect", "ioctl", "clone", "ptrace", "personality",
	"lseek", "getpid", "mount", "kill", "futex", "openat", "getrandom", "bpf", "prctl", "fcntl", "setns"}

// byteSource hands out numbers from fuzz input, zeros when it runs out.
type byteSource struct{ b []byte }

func (s *byteSource) u8() uint8 {
	if len(s.b) == 0 {
		return 0
	}
	v := s.b[0]
	s.b = s.b[1:]
	return v
}

func (s *byteSource) n(max int) int { return int(s.u8()) % max }

func (s *byteSource) u64() uint64 {
	var v uint64
	for range 8 {
		v = v<<8 | uint64(s.u8())
	}
	return v
}

var (
	edge    = []uint64{0, 1, 2, 3, 4, 5, 8, 0x10, 0x40, 0xff, 0x100, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 1<<63 - 1}
	actions = []seccomp.Action{seccomp.ActAllow, seccomp.ActKillProcess, seccomp.ActKillThread, seccomp.ActTrap,
		seccomp.ActErrno(1), seccomp.ActErrno(13), seccomp.ActLog, seccomp.ActTrace(0), seccomp.ActNotify}
)

// policyFromBytes derives a random policy for arches from fuzz input.
func policyFromBytes(data []byte, arches []seccomp.Arch) *seccomp.Policy {
	s := &byteSource{b: data}
	p := &seccomp.Policy{DefaultAction: actions[s.n(len(actions))], Arches: arches}
	for range s.n(14) {
		r := seccomp.Rule{Syscall: pool[s.n(len(pool))], Action: actions[s.n(len(actions))]}
		for range s.n(3) {
			c := seccomp.Cond{Arg: uint8(s.n(3)), Op: seccomp.Op(s.n(7) + 1)}
			if s.n(3) == 0 {
				c.Value = s.u64()
			} else {
				c.Value = edge[s.n(len(edge))]
			}
			if c.Op == seccomp.OpMaskedEqual {
				c.ValueTwo = c.Value & edge[s.n(len(edge))]
				if s.n(4) == 0 {
					c.Value = ^uint64(0) << s.n(64)
				}
			}
			if s.n(8) == 0 {
				c.Width = 32
			}
			r.Conds = append(r.Conds, c)
		}
		p.Rules = append(p.Rules, r)
	}
	return p
}

// seedBytes returns n pseudo-random fuzz seeds.
func seedBytes(n int) [][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, 60+rng.IntN(300))
		for j := range out[i] {
			out[i][j] = byte(rng.Uint32())
		}
	}
	return out
}
