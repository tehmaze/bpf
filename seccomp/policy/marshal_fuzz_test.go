package policy

import (
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// fuzzPool are the calls of the random policies: ordinary ones, ones that
// differ between architectures, the i386 multiplexers with calls they carry,
// with and without an i386 number, and a name no table has.
var fuzzPool = []string{
	"read", "write", "open", "openat", "personality", "mmap", "fcntl", "ioctl", "clone", "ptrace", "getpid",
	"socket", "socketcall", "send", "accept", "accept4", "ipc", "shmget", "semop",
	"chown32", "mkdir", "mkdirat", "arch_prctl", "bogus", "@fd", "@epoll", "@call:mkdir", "@io-uring",
}

var fuzzActions = []seccomp.Action{
	seccomp.ActKillProcess, seccomp.ActKillThread, seccomp.ActTrap, seccomp.ActErrno(0), seccomp.ActErrno(1),
	seccomp.ActErrno(13), seccomp.ActErrno(4000), seccomp.ActNotify, seccomp.ActTrace(0), seccomp.ActTrace(3),
	seccomp.ActLog, seccomp.ActAllow,
}

var fuzzValues = []uint64{
	0, 1, 2, 3, 40, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x100000001,
	0xffffffff00000001, 0xffffffffffffff9c, ^uint64(0),
}

// fuzzBytes hands out the choices of a random policy; it gives zeros when
// the input is used up.
type fuzzBytes struct{ data []byte }

func (f *fuzzBytes) n(n int) int {
	if len(f.data) == 0 {
		return 0
	}

	v := int(f.data[0]) % n
	f.data = f.data[1:]

	return v
}

func fuzzPolicy(data []byte) *seccomp.Policy {
	f := &fuzzBytes{data}
	p := &seccomp.Policy{
		DefaultAction: fuzzActions[f.n(len(fuzzActions))],
		BadArchAction: seccomp.ActKillThread,
	}

	if f.n(4) == 0 {
		p.BadArchAction = fuzzActions[f.n(len(fuzzActions))]
	}

	mask := 1 + f.n(1<<len(seccomp.Arches())-1)

	for i, a := range seccomp.Arches() {
		if mask&(1<<i) != 0 {
			p.Arches = append(p.Arches, a)
		}
	}

	for range f.n(10) {
		r := seccomp.Rule{Syscall: fuzzPool[f.n(len(fuzzPool))], Action: fuzzActions[f.n(len(fuzzActions))]}

		// A call family takes no conditions.
		if f.n(2) == 0 && r.Syscall != "@call:mkdir" {
			for range 1 + f.n(3) {
				r.Conds = append(r.Conds, seccomp.Cond{
					Arg:      uint8(f.n(3)),
					Op:       seccomp.Op(1 + f.n(7)),
					Value:    fuzzValues[f.n(len(fuzzValues))],
					ValueTwo: fuzzValues[f.n(len(fuzzValues))],
					Width:    []uint8{0, 32, 64}[f.n(3)],
				})
			}
		}

		if f.n(3) == 0 {
			m := 1 + f.n(1<<len(p.Arches)-1)

			for i, a := range p.Arches {
				if m&(1<<i) != 0 {
					r.Arches = append(r.Arches, a)
				}
			}
		}

		p.Rules = append(p.Rules, r)
	}

	return p
}

func FuzzMarshalRoundTrip(f *testing.F) {
	f.Add([]byte{})

	// Seeds with a group, conditions, rules of some architectures and the
	// i386 multiplexers.
	f.Add([]byte{11, 1, 4, 3, 24, 4, 1, 1, 24, 4, 1, 1})
	f.Add([]byte{5, 1, 62, 4, 4, 11, 0, 1, 0, 3, 9, 0, 0, 1, 13, 11, 0, 0, 0, 0, 5, 0, 2, 1})
	f.Add([]byte{4, 1, 4, 3, 11, 4, 1, 1, 12, 11, 1, 1, 13, 11, 1, 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		p := fuzzPolicy(data)
		if p.Validate() != nil {
			return
		}

		// A policy that does not compile, such as one with a condition on
		// a multiplexed call of i386, has to be rejected by Marshal.
		roundTrip(t, p, false)
	})
}
