package seccomp

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// limitArches gives some rules of p an Arches filter, drawn from rng, that
// MarshalDocker can write: the architectures that share a native name
// (x86_64 and x32) are in or out together.
func limitArches(rng *rand.Rand, p *Policy) {
	for i := range p.Rules {
		if rng.IntN(3) != 0 {
			continue
		}
		var sel []Arch
		for _, a := range p.Arches {
			if rng.IntN(2) == 0 {
				sel = append(sel, a)
			}
		}
		if len(sel) > 0 {
			p.Rules[i].Arches = sel
		}
	}
}

// checkDockerRoundTrip marshals p, reads it back for each of its
// architectures and compares the verdicts. It returns false if p has no
// Docker form.
func checkDockerRoundTrip(t *testing.T, p *Policy, common bool, rng *rand.Rand) bool {
	t.Helper()
	p.BadArchAction = ActKillThread
	if p.Validate() != nil {
		return false
	}
	data, err := p.MarshalDockerWith(DockerMarshalOptions{ContainersCommon: common})
	if err != nil {
		if errors.Is(err, ErrNotRepresentable) {
			return false
		}
		t.Fatalf("MarshalDocker: %v\n%+v", err, p)
	}
	for _, a := range p.Arches {
		q, err := ParseDocker(data, DockerOptions{Arch: a, ContainersCommon: common})
		if err != nil {
			t.Fatalf("ParseDocker(%v): %v\n%s", a, err, data)
		}
		if q.DefaultAction != p.DefaultAction || !slices.Equal(q.Arches, p.Arches) {
			t.Fatalf("%v: default %v arches %v, want %v %v\n%s", a, q.DefaultAction, q.Arches, p.DefaultAction, p.Arches, data)
		}
		want := &Policy{DefaultAction: p.DefaultAction, Arches: p.Arches}
		for _, r := range p.Rules {
			if len(r.Arches) == 0 || slices.Contains(r.Arches, a) {
				r.Arches = nil
				want.Rules = append(want.Rules, r)
			}
		}
		// The encoder widens width-32 conditions to the OCI form, which
		// is the same predicate.
		if !slices.Equal(canonical(want), canonical(q)) && !hasWidth32(want) {
			t.Fatalf("%v: rules differ:\nwant %v\ngot  %v\n%s", a, canonical(want), canonical(q), data)
		}
		for range 25 {
			_, d := randomCall(rng, p)
			d.Arch = a.AuditArch()
			if x, y := p.Evaluate(a, &d), q.Evaluate(a, &d); x != y {
				t.Fatalf("%v: Evaluate %v, round trip %v on %+v\n%s", a, x, y, d, data)
			}
		}
	}
	again, err := p.MarshalDockerWith(DockerMarshalOptions{ContainersCommon: common})
	if err != nil || string(again) != string(data) {
		t.Fatalf("marshal is not deterministic: %v", err)
	}
	return true
}

func hasWidth32(p *Policy) bool {
	for _, r := range p.Rules {
		for _, c := range r.Conds {
			if c.Width == 32 {
				return true
			}
		}
	}
	return false
}

func TestMarshalDockerRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	ok := 0
	for i := range 400 {
		p := randomPolicy(rng)
		limitArches(rng, p)
		if checkDockerRoundTrip(t, p, i%2 == 1, rng) {
			ok++
		}
	}
	if ok < 200 {
		t.Errorf("only %d of 400 random policies were representable", ok)
	}
}

func FuzzMarshalDocker(f *testing.F) {
	rng := rand.New(rand.NewPCG(3, 4))
	for range 30 {
		b := make([]byte, 100+rng.IntN(400))
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		f.Add(b, uint8(rng.Uint32()))
	}
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, seed uint8) {
		p := policyFromBytes(data)
		r := rand.New(rand.NewPCG(uint64(seed), uint64(len(data))))
		limitArches(r, p)
		checkDockerRoundTrip(t, p, seed&1 == 1, r)
	})
}

func TestMarshalDockerArches(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(1),
		Arches:        []Arch{ArchX86_64, ArchX32, ArchI386, ArchAARCH64},
		Rules: []Rule{
			{Syscall: "read", Action: ActAllow},
			{Syscall: "socket", Action: ActAllow, Arches: []Arch{ArchAARCH64}},
			{Syscall: "fstat", Action: ActAllow, Arches: []Arch{ArchX86_64, ArchX32, ArchI386}},
			{Syscall: "mmap2", Action: ActAllow, Arches: []Arch{ArchI386}},
		},
	}
	data, err := p.MarshalDocker()
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{
		`"includes": {` + "\n" + `        "arches": [` + "\n" + `          "arm64"`,
		`"excludes": {` + "\n" + `        "arches": [` + "\n" + `          "arm64"`,
		`"x86"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	q, err := ParseDocker(data, DockerOptions{Arch: ArchX86_64})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range q.Rules {
		got[r.Syscall] = true
	}
	if !got["read"] || !got["fstat"] || got["socket"] || got["mmap2"] {
		t.Errorf("rules for amd64: %v", got)
	}

	// x86_64 and x32 share the native name "amd64".
	p.Rules = []Rule{{Syscall: "read", Action: ActAllow, Arches: []Arch{ArchX86_64, ArchI386}}}
	if _, err := p.MarshalDocker(); !errors.Is(err, ErrNotRepresentable) {
		t.Errorf("x86_64 without x32: error %v", err)
	}
	p.Rules = nil
	p.BadArchAction = ActTrap
	if _, err := p.MarshalDocker(); err == nil {
		t.Error("BadArchAction accepted")
	}
}

func TestContainersCommonDecode(t *testing.T) {
	const doc = `{
	  "defaultAction": "SCMP_ACT_ERRNO",
	  "defaultErrnoRet": 1,
	  "defaultErrno": "ENOSYS",
	  "architectures": ["SCMP_ARCH_X86_64"],
	  "syscalls": [
	    {"names": ["read"], "action": "SCMP_ACT_ALLOW"},
	    {"names": ["chown"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "errno": "EACCES"},
	    {"names": ["mount"], "action": "SCMP_ACT_ALLOW", "includes": {"caps": ["CAP_SYS_ADMIN"]}},
	    {"names": ["bpf"], "action": "SCMP_ACT_ALLOW", "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
	    {"names": ["ptrace"], "action": "SCMP_ACT_ALLOW", "includes": {"minKernel": "9.9"}},
	    {"names": ["kcmp"], "action": "SCMP_ACT_ALLOW", "excludes": {"minKernel": "3.0"}}
	  ]
	}`
	rules := func(opts DockerOptions) (*Policy, map[string]Action) {
		p, err := ParseDocker([]byte(doc), opts)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]Action{}
		for _, r := range p.Rules {
			m[r.Syscall] = r.Action
		}
		return p, m
	}
	p, m := rules(DockerOptions{Arch: ArchX86_64, ContainersCommon: true, Caps: []string{"CAP_CHOWN"}})
	if p.DefaultAction != ActErrno(38) || m["chown"] != ActErrno(13) {
		t.Errorf("errno names: default %v chown %v", p.DefaultAction, m["chown"])
	}
	if _, ok := m["mount"]; ok {
		t.Error("mount without CAP_SYS_ADMIN")
	}
	if _, ok := m["bpf"]; !ok {
		t.Error("bpf missing")
	}
	if _, ok := m["ptrace"]; !ok || m["kcmp"] != ActAllow {
		t.Error("minKernel is not ignored")
	}
	// Without capabilities every capability condition is skipped.
	_, m = rules(DockerOptions{Arch: ArchX86_64, ContainersCommon: true})
	if _, ok := m["mount"]; !ok {
		t.Error("nil Caps: mount missing")
	}
	if _, ok := m["bpf"]; !ok {
		t.Error("nil Caps: bpf missing")
	}
	// The moby reading keeps errnoRet and honours minKernel.
	p, m = rules(DockerOptions{Arch: ArchX86_64, Caps: []string{"CAP_CHOWN"}, KernelVersion: "6.1.0"})
	if p.DefaultAction != ActErrno(1) || m["chown"] != ActErrno(1) {
		t.Errorf("moby errno: default %v chown %v", p.DefaultAction, m["chown"])
	}
	if _, ok := m["ptrace"]; ok {
		t.Error("moby: ptrace with minKernel 9.9")
	}
	for _, bad := range []string{`"errno": "EBOGUS"`, `"errno": "-3"`} {
		d := `{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_ERRNO",` + bad + `}]}`
		if _, err := ParseDocker([]byte(d), DockerOptions{Arch: ArchX86_64, ContainersCommon: true}); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestMarshalDockerContainersCommon(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(38),
		Arches:        []Arch{ArchX86_64},
		Rules:         []Rule{{Syscall: "chown", Action: ActErrno(13)}, {Syscall: "read", Action: ActAllow}},
	}
	data, err := p.MarshalDockerWith(DockerMarshalOptions{ContainersCommon: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"defaultErrno": "ENOSYS"`, `"defaultErrnoRet": 38`, `"errno": "EACCES"`, `"errnoRet": 13`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %s in\n%s", want, data)
		}
	}
	plain, _ := p.MarshalDocker()
	if strings.Contains(string(plain), `"errno"`) || strings.Contains(string(plain), "defaultErrno\"") {
		t.Errorf("moby output has extensions:\n%s", plain)
	}
}
