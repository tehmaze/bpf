package seccomp

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/testenv"
)

func TestParseOCI(t *testing.T) {
	const doc = `{
	  "defaultAction": "SCMP_ACT_ALLOW",
	  "architectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32", "SCMP_ARCH_X86_64"],
	  "flags": ["SECCOMP_FILTER_FLAG_LOG"],
	  "listenerPath": "/run/agent.sock",
	  "somethingNew": 1,
	  "syscalls": [
	    {"names": ["getcwd", "chmod"], "action": "SCMP_ACT_ERRNO"},
	    {"names": ["ptrace"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38},
	    {"names": ["clone"], "action": "SCMP_ACT_KILL_PROCESS",
	     "args": [{"index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]},
	    {"names": ["open"], "action": "SCMP_ACT_TRACE", "errnoRet": 5}
	  ]
	}`
	p, err := ParseOCI([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if p.DefaultAction != ActAllow || !slices.Equal(p.Arches, []Arch{ArchI386, ArchX32, ArchX86_64}) {
		t.Fatalf("policy = %+v", p)
	}
	want := []Rule{
		{Syscall: "getcwd", Action: ActErrno(1)}, {Syscall: "chmod", Action: ActErrno(1)},
		{Syscall: "ptrace", Action: ActErrno(38)},
		{Syscall: "clone", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 2114060288}}},
		{Syscall: "open", Action: ActTrace(5)},
	}
	if len(p.Rules) != len(want) {
		t.Fatalf("rules = %+v", p.Rules)
	}
	for i, r := range want {
		g := p.Rules[i]
		if g.Syscall != r.Syscall || g.Action != r.Action || !slices.Equal(g.Conds, r.Conds) {
			t.Errorf("rule %d = %+v, want %+v", i, g, r)
		}
	}
	if _, err := p.Compile(); err != nil {
		t.Fatal(err)
	}
}

func TestParseOCIErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"syntax":         `{`,
		"no action":      `{}`,
		"unknown action": `{"defaultAction":"SCMP_ACT_NOPE"}`,
		"errno on allow": `{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","errnoRet":1}]}`,
		"default errno":  `{"defaultAction":"SCMP_ACT_KILL","defaultErrnoRet":3}`,
		"errno too big":  `{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":70000}`,
		"bad op":         `{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"op":"SCMP_CMP_XX"}]}]}`,
		"bad index":      `{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{"index":6,"op":"SCMP_CMP_EQ"}]}]}`,
		"no names":       `{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"action":"SCMP_ACT_ALLOW"}]}`,
		"unknown arch":   `{"defaultAction":"SCMP_ACT_KILL","architectures":["SCMP_ARCH_PPC64LE"]}`,
	} {
		if _, err := ParseOCI([]byte(doc)); err != nil {
			t.Logf("%s: %v", name, err)
		} else {
			t.Errorf("%s: no error", name)
		}
	}
	// Default errno for a defaultAction of ERRNO.
	p, err := ParseOCI([]byte(`{"defaultAction":"SCMP_ACT_ERRNO"}`))
	if err != nil || p.DefaultAction != ActErrno(1) {
		t.Errorf("default ERRNO = %v, %v", p, err)
	}
}

// canonical returns the sorted, expanded rule set of p as strings.
func canonical(p *Policy) []string {
	var out []string
	for _, r := range p.Rules {
		out = append(out, r.Syscall+"|"+r.Action.String()+"|"+condKey(r.Conds))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestOCIRoundTrip(t *testing.T) {
	testenv.SkipUnderRace(t)
	rng := rand.New(rand.NewPCG(5, 6))
	written, rewritten := 0, 0
	for i := range 300 {
		p := randomPolicy(rng)
		p.BadArchAction = ActKillThread
		data, err := p.MarshalOCI()
		if errors.Is(err, ErrNotRepresentable) {
			continue // overlapping rules MarshalOCI cannot write exactly
		}
		if err != nil {
			t.Fatal(err)
		}
		written++
		q, err := ParseOCI(data)
		if err != nil {
			t.Fatalf("%s\n%v", data, err)
		}
		if q.DefaultAction != p.DefaultAction || !slices.Equal(q.Arches, p.Arches) {
			t.Fatalf("round trip differs:\n%+v\n%+v\n%s", p, q, data)
		}
		if !slices.Equal(canonical(p), canonical(q)) {
			// Overlapping rules were rewritten: the filters must still agree.
			rewritten++
			opts := CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp}
			a, errA := p.CompileWith(opts)
			b, errB := q.CompileWith(opts)
			if errA != nil || errB != nil {
				t.Fatalf("policy %d: compile: %v, %v", i, errA, errB)
			}
			if eq, w, err := Equivalent(a, b); err != nil || !eq {
				t.Fatalf("policy %d: rewrite changed the filter (%v) at %+v:\n%s", i, err, w, data)
			}
		}
		data2, err := q.MarshalOCI()
		if err != nil || string(data) != string(data2) {
			t.Fatalf("marshal not stable: %v\n%s\n%s", err, data, data2)
		}
		// Same behaviour.
		for range 20 {
			arch, d := randomCall(rng, p)
			if a, b := p.Evaluate(arch, &d), q.Evaluate(arch, &d); a != b {
				t.Fatalf("policy %d: Evaluate %v vs %v", i, a, b)
			}
		}
	}
	t.Logf("%d of 300 written, %d of them with rewritten overlaps", written, rewritten)
	if written < 100 || rewritten == 0 {
		t.Errorf("too few policies exercised: %d written, %d rewritten", written, rewritten)
	}
}

func TestMarshalOCIGrouping(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64},
		Rules: []Rule{
			{Syscall: "write", Action: ActAllow}, {Syscall: "read", Action: ActAllow},
			{Syscall: "read", Action: ActAllow}, {Syscall: "open", Action: ActErrno(13)},
		},
	}
	data, err := p.MarshalOCI()
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, `"names": [
        "read",
        "write"
      ]`) && !strings.Contains(strings.Join(strings.Fields(s), ""), `"names":["read","write"]`) {
		t.Errorf("names not grouped and sorted:\n%s", s)
	}
	if strings.Contains(s, "defaultErrnoRet") {
		t.Errorf("default EPERM written out:\n%s", s)
	}
	p.BadArchAction = ActAllow
	if _, err := p.MarshalOCI(); err == nil {
		t.Error("BadArchAction accepted")
	}
}

func loadDocker(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDockerDefaultProfile(t *testing.T) {
	data := loadDocker(t)
	for _, tc := range []struct {
		arch    Arch
		arches  int
		kernel  string
		minRule int
	}{
		{ArchX86_64, 3, "6.1.0-18-amd64", 300},
		{ArchX86_64, 3, "", 300},
		{ArchAARCH64, 2, "5.15.0", 250},
		{ArchRISCV64, 1, "6.8.0", 250},
	} {
		p, err := ParseDocker(data, DockerOptions{Arch: tc.arch, Caps: DockerDefaultCapabilities(), KernelVersion: tc.kernel})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Arches) != tc.arches || p.Arches[0] != tc.arch {
			t.Errorf("%v: arches = %v", tc.arch, p.Arches)
		}
		if p.DefaultAction != ActErrno(1) {
			t.Errorf("default = %v", p.DefaultAction)
		}
		if len(p.Rules) < tc.minRule {
			t.Errorf("%v: only %d rules", tc.arch, len(p.Rules))
		}
		prog, err := p.CompileWith(CompileOptions{Multiplexed: MultiplexLibseccomp})
		if err != nil {
			t.Fatal(err)
		}
		// Docker's profile restricts the socket family, which i386 routes
		// through socketcall: the default mode refuses to compile it there.
		_, err = p.Compile()
		if hasI386 := slices.Contains(p.Arches, ArchI386); hasI386 != errors.Is(err, ErrMultiplexedConds) || (!hasI386 && err != nil) {
			t.Errorf("%v: Compile error %v, with i386 in the policy: %v", tc.arch, err, hasI386)
		}
		t.Logf("docker default, %v kernel %q: %d rules, %d instructions", tc.arch, tc.kernel, len(p.Rules), len(prog))
		if err := ValidateFilter(prog); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDockerSemantics(t *testing.T) {
	data := loadDocker(t)
	rules := func(opts DockerOptions) map[string]bool {
		p, err := ParseDocker(data, opts)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, r := range p.Rules {
			m[r.Syscall] = true
		}
		return m
	}
	noCaps := rules(DockerOptions{Arch: ArchX86_64})
	sysAdmin := rules(DockerOptions{Arch: ArchX86_64, Caps: []string{"CAP_SYS_ADMIN"}})
	if noCaps["mount"] || !sysAdmin["mount"] {
		t.Errorf("CAP_SYS_ADMIN gating: without %v with %v", noCaps["mount"], sysAdmin["mount"])
	}
	// "read" is unconditional.
	if !noCaps["read"] {
		t.Error("read missing")
	}
	// An excludes entry: the file holds one with CAP_SYS_ADMIN; compare
	// the rule sets with and without it, so something must change.
	ptraceOld := rules(DockerOptions{Arch: ArchX86_64, KernelVersion: "4.7.0"})
	ptraceNew := rules(DockerOptions{Arch: ArchX86_64, KernelVersion: "4.8.1"})
	if ptraceOld["ptrace"] || !ptraceNew["ptrace"] {
		t.Errorf("minKernel 4.8: old %v new %v", ptraceOld["ptrace"], ptraceNew["ptrace"])
	}
	// Syscalls only for another arch are dropped.
	if rules(DockerOptions{Arch: ArchX86_64})["s390_pci_mmio_read"] {
		t.Error("s390 call included on amd64")
	}
}

func TestDockerSynthetic(t *testing.T) {
	const doc = `{
	  "defaultAction": "SCMP_ACT_ERRNO",
	  "syscalls": [
	    {"name": "a", "action": "SCMP_ACT_ALLOW"},
	    {"names": ["b"], "action": "SCMP_ACT_ALLOW", "includes": {"caps": ["CAP_X", "CAP_Y"]}},
	    {"names": ["c"], "action": "SCMP_ACT_ALLOW", "excludes": {"caps": ["CAP_X", "CAP_Y"]}},
	    {"names": ["d"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["arm64"]}},
	    {"names": ["e"], "action": "SCMP_ACT_ALLOW", "excludes": {"arches": ["amd64"]}},
	    {"names": ["f"], "action": "SCMP_ACT_ALLOW", "includes": {"minKernel": "5.10"}},
	    {"names": ["g"], "action": "SCMP_ACT_ALLOW", "excludes": {"minKernel": "5.10"}}
	  ]
	}`
	names := func(o DockerOptions) string {
		p, err := ParseDocker([]byte(doc), o)
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, r := range p.Rules {
			n = append(n, r.Syscall)
		}
		return strings.Join(n, "")
	}
	for _, tc := range []struct {
		o    DockerOptions
		want string
	}{
		{DockerOptions{Arch: ArchX86_64, KernelVersion: "5.4"}, "acg"},
		{DockerOptions{Arch: ArchX86_64, KernelVersion: "5.10.3-foo"}, "acf"},
		{DockerOptions{Arch: ArchX86_64, Caps: []string{"CAP_X"}, KernelVersion: "6.0"}, "af"},
		{DockerOptions{Arch: ArchX86_64, Caps: []string{"CAP_X", "CAP_Y"}, KernelVersion: "6.0"}, "abf"},
		{DockerOptions{Arch: ArchAARCH64, KernelVersion: "5.4"}, "acdeg"},
		{DockerOptions{Arch: ArchAARCH64}, "acdef"},
	} {
		if got := names(tc.o); got != tc.want {
			t.Errorf("%+v: got %q want %q", tc.o, got, tc.want)
		}
	}
	for name, doc := range map[string]string{
		"both name and names": `{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"name":"a","names":["b"],"action":"SCMP_ACT_ALLOW"}]}`,
		"both arch forms":     `{"defaultAction":"SCMP_ACT_KILL","architectures":["SCMP_ARCH_X86_64"],"archMap":[{"architecture":"SCMP_ARCH_X86_64"}]}`,
		"bad minKernel":       `{"defaultAction":"SCMP_ACT_KILL","syscalls":[{"names":["a"],"action":"SCMP_ACT_ALLOW","includes":{"minKernel":"5"}}]}`,
		"no default":          `{}`,
	} {
		if _, err := ParseDocker([]byte(doc), DockerOptions{Arch: ArchX86_64}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseDocker([]byte(doc), DockerOptions{}); err == nil {
		t.Error("missing Arch accepted")
	}
	if _, err := ParseDocker([]byte(doc), DockerOptions{Arch: ArchX86_64, KernelVersion: "banana"}); err == nil {
		t.Error("bad kernel version accepted")
	}
}

// TestDockerBehaviour checks a few verdicts of the compiled default profile.
func TestDockerBehaviour(t *testing.T) {
	p, err := ParseDocker(loadDocker(t), DockerOptions{Arch: ArchX86_64, Caps: DockerDefaultCapabilities(), KernelVersion: "6.1"})
	if err != nil {
		t.Fatal(err)
	}
	prog, err := p.CompileWith(CompileOptions{Multiplexed: MultiplexLibseccomp})
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args ...uint64) Data {
		nr, ok := ArchX86_64.Syscall(name)
		if !ok {
			t.Fatalf("no syscall %s", name)
		}
		d := Data{NR: nr, Arch: uint32(ArchX86_64)}
		copy(d.Args[:], args)
		return d
	}
	for _, tc := range []struct {
		d    Data
		want Action
	}{
		{call("read"), ActAllow},
		{call("reboot"), ActErrno(1)},
		{call("mount"), ActErrno(1)},
		{call("personality", 0), ActAllow},
		{call("personality", 0x20000), ActAllow},
		{call("personality", 0x20008), ActAllow},
		{call("personality", 0xffffffff), ActAllow},
		{call("personality", 7), ActErrno(1)},
		{call("clone", 0), ActAllow},
		{call("clone", 0x10000000), ActErrno(1)}, // CLONE_NEWUSER
	} {
		for _, order := range orders {
			prog, err := p.CompileWith(CompileOptions{ByteOrder: order, Multiplexed: MultiplexLibseccomp})
			if err != nil {
				t.Fatal(err)
			}
			if got := runProg(t, prog, order, &tc.d); got != tc.want {
				t.Errorf("nr %d args %v order %v: %v, want %v", tc.d.NR, tc.d.Args[0], order, got, tc.want)
			}
		}
		if got := p.Evaluate(ArchX86_64, &tc.d); got != tc.want {
			t.Errorf("Evaluate nr %d args %v: %v, want %v", tc.d.NR, tc.d.Args[0], got, tc.want)
		}
	}
	// Random differential run over the large program.
	rng := rand.New(rand.NewPCG(9, 9))
	vm, _ := NewFilter(prog, binary.NativeEndian)
	for range 20000 {
		d := Data{NR: int32(rng.IntN(460)), Arch: uint32(ArchX86_64)}
		if rng.IntN(20) == 0 {
			d.NR |= X32SyscallBit
		}
		for i := range d.Args {
			d.Args[i] = edgeValues[rng.IntN(len(edgeValues))]
		}
		got, _ := vm.Run(&d)
		if want := p.Evaluate(ArchX86_64, &d); Action(got) != want {
			t.Fatalf("nr %d args %#x: %v, want %v", d.NR, d.Args, got, want)
		}
	}
}

// TestDockerKernelField checks that DockerOptions.Kernel and the textual
// KernelVersion select the same entries.
func TestDockerKernelField(t *testing.T) {
	doc := `{"defaultAction":"SCMP_ACT_KILL","syscalls":[
	    {"names":["a"],"action":"SCMP_ACT_ALLOW","includes":{"minKernel":"5.10"}},
	    {"names":["b"],"action":"SCMP_ACT_ALLOW","excludes":{"minKernel":"5.10"}}]}`
	names := func(o DockerOptions) string {
		o.Arch = ArchX86_64
		p, err := ParseDocker([]byte(doc), o)
		if err != nil {
			t.Fatal(err)
		}
		var s string
		for _, r := range p.Rules {
			s += r.Syscall
		}
		return s
	}
	for _, tc := range []struct {
		o    DockerOptions
		want string
	}{
		{DockerOptions{Kernel: bpf.KernelVersion{Major: 5, Minor: 4}}, "b"},
		{DockerOptions{Kernel: bpf.KernelVersion{Major: 5, Minor: 10}}, "a"},
		{DockerOptions{KernelVersion: "5.9.1-foo"}, "b"},
		{DockerOptions{KernelVersion: "latest"}, "a"},
		{DockerOptions{Kernel: bpf.KernelVersion{Major: 6, Minor: 1}, KernelVersion: "4.0"}, "a"},
		{DockerOptions{}, "a"},
	} {
		if got := names(tc.o); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.o, got, tc.want)
		}
	}
}
