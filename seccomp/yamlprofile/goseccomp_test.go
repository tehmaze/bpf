package yamlprofile_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

const goDir = "../testdata/goseccomp"

var goArchOf = map[string]seccomp.Arch{"amd64": seccomp.ArchX86_64, "arm64": seccomp.ArchAARCH64}

// interpreterOnly lists, per fixture, the system calls left out of the
// comparison with the library's BPF; the reference interpreter tests of this
// file cover their first-match meaning.
var interpreterOnly = map[string][]string{
	"firstmatch": {"write", "ptrace", "mprotect", "openat", "lseek", "getpid"},
	"encoded":    {"write", "kill", "ioctl", "mmap", "mprotect"},
}

// goCheck compares a policy with the BPF go-seccomp-bpf assembled for it.
// The library fails x32 calls (and -1) with ENOSYS and gives other
// architectures the default action; the policy has no x32 rule, so numbers
// with bit 30 set are left out on x86_64.
func goCheck(t *testing.T, label string, p *seccomp.Policy, prog verdictFunc, skip []string) {
	t.Helper()
	arch := p.Arches[0]
	skipNR := map[int32]bool{}
	for _, n := range skip {
		if nr, ok := arch.Syscall(n); ok {
			skipNR[nr] = true
		}
	}
	mask := func(f verdictFunc) verdictFunc {
		return func(d *seccomp.Data) seccomp.Action {
			if skipNR[d.NR] || (arch == seccomp.ArchX86_64 && uint32(d.NR) >= seccomp.X32SyscallBit) {
				return 0
			}
			return f(d)
		}
	}
	got := policyVerdicts(t, p)
	compareVerdicts(t, label, p.Arches, probeValues(p), mask(prog), mask(got))
	// Another architecture gets the default action.
	for _, a := range []seccomp.Arch{seccomp.ArchI386, seccomp.ArchARM, seccomp.ArchRISCV64} {
		d := seccomp.Data{Arch: a.AuditArch(), NR: 0}
		if g, w := got(&d), prog(&d); g != w {
			t.Errorf("%s: arch %v: %v, library %v", label, a, g, w)
		}
	}
}

func TestGoSeccompOracle(t *testing.T) {
	ymls, _ := filepath.Glob(filepath.Join(goDir, "*.yml"))
	if len(ymls) < 4 {
		t.Fatalf("fixtures: %v", ymls)
	}
	for _, f := range ymls {
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for goarch, arch := range goArchOf {
			t.Run(base+"/"+goarch, func(t *testing.T) {
				p, err := yamlprofile.ParseGoSeccomp(data, yamlprofile.GoSeccompOptions{Arch: arch})
				if err != nil {
					t.Fatal(err)
				}
				prog := loadBPF(t, filepath.Join(goDir, base+"."+goarch+".bin"))
				goCheck(t, base+"/"+goarch, p, filterVerdicts(t, prog), interpreterOnly[base])
			})
		}
	}
}

// goPolicy is a policy MarshalGoSeccomp can write.
func goPolicy(arch seccomp.Arch) *seccomp.Policy {
	return &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1), BadArchAction: seccomp.ActErrno(1),
		Arches: []seccomp.Arch{arch},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActErrno(1), Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpGreaterThan, Value: 2}}},
			{Syscall: "mprotect", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 2, Op: seccomp.OpMaskedEqual, Value: 6, ValueTwo: 2}}},
			{Syscall: "mmap", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 3, Op: seccomp.OpEqual, Value: 0x22, Width: 32}}},
			{Syscall: "ioctl", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpNotEqual, Value: 0x5412}}},
			{Syscall: "ioctl", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpLessThan, Value: 0x100}}},
			{Syscall: "ptrace", Action: seccomp.ActKillProcess},
			{Syscall: "kill", Action: seccomp.ActTrap, Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpLessEqual, Value: 9}}},
			{Syscall: "kill", Action: seccomp.ActAllow},
			{Syscall: "getpid", Action: seccomp.ActLog},
			{Syscall: "prctl", Action: seccomp.ActTrace(0)},
			{Syscall: "bpf", Action: seccomp.ActKillThread, Arches: []seccomp.Arch{arch}},
		},
	}
}

// TestGoSeccompEncoderOracle writes a policy as go-seccomp-bpf YAML, checks
// it against the committed fixture, and compares the policy with the BPF the
// library assembles from that fixture.
func TestGoSeccompEncoderOracle(t *testing.T) {
	for _, goarch := range []string{"amd64", "arm64"} {
		arch := goArchOf[goarch]
		p := goPolicy(arch)
		data, err := yamlprofile.MarshalGoSeccomp(p, yamlprofile.GoSeccompEncodeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// One fixture serves both architectures: the YAML has no arch.
		path := filepath.Join(goDir, "encoded.yml")
		if *update && goarch == "amd64" {
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, want) {
			t.Errorf("%s: encoder output differs from %s (go test -update, then gen.sh):\n%s", goarch, path, data)
		}
		prog := loadBPF(t, filepath.Join(goDir, "encoded."+goarch+".bin"))
		goCheck(t, "encoded/"+goarch, p, filterVerdicts(t, prog), interpreterOnly["encoded"])

		// Both spellings read back to the same behaviour.
		for _, bare := range []bool{false, true} {
			out, err := yamlprofile.MarshalGoSeccomp(p, yamlprofile.GoSeccompEncodeOptions{Bare: bare})
			if err != nil {
				t.Fatal(err)
			}
			q, err := yamlprofile.ParseGoSeccomp(out, yamlprofile.GoSeccompOptions{Arch: arch})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			compareVerdicts(t, fmt.Sprintf("reread bare=%v/%s", bare, goarch), p.Arches, probeValues(p), policyVerdicts(t, p), policyVerdicts(t, q))
		}
	}
}

func TestGoSeccompNotRepresentable(t *testing.T) {
	base := func() *seccomp.Policy { return goPolicy(seccomp.ArchX86_64) }
	for name, mod := range map[string]func(p *seccomp.Policy){
		"two arches": func(p *seccomp.Policy) { p.Arches = append(p.Arches, seccomp.ArchAARCH64) },
		"riscv": func(p *seccomp.Policy) {
			p.Arches = []seccomp.Arch{seccomp.ArchRISCV64}
			p.Rules[len(p.Rules)-1].Arches = nil
		},
		"bad arch action": func(p *seccomp.Policy) { p.BadArchAction = seccomp.ActKillProcess },
		"notify":          func(p *seccomp.Policy) { p.Rules[0].Action = seccomp.ActNotify },
		"errno 13":        func(p *seccomp.Policy) { p.Rules[0].Action = seccomp.ActErrno(13) },
		"trace 5":         func(p *seccomp.Policy) { p.Rules[0].Action = seccomp.ActTrace(5) },
		"default notify": func(p *seccomp.Policy) {
			p.DefaultAction, p.BadArchAction = seccomp.ActNotify, seccomp.ActNotify
		},
		"width 32 lt": func(p *seccomp.Policy) {
			p.Rules[0].Conds = []seccomp.Cond{{Op: seccomp.OpLessThan, Value: 1, Width: 32}}
		},
		"no rules": func(p *seccomp.Policy) { p.Rules = nil },
	} {
		p := base()
		mod(p)
		if _, err := yamlprofile.MarshalGoSeccomp(p, yamlprofile.GoSeccompEncodeOptions{}); !errors.Is(err, seccomp.ErrNotRepresentable) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestGoSeccompErrors(t *testing.T) {
	opts := yamlprofile.GoSeccompOptions{Arch: seccomp.ArchX86_64}
	for name, tc := range map[string]struct {
		doc       string
		line, col int
		msg       string
	}{
		"action":       {"default_action: allow\nsyscalls:\n- action: nope\n  names: [read]\n", 3, 11, "invalid action"},
		"default":      {"default_action: nope\nsyscalls:\n- action: allow\n  names: [read]\n", 1, 17, "invalid default_action"},
		"unknown name": {"default_action: allow\nsyscalls:\n- action: allow\n  names: [read, nosuchcall]\n", 4, 17, "unknown syscall"},
		"duplicate":    {"default_action: allow\nsyscalls:\n- action: allow\n  names: [read, read]\n", 4, 17, "duplicate syscall"},
		"mixed":        {"default_action: allow\nsyscalls:\n- action: allow\n  names: [read]\n  names_with_args:\n  - name: read\n    arguments:\n    - {argument: 0, operation: Equal, value: 1}\n", 6, 11, "conditional and unconditional"},
		"operation":    {"default_action: allow\nsyscalls:\n- action: allow\n  names_with_args:\n  - name: read\n    arguments:\n    - {argument: 0, operation: Nope, value: 1}\n", 7, 32, "invalid operation"},
		"argument":     {"default_action: allow\nsyscalls:\n- action: allow\n  names_with_args:\n  - name: read\n    arguments:\n    - {argument: 7, operation: Equal, value: 1}\n", 7, 18, "out of range"},
		"empty":        {"default_action: allow\nsyscalls: []\n", 0, 0, "must not be empty"},
		"field":        {"default_action: allow\nsyscalls:\n- action: allow\n  name: [read]\n", 4, 3, "unknown field"},
	} {
		_, err := yamlprofile.ParseGoSeccomp([]byte(tc.doc), opts)
		var e *yamlprofile.Error
		if !errors.As(err, &e) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tc.line != 0 && (e.Line != tc.line || e.Column != tc.col) {
			t.Errorf("%s: position %d:%d, want %d:%d", name, e.Line, e.Column, tc.line, tc.col)
		}
	}
	if _, err := yamlprofile.ParseGoSeccomp([]byte("default_action: allow\nsyscalls: [{action: allow, names: [read]}]\n"), yamlprofile.GoSeccompOptions{Arch: seccomp.ArchRISCV64}); err == nil {
		t.Error("riscv64 accepted")
	}
}

// refCond and refGroup describe a go-seccomp-bpf policy for a reference
// interpreter that reads the groups in order, as the library's BPF does.
type refCond struct {
	arg uint8
	op  string
	val uint64
}

type refGroup struct {
	action string
	names  []string
	with   map[string][][]refCond // name -> OR of AND lists
}

func (c refCond) holds(args [6]uint64) bool {
	a := args[c.arg]
	switch c.op {
	case "Equal":
		return a == c.val
	case "NotEqual":
		return a != c.val
	case "GreaterThan":
		return a > c.val
	case "LessThan":
		return a < c.val
	case "GreaterOrEqual":
		return a >= c.val
	case "LessOrEqual":
		return a <= c.val
	case "BitsSet":
		return a&c.val != 0
	}
	return a&c.val == 0 // BitsNotSet
}

func refVerdict(def string, groups []refGroup, name string, args [6]uint64) string {
	for _, g := range groups {
		for _, n := range g.names {
			if n == name {
				return g.action
			}
		}
		for _, alt := range g.with[name] {
			ok := true
			for _, c := range alt {
				ok = ok && c.holds(args)
			}
			if ok {
				return g.action
			}
		}
	}
	return def
}

var (
	refOps     = []string{"Equal", "NotEqual", "GreaterThan", "LessThan", "GreaterOrEqual", "LessOrEqual", "BitsSet", "BitsNotSet"}
	refActions = []string{"allow", "errno", "kill_process", "kill_thread", "trap", "log", "trace"}
	refValues  = []uint64{0, 1, 2, 4, 8, 0x10, 0xff, 0x7fffffff, 0xffffffff, 0x100000000, 0x8000000000000000, ^uint64(0)}
)

// goFirstMatch decodes a random first-match policy and compares the result
// with the reference interpreter.
func goFirstMatch(t *testing.T, data []byte) {
	t.Helper()
	s := &byteSource{b: data}
	def := refActions[s.n(len(refActions))]
	var groups []refGroup
	var sb strings.Builder
	fmt.Fprintf(&sb, "default_action: %s\nsyscalls:\n", def)
	used := map[string]bool{}
	for range 1 + s.n(6) {
		g := refGroup{action: refActions[s.n(len(refActions))], with: map[string][][]refCond{}}
		fmt.Fprintf(&sb, "- action: %s\n", g.action)
		seen := map[string]bool{}
		var names []string
		for range s.n(3) {
			if n := pool[s.n(len(pool))]; !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		g.names = names
		if len(names) > 0 {
			fmt.Fprintf(&sb, "  names: [%s]\n", strings.Join(names, ", "))
		}
		var with strings.Builder
		for range s.n(3) {
			n := pool[s.n(len(pool))]
			if seen[n] && len(g.with[n]) == 0 {
				continue // the library rejects a name with and without arguments
			}
			seen[n] = true
			var conds []refCond
			fmt.Fprintf(&with, "  - name: %s\n    arguments:\n", n)
			for range 1 + s.n(3) {
				c := refCond{arg: uint8(s.n(3)), op: refOps[s.n(len(refOps))], val: refValues[s.n(len(refValues))]}
				conds = append(conds, c)
				fmt.Fprintf(&with, "    - {argument: %d, operation: %s, value: %d}\n", c.arg, c.op, c.val)
			}
			g.with[n] = append(g.with[n], conds)
		}
		if with.Len() > 0 {
			sb.WriteString("  names_with_args:\n" + with.String())
		}
		if len(names)+len(g.with) == 0 {
			fmt.Fprintf(&sb, "  names: [read]\n")
			g.names = []string{"read"}
		}
		for _, n := range g.names {
			used[n] = true
		}
		groups = append(groups, g)
	}
	arch := seccomp.ArchX86_64
	if s.n(2) == 1 {
		arch = seccomp.ArchAARCH64
	}
	p, err := yamlprofile.ParseGoSeccomp([]byte(sb.String()), yamlprofile.GoSeccompOptions{Arch: arch})
	if err != nil {
		if errors.Is(err, yamlprofile.ErrTooComplex) {
			return
		}
		t.Fatalf("%v\n%s", err, sb.String())
	}
	for name := range used {
		nr, _ := arch.Syscall(name)
		for _, v := range refValues {
			for i := range 3 {
				var args [6]uint64
				args[i] = v
				args[(i+1)%3] = v ^ 1
				d := seccomp.Data{NR: nr, Arch: arch.AuditArch(), Args: args}
				if got, want := p.Evaluate(arch, &d), refAction(refVerdict(def, groups, name, args)); got != want {
					t.Fatalf("%s%v: got %v, first match gives %v\n%s", name, args[:3], got, want, sb.String())
				}
			}
		}
	}
}

func refAction(name string) seccomp.Action {
	switch name {
	case "allow":
		return seccomp.ActAllow
	case "errno":
		return seccomp.ActErrno(1)
	case "kill_process":
		return seccomp.ActKillProcess
	case "kill_thread":
		return seccomp.ActKillThread
	case "trap":
		return seccomp.ActTrap
	case "log":
		return seccomp.ActLog
	}
	return seccomp.ActTrace(0)
}

func TestGoSeccompFirstMatchRandom(t *testing.T) {
	for _, b := range seedBytes(400) {
		goFirstMatch(t, b)
	}
}

func FuzzGoSeccompFirstMatch(f *testing.F) {
	for _, b := range seedBytes(30) {
		f.Add(b)
	}
	f.Fuzz(goFirstMatch)
}

func goRoundTrip(t *testing.T, data []byte) {
	t.Helper()
	arch := seccomp.ArchX86_64
	if len(data) > 0 && data[0]&1 == 1 {
		arch = seccomp.ArchAARCH64
	}
	p := policyFromBytes(data, []seccomp.Arch{arch})
	p.BadArchAction = p.DefaultAction
	out, err := yamlprofile.MarshalGoSeccomp(p, yamlprofile.GoSeccompEncodeOptions{})
	if err != nil {
		if errors.Is(err, seccomp.ErrNotRepresentable) {
			return
		}
		t.Fatalf("marshal: %v\n%+v", err, p)
	}
	q, err := yamlprofile.ParseGoSeccomp(out, yamlprofile.GoSeccompOptions{Arch: arch})
	if err != nil {
		if errors.Is(err, yamlprofile.ErrTooComplex) {
			return
		}
		t.Fatalf("parse: %v\n%s", err, out)
	}
	for _, v := range probeValues(p) {
		for _, name := range pool {
			nr, _ := arch.Syscall(name)
			for i := range 3 {
				var args [6]uint64
				args[i] = v
				d := seccomp.Data{NR: nr, Arch: arch.AuditArch(), Args: args}
				if w, g := p.Evaluate(arch, &d), q.Evaluate(arch, &d); w != g {
					t.Fatalf("%s(%#x at %d): %v, round trip %v\n%s", name, v, i, w, g, out)
				}
			}
		}
	}
}

func TestGoSeccompRoundTrip(t *testing.T) {
	for _, b := range seedBytes(300) {
		goRoundTrip(t, b)
	}
}

func FuzzGoSeccompRoundTrip(f *testing.F) {
	for _, b := range seedBytes(30) {
		f.Add(b)
	}
	f.Fuzz(goRoundTrip)
}
