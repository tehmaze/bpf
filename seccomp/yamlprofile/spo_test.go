package yamlprofile_test

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

var update = flag.Bool("update", false, "rewrite the encoder fixtures")

const spoDir = "../testdata/spo"

// spoDocs splits every YAML file of the fixture directory into documents
// and indexes them by metadata.name, like the oracle generator does.
func spoDocs(t testing.TB) (byName map[string][]byte, names []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(spoDir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no SPO fixtures: %v", err)
	}
	byName = map[string][]byte{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range bytes.Split(data, []byte("\n---")) {
			if len(bytes.TrimSpace(doc)) == 0 {
				continue
			}
			name := ""
			for _, l := range strings.Split(string(doc), "\n") {
				if rest, ok := strings.CutPrefix(l, "  name: "); ok {
					name = strings.TrimSpace(rest)
					break
				}
			}
			if name == "" {
				t.Fatalf("%s: a document has no metadata.name", f)
			}
			byName[name] = doc
			names = append(names, name)
		}
	}
	return byName, names
}

// TestSPOOracle compares the verdicts of every fixture profile, decoded
// here, with those of the profile the operator's own code installs.
func TestSPOOracle(t *testing.T) {
	docs, names := spoDocs(t)
	resolve := func(name string) ([]byte, error) {
		if d, ok := docs[name]; ok {
			return d, nil
		}
		return nil, fmt.Errorf("no profile %q", name)
	}
	arches := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			got, err := yamlprofile.ParseSPO(docs[name], yamlprofile.SPOOptions{Resolve: resolve, Arches: arches})
			if err != nil {
				t.Fatal(err)
			}
			golden, err := os.ReadFile(filepath.Join(spoDir, name+".oci.json"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := seccomp.ParseOCI(golden)
			if err != nil {
				t.Fatal(err)
			}
			if len(want.Arches) == 0 {
				want.Arches = arches
			}
			if got.Name != name {
				t.Errorf("name = %q", got.Name)
			}
			if got.Policy.DefaultAction != want.DefaultAction {
				t.Errorf("default action = %v, want %v", got.Policy.DefaultAction, want.DefaultAction)
			}
			compareVerdicts(t, name, want.Arches, probeValues(want), policyVerdicts(t, want), policyVerdicts(t, got.Policy))
		})
	}
}

func TestSPOBaseProfiles(t *testing.T) {
	docs, _ := spoDocs(t)
	resolve := func(name string) ([]byte, error) {
		if d, ok := docs[name]; ok {
			return d, nil
		}
		return nil, os.ErrNotExist
	}
	p, err := yamlprofile.ParseSPO(docs["chained"], yamlprofile.SPOOptions{Resolve: resolve})
	if err != nil {
		t.Fatal(err)
	}
	if p.BaseProfileName != "web-derived" {
		t.Errorf("BaseProfileName = %q", p.BaseProfileName)
	}
	// "read" comes from runc-v1.6.0, two levels down.
	d := seccomp.Data{Arch: seccomp.ArchX86_64.AuditArch(), NR: 0}
	if got := p.Policy.Evaluate(seccomp.ArchX86_64, &d); got != seccomp.ActAllow {
		t.Errorf("read = %v", got)
	}
	// write is allowed by the base and denied by the profile: the union of
	// the operator keeps the allow.
	d.NR = 1
	if got := p.Policy.Evaluate(seccomp.ArchX86_64, &d); got != seccomp.ActAllow {
		t.Errorf("write = %v", got)
	}

	if _, err := yamlprofile.ParseSPO(docs["chained"], yamlprofile.SPOOptions{}); !errors.Is(err, yamlprofile.ErrNoResolver) {
		t.Errorf("no resolver: %v", err)
	}
	var e *yamlprofile.Error
	if _, err := yamlprofile.ParseSPO(docs["chained"], yamlprofile.SPOOptions{Resolve: func(string) ([]byte, error) { return nil, os.ErrNotExist }}); !errors.As(err, &e) || !errors.Is(err, os.ErrNotExist) || e.Line == 0 {
		t.Errorf("resolver error: %v", err)
	}
	loop := func(name string) ([]byte, error) {
		return []byte("apiVersion: security-profiles-operator.x-k8s.io/v1\nkind: SeccompProfile\nmetadata: {name: " + name + "}\nspec:\n  defaultAction: SCMP_ACT_ERRNO\n  baseProfileName: " + name + "\n"), nil
	}
	if _, err := yamlprofile.ParseSPO(docs["chained"], yamlprofile.SPOOptions{Resolve: loop}); !errors.Is(err, yamlprofile.ErrBaseCycle) {
		t.Errorf("loop: %v", err)
	}
}

func TestParseSPOAll(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(spoDir, "seccompprofile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	all, err := yamlprofile.ParseSPOAll(data, yamlprofile.SPOOptions{Arches: []seccomp.Arch{seccomp.ArchX86_64}})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 || all[0].Name != "profile-block-all" || all[3].Policy.DefaultAction != seccomp.ActLog {
		t.Errorf("profiles: %d", len(all))
	}
	if _, err := yamlprofile.ParseSPO(data, yamlprofile.SPOOptions{}); err == nil {
		t.Error("ParseSPO accepted several documents")
	}
}

func TestSPOErrors(t *testing.T) {
	const head = "apiVersion: security-profiles-operator.x-k8s.io/v1\nkind: SeccompProfile\nmetadata:\n  name: x\n"
	for name, tc := range map[string]struct {
		doc       string
		line, col int
		msg       string
	}{
		"syntax":      {"a: [", 0, 0, ""},
		"api version": {"apiVersion: v1\nkind: SeccompProfile\nspec: {}\n", 1, 13, "unsupported apiVersion"},
		"kind":        {"apiVersion: security-profiles-operator.x-k8s.io/v1\nkind: Pod\nspec: {}\n", 2, 7, "expected SeccompProfile"},
		"no spec":     {head, 0, 0, "missing spec"},
		"unknown":     {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  default_action: x\n", 7, 3, "unknown field"},
		"action":      {head + "spec:\n  defaultAction: SCMP_ACT_NOPE\n", 6, 18, "unknown action"},
		"notify":      {head + "spec:\n  defaultAction: SCMP_ACT_NOTIFY\n", 6, 18, "default action"},
		"arch":        {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  architectures: [SCMP_ARCH_VAX]\n", 7, 19, "unsupported architecture"},
		"errno range": {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ERRNO\n    names: [read]\n    errnoRet: 5000\n", 10, 15, "out of range"},
		"errno allow": {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n    names: [read]\n    errnoRet: 5\n", 10, 15, "only valid"},
		"no names":    {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n", 8, 5, "at least one name"},
		"op":          {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n    names: [read]\n    args:\n    - {index: 0, op: SCMP_CMP_XX}\n", 11, 22, "unknown operator"},
		"index":       {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n    names: [read]\n    args:\n    - {index: 9, op: SCMP_CMP_EQ}\n", 11, 15, "out of range"},
		"negative":    {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n    names: [read]\n    args:\n    - {index: 0, value: -1, op: SCMP_CMP_EQ}\n", 11, 25, "negative"},
		"int64":       {head + "spec:\n  defaultAction: SCMP_ACT_ALLOW\n  syscalls:\n  - action: SCMP_ACT_ALLOW\n    names: [read]\n    args:\n    - {index: 0, value: 0xffffffffffffffff, op: SCMP_CMP_EQ}\n", 11, 25, "int64"},
		"not a map":   {head + "spec: 3\n", 5, 7, "expected a mapping"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := yamlprofile.ParseSPO([]byte(tc.doc), yamlprofile.SPOOptions{})
			if err == nil {
				t.Fatal("no error")
			}
			var e *yamlprofile.Error
			if !errors.As(err, &e) {
				t.Fatalf("error %T is not an *Error: %v", err, err)
			}
			if tc.line != 0 && (e.Line != tc.line || e.Column != tc.col) {
				t.Errorf("position %d:%d, want %d:%d (%v)", e.Line, e.Column, tc.line, tc.col, err)
			}
			if !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("error %q lacks %q", err, tc.msg)
			}
		})
	}
	if _, err := yamlprofile.ParseSPO(nil, yamlprofile.SPOOptions{}); err == nil {
		t.Error("empty input accepted")
	}
}

// spoPolicy is a policy MarshalSPO can write.
func spoPolicy() *seccomp.Policy {
	return &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "openat", Action: seccomp.ActAllow},
			{Syscall: "socket", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1}}},
			{Syscall: "clone", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpMaskedEqual, Value: 0x7e020000}}},
			{Syscall: "ioctl", Action: seccomp.ActLog, Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpNotEqual, Value: 0x5401}}},
			{Syscall: "chown", Action: seccomp.ActErrno(13)},
			{Syscall: "kill", Action: seccomp.ActTrap},
			{Syscall: "ptrace", Action: seccomp.ActKillProcess},
			{Syscall: "personality", Action: seccomp.ActKillThread, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpGreaterThan, Value: 8}}},
			{Syscall: "prctl", Action: seccomp.ActTrace(7)},
			{Syscall: "getpid", Action: seccomp.ActNotify},
		},
	}
}

// TestSPOEncoderOracle writes a policy as an SPO profile, checks the text
// against the committed fixture and the operator's reading of it, which
// parses the fixture with the CRD types (rejecting unknown fields) and
// merges it, against the policy.
func TestSPOEncoderOracle(t *testing.T) {
	p := spoPolicy()
	data, err := yamlprofile.MarshalSPO(p, "encoded")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spoDir, "encoded.yaml")
	if *update {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Errorf("encoder output differs from %s (run go test -update, then the oracle's gen.sh):\n%s", path, data)
	}
	golden, err := os.ReadFile(filepath.Join(spoDir, "encoded.oci.json"))
	if err != nil {
		t.Fatal(err)
	}
	op, err := seccomp.ParseOCI(golden)
	if err != nil {
		t.Fatal(err)
	}
	compareVerdicts(t, "encoded", p.Arches, probeValues(p), policyVerdicts(t, p), policyVerdicts(t, op))

	// And back through our own decoder.
	q, err := yamlprofile.ParseSPO(data, yamlprofile.SPOOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if q.Name != "encoded" || q.APIVersion != yamlprofile.SPOAPIVersion {
		t.Errorf("round trip: %+v", q)
	}
	compareVerdicts(t, "decoded", p.Arches, probeValues(p), policyVerdicts(t, p), policyVerdicts(t, q.Policy))
}

func TestSPONotRepresentable(t *testing.T) {
	base := func() *seccomp.Policy {
		return &seccomp.Policy{DefaultAction: seccomp.ActErrno(1), Arches: []seccomp.Arch{seccomp.ArchX86_64},
			Rules: []seccomp.Rule{{Syscall: "read", Action: seccomp.ActAllow}}}
	}
	for name, mod := range map[string]func(p *seccomp.Policy){
		"default errno":  func(p *seccomp.Policy) { p.DefaultAction = seccomp.ActErrno(38) },
		"default notify": func(p *seccomp.Policy) { p.DefaultAction = seccomp.ActNotify },
		"errno 0":        func(p *seccomp.Policy) { p.Rules[0].Action = seccomp.ActErrno(0) },
		"errno big":      func(p *seccomp.Policy) { p.Rules[0].Action = seccomp.ActErrno(5000) },
		"big value": func(p *seccomp.Policy) {
			p.Rules[0].Conds = []seccomp.Cond{{Op: seccomp.OpEqual, Value: 1 << 63}}
		},
		"width 32 lt": func(p *seccomp.Policy) {
			p.Rules[0].Conds = []seccomp.Cond{{Op: seccomp.OpLessThan, Value: 1, Width: 32}}
		},
		"bad arch action": func(p *seccomp.Policy) { p.BadArchAction = seccomp.ActTrap },
		"per-arch rule": func(p *seccomp.Policy) {
			p.Arches = append(p.Arches, seccomp.ArchAARCH64)
			p.Rules[0].Arches = []seccomp.Arch{seccomp.ArchX86_64}
		},
	} {
		p := base()
		mod(p)
		_, err := yamlprofile.MarshalSPO(p, "x")
		if err == nil || (!errors.Is(err, seccomp.ErrNotRepresentable) && name != "bad arch action") {
			t.Errorf("%s: error %v", name, err)
		}
	}
	if _, err := yamlprofile.MarshalSPO(base(), "Not_A_Name"); err == nil {
		t.Error("bad object name accepted")
	}
	if _, err := (&yamlprofile.SPOProfile{}).Marshal(); err == nil {
		t.Error("nil policy accepted")
	}
}

func spoRoundTrip(t *testing.T, data []byte) {
	t.Helper()
	p := policyFromBytes(data, []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64, seccomp.ArchI386})
	out, err := yamlprofile.MarshalSPO(p, "fuzz")
	if err != nil {
		if errors.Is(err, seccomp.ErrNotRepresentable) {
			return
		}
		t.Fatalf("marshal: %v\n%+v", err, p)
	}
	q, err := yamlprofile.ParseSPO(out, yamlprofile.SPOOptions{})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	if q.Policy.DefaultAction != p.DefaultAction {
		t.Fatalf("default %v, want %v", q.Policy.DefaultAction, p.DefaultAction)
	}
	for _, arch := range p.Arches {
		for _, v := range probeValues(p) {
			for _, name := range pool {
				nr, ok := arch.Syscall(name)
				if !ok {
					continue
				}
				d := seccomp.Data{NR: nr, Arch: arch.AuditArch(), Args: [6]uint64{v, v, v}}
				if w, g := p.Evaluate(arch, &d), q.Policy.Evaluate(arch, &d); w != g {
					t.Fatalf("%v %s(%#x): %v, round trip %v\n%s", arch, name, v, w, g, out)
				}
			}
		}
	}
}

func TestSPORoundTrip(t *testing.T) {
	for _, b := range seedBytes(300) {
		spoRoundTrip(t, b)
	}
}

func FuzzSPORoundTrip(f *testing.F) {
	for _, b := range seedBytes(30) {
		f.Add(b)
	}
	f.Fuzz(spoRoundTrip)
}

// TestSPOWritesZeroValue keeps value: 0 in the output: a condition against
// zero, such as personality NotEqual PER_LINUX, must not lose its operand.
func TestSPOWritesZeroValue(t *testing.T) {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "personality", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpNotEqual, Value: 0}}},
		},
	}

	out, err := yamlprofile.MarshalSPO(p, "personality")
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(out), "value: 0\n") {
		t.Errorf("no value: 0 in\n%s", out)
	}

	if _, err := yamlprofile.ParseSPO(out, yamlprofile.SPOOptions{}); err != nil {
		t.Errorf("parse: %v\n%s", err, out)
	}
}

// onBasePolicies are a base profile and a policy that adds rules to it.
func onBasePolicies() (base, p *seccomp.Policy) {
	arches := []seccomp.Arch{seccomp.ArchX86_64}
	base = &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        arches,
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "exit_group", Action: seccomp.ActAllow},
		},
	}
	p = &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        arches,
		Rules: append(slices.Clone(base.Rules),
			seccomp.Rule{Syscall: "openat", Action: seccomp.ActAllow},
			seccomp.Rule{Syscall: "socket", Action: seccomp.ActAllow, Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 1}}},
		),
	}

	return base, p
}

func TestMarshalOnBase(t *testing.T) {
	base, p := onBasePolicies()

	baseYAML, err := yamlprofile.MarshalSPO(base, "base")
	if err != nil {
		t.Fatal(err)
	}

	out, err := (&yamlprofile.SPOProfile{Name: "app", Policy: p}).MarshalOnBase("base", base)
	if err != nil {
		t.Fatal(err)
	}

	text := string(out)
	if !strings.Contains(text, "baseProfileName: base\n") {
		t.Errorf("no baseProfileName:\n%s", text)
	}

	if strings.Contains(text, "- read") || strings.Contains(text, "- write") || !strings.Contains(text, "- openat") {
		t.Errorf("not only the rules beyond the base:\n%s", text)
	}

	// The operator's merge of the output gives the policy.
	got, err := yamlprofile.ParseSPO(out, yamlprofile.SPOOptions{
		Resolve: func(name string) ([]byte, error) {
			if name != "base" {
				return nil, errors.New("unknown base " + name)
			}

			return baseYAML, nil
		},
	})
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, text)
	}

	for _, name := range []string{"read", "write", "exit_group", "openat", "socket", "ptrace", "mount"} {
		nr, _ := seccomp.ArchX86_64.Syscall(name)

		for _, a0 := range []uint64{0, 1, 2} {
			d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch(), Args: [6]uint64{a0}}
			if want, have := p.Evaluate(seccomp.ArchX86_64, d), got.Policy.Evaluate(seccomp.ArchX86_64, d); want != have {
				t.Errorf("%s(%d): policy %v, merged %v", name, a0, want, have)
			}
		}
	}
}

func TestMarshalOnBaseRefusals(t *testing.T) {
	base, p := onBasePolicies()

	// A policy that denies what its base allows is not the base plus rules.
	denies := *p
	denies.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(r seccomp.Rule) bool { return r.Syscall == "write" })

	_, err := (&yamlprofile.SPOProfile{Name: "app", Policy: &denies}).MarshalOnBase("base", base)
	if !errors.Is(err, yamlprofile.ErrNotOnBase) {
		t.Errorf("a policy that denies what the base allows: %v", err)
	}

	if _, err := (&yamlprofile.SPOProfile{Name: "app", Policy: p}).MarshalOnBase("Not_A_Name", base); err == nil {
		t.Error("a bad base name is accepted")
	}

	if _, err := (&yamlprofile.SPOProfile{Name: "app", Policy: p}).MarshalOnBase("oci://registry.example/base:1", base); err != nil {
		t.Errorf("oci reference: %v", err)
	}
}

// The resource has no field for the errno of the default action.
func TestSPODefaultErrnoRefusal(t *testing.T) {
	p := &seccomp.Policy{DefaultAction: seccomp.ActErrno(13), Arches: []seccomp.Arch{seccomp.ArchX86_64}}

	_, err := yamlprofile.MarshalSPO(p, "x")
	if !errors.Is(err, seccomp.ErrNotRepresentable) || !strings.Contains(err.Error(), "has no defaultErrnoRet field") {
		t.Errorf("%v", err)
	}
}
