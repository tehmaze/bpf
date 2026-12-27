package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

// sameFilter fails unless the imported document decides on every
// architecture as want does.
func sameFilter(t *testing.T, want *seccomp.Policy, doc string) {
	t.Helper()

	f, err := policy.Parse([]byte(doc), policy.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, doc)
	}

	whole, err := f.Documents[0].Compile(policy.Target{})
	if err != nil {
		t.Fatalf("Compile: %v\n%s", err, doc)
	}

	if !slices.Equal(whole.Arches, want.Arches) {
		t.Fatalf("architectures %v, want %v", whole.Arches, want.Arches)
	}

	for _, a := range want.Arches {
		c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{a.String()}})
		if err != nil {
			t.Fatalf("%v: Compile: %v", a, err)
		}

		one := *want
		one.Arches = []seccomp.Arch{a}
		one.Rules = slices.DeleteFunc(slices.Clone(want.Rules), func(r seccomp.Rule) bool {
			return len(r.Arches) > 0 && !slices.Contains(r.Arches, a)
		})

		expected, err := one.Compile()
		if err != nil {
			t.Fatalf("%v: compile the profile: %v", a, err)
		}

		got, err := c.Policy.CompileWith(c.Options)
		if err != nil {
			t.Fatalf("%v: compile the document: %v", a, err)
		}

		equal, witness, err := seccomp.Equivalent(expected, got)
		if err != nil {
			t.Fatalf("%v: %v", a, err)
		}

		if !equal {
			t.Fatalf("%v: not equivalent at nr %d args %#x\n%s", a, witness.NR, witness.Args, doc)
		}
	}
}

// imports runs import and returns the document.
func imports(t *testing.T, args ...string) string {
	t.Helper()

	code, out, errb := exec(t, "", append([]string{"import"}, args...)...)
	if code != exitOK {
		t.Fatalf("import %v: exit %d\n%s", args, code, errb)
	}

	return out
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func TestImportOCI(t *testing.T) {
	files, err := filepath.Glob("../../seccomp/testdata/libseccomp/*.oci.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}

	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			want, err := seccomp.ParseOCI(readFile(t, path))
			if err != nil {
				t.Fatal(err)
			}

			sameFilter(t, want, imports(t, "-from", "oci", path))
			sameFilter(t, want, imports(t, "-from", "oci", "-no-groups", path))
		})
	}
}

func TestImportDocker(t *testing.T) {
	const path = "../../seccomp/testdata/docker-default.json"

	raw := readFile(t, path)

	for _, tc := range []struct {
		arch   string
		native seccomp.Arch
	}{
		{"x86_64,x32", seccomp.ArchX86_64},
		{"x86_64", seccomp.ArchX86_64},
		{"aarch64", seccomp.ArchAARCH64},
		{"arm", seccomp.ArchARM},
		{"riscv64", seccomp.ArchRISCV64},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			want, err := seccomp.ParseDocker(raw, seccomp.DockerOptions{Arch: tc.native, Caps: seccomp.DockerDefaultCapabilities()})
			if err != nil {
				t.Fatal(err)
			}

			want.Arches = nil

			for _, s := range strings.Split(tc.arch, ",") {
				a, err := seccomp.ParseArch(s)
				if err != nil {
					t.Fatal(err)
				}

				want.Arches = append(want.Arches, a)
			}

			sameFilter(t, want, imports(t, "-from", "docker", "-arch", tc.arch, path))
		})
	}

	// The default architectures of x86_64 include i386, where the conditions
	// on socket cannot be written.
	code, out, errb := exec(t, "", "import", "-from", "docker", path)
	if code != exitError || out != "" || !strings.Contains(errb, "-arch x86_64,x32") {
		t.Errorf("with i386: exit %d\n%s\n%s", code, out, errb)
	}
}

func TestImportDockerCapabilities(t *testing.T) {
	const path = "../../seccomp/testdata/docker-default.json"

	want, err := seccomp.ParseDocker(readFile(t, path), seccomp.DockerOptions{
		Arch: seccomp.ArchAARCH64, Caps: []string{"CAP_SYS_ADMIN"}, KernelVersion: "4.4",
	})
	if err != nil {
		t.Fatal(err)
	}

	want.Arches = []seccomp.Arch{seccomp.ArchAARCH64}

	sameFilter(t, want, imports(t, "-from", "docker", "-arch", "aarch64", "-caps", "sys_admin", "-kernel", "4.4", path))

	doc := imports(t, "-from", "docker", "-arch", "aarch64", "-caps", "none", path)
	if !strings.Contains(doc, "aarch64, no capabilities and") {
		t.Errorf("description:\n%s", doc)
	}
}

// TestImportSPO imports every SeccompProfile of the fixtures from one stream,
// which holds the base profiles too.
func TestImportSPO(t *testing.T) {
	files, err := filepath.Glob("../../seccomp/testdata/spo/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}

	var parts [][]byte

	for _, f := range files {
		parts = append(parts, readFile(t, f))
	}

	stream := bytes.Join(parts, []byte("\n---\n"))
	docs, names, err := spoDocuments(stream)
	if err != nil {
		t.Fatal(err)
	}

	path := write(t, "all.yaml", string(stream))
	arches := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64}

	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			prof, err := yamlprofile.ParseSPO(docs[i], yamlprofile.SPOOptions{
				Resolve: func(base string) ([]byte, error) { return docs[slices.Index(names, base)], nil },
			})
			if err != nil {
				t.Fatal(err)
			}

			args := []string{"-from", "spo", "-name", name}

			want := prof.Policy
			if len(want.Arches) == 0 {
				want.Arches = arches
				args = append(args, "-arch", "x86_64,aarch64")
			}

			doc := imports(t, append(args, path)...)
			if !strings.Contains(doc, "name: "+dnsLabel(name)+"\n") {
				t.Errorf("name of %s:\n%s", name, doc)
			}

			sameFilter(t, want, doc)
		})
	}

	if len(names) < 8 {
		t.Errorf("only %d profiles", len(names))
	}
}

// TestImportBuiltins reads back the OCI and SPO output of every builtin.
func TestImportBuiltins(t *testing.T) {
	for _, name := range policy.Builtins() {
		t.Run(name, func(t *testing.T) {
			for _, a := range seccomp.Arches() {
				for _, format := range []string{"oci", "spo"} {
					code, out, errb := exec(t, "", "compile", "-to", format, "-arch", a.String(), "-builtin", name)
					if code != exitOK {
						t.Fatalf("compile -to %s -arch %v: exit %d\n%s", format, a, code, errb)
					}

					var want *seccomp.Policy

					if format == "oci" {
						p, err := seccomp.ParseOCI([]byte(out))
						if err != nil {
							t.Fatal(err)
						}

						want = p
					} else {
						p, err := yamlprofile.ParseSPO([]byte(out), yamlprofile.SPOOptions{})
						if err != nil {
							t.Fatal(err)
						}

						want = p.Policy
					}

					sameFilter(t, want, imports(t, "-from", format, write(t, name+"."+format, out)))
				}
			}
		})
	}
}

func TestImportNames(t *testing.T) {
	const profile = `{"defaultAction": "SCMP_ACT_ALLOW"}`

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{write(t, "My_App.oci.json", profile)}, "my-app"},
		{[]string{"-name", "web", write(t, "x.json", profile)}, "web"},
		{[]string{"-"}, "imported"},
	} {
		code, out, errb := exec(t, profile, append([]string{"import", "-from", "oci"}, tc.args...)...)
		if code != exitOK || !strings.Contains(out, "name: "+tc.want+"\n") {
			t.Errorf("%v: exit %d, want the name %s\n%s%s", tc.args, code, tc.want, out, errb)
		}

		if !strings.Contains(errb, "names no architecture") {
			t.Errorf("%v: stderr %q", tc.args, errb)
		}
	}

	out := filepath.Join(t.TempDir(), "policy.yaml")
	if got := imports(t, "-from", "oci", "-o", out, write(t, "a.json", profile)); got != "" {
		t.Errorf("-o also wrote to stdout: %s", got)
	}

	sameFilter(t, &seccomp.Policy{DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64}}, string(readFile(t, out)))
}

func TestImportErrors(t *testing.T) {
	oci := write(t, "a.json", `{"defaultAction": "SCMP_ACT_ALLOW", "architectures": ["SCMP_ARCH_X86_64"]}`)
	docker := write(t, "d.json", `{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{"names": ["bpf"], "action": "SCMP_ACT_ERRNO", "excludes": {"caps": ["CAP_BPF"]}}]}`)
	high := write(t, "h.json", `{"defaultAction": "SCMP_ACT_ALLOW", "architectures": ["SCMP_ARCH_X86_64"], "syscalls": [{"names": ["bpf"], "action": "SCMP_ACT_ERRNO", "errnoRet": 5000}]}`)
	bad := write(t, "b.json", `{`)

	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{oci}, exitUsage, "needs -from"},
		{[]string{"-from", "xml", oci}, exitUsage, "needs -from"},
		{[]string{"-from", "oci"}, exitUsage, "takes one profile"},
		{[]string{"-from", "oci", oci, "-name", "x"}, exitUsage, "takes one profile"},
		{[]string{"-from", "oci", "-caps", "none", oci}, exitUsage, "docker only"},
		{[]string{"-from", "oci", "-name", "Web App", oci}, exitUsage, "not a DNS label"},
		{[]string{"-from", "oci", "-arch", "z80", oci}, exitUsage, "unknown architecture"},
		{[]string{"-from", "oci", "-arch", "aarch64", oci}, exitUsage, "only for x86_64"},
		{[]string{"-from", "docker", "-caps", "SYS_ADMN", oci}, exitUsage, "unknown capability"},
		{[]string{"-from", "docker", "-kernel", "new", oci}, exitUsage, "-kernel"},
		{[]string{"-from", "oci", "missing.json"}, exitUsage, "missing.json"},
		{[]string{"-from", "oci", bad}, exitError, "unexpected end"},
		{[]string{"-from", "oci", docker}, exitError, "use -from docker"},
		{[]string{"-from", "oci", high}, exitError, "rule 0 (bpf)"},
		{[]string{"-from", "spo", oci}, exitError, "apiVersion"},
		{[]string{"-from", "spo", write(t, "e.yaml", "# nothing\n")}, exitError, "no SeccompProfile"},
		{[]string{"-from", "spo", "../../seccomp/testdata/spo/seccompprofile.yaml"}, exitUsage, "choose one with -name (profile-block-all,"},
		{[]string{"-from", "spo", "../../seccomp/testdata/spo/derived.yaml"}, exitError, `base profile "runc-v1.6.0": not in the file`},
	} {
		code, out, errb := exec(t, "", append([]string{"import"}, tc.args...)...)
		if code != tc.code || out != "" || !strings.Contains(errb, tc.want) {
			t.Errorf("%v: exit %d, want %d with %q\n%s%s", tc.args, code, tc.code, tc.want, out, errb)
		}
	}
}
