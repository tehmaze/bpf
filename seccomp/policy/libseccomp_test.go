package policy

import (
	"encoding/binary"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

var update = flag.Bool("update", false, "rewrite golden files")

const libseccompDir = "testdata/libseccomp"

var (
	amd64ABIs   = []string{"x86_64", "x86", "x32"}
	arm64ABIs   = []string{"aarch64", "arm"}
	riscv64ABIs = []string{"riscv64"}
)

// oracleCases are the policies whose OCI output libseccomp judges.
var oracleCases = []struct {
	name    string
	file    string
	builtin string
	target  Target
}{
	{name: "baseline", builtin: "internet-facing-daemon"},
	{name: "docker-default-amd64", file: "testdata/docker-default.yaml", target: Target{Architectures: amd64ABIs}},
	{name: "docker-default-arm64", file: "testdata/docker-default.yaml", target: Target{Architectures: arm64ABIs}},
	{name: "docker-default-riscv64", file: "testdata/docker-default.yaml", target: Target{Architectures: riscv64ABIs}},
	{name: "actions", file: "testdata/examples/actions.yaml"},
	{name: "allowlist", file: "testdata/examples/allowlist.yaml", target: Target{Architectures: amd64ABIs}},
}

func compileCase(t *testing.T, file, builtin string, target Target) *Compiled {
	t.Helper()

	var (
		f   *File
		err error
	)

	if builtin != "" {
		f, err = Builtin(builtin)
	} else {
		f, err = ParseFile(file, ParseOptions{})
	}

	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(target)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// TestOCIGolden checks the OCI output of the oracle policies against the
// files that libseccomp is given.
func TestOCIGolden(t *testing.T) {
	for _, tc := range oracleCases {
		t.Run(tc.name, func(t *testing.T) {
			c := compileCase(t, tc.file, tc.builtin, tc.target)

			got, err := c.OCI()
			if err != nil {
				t.Fatal(err)
			}

			path := filepath.Join(libseccompDir, tc.name+".oci.json")

			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if string(got) != string(want) {
				t.Errorf("OCI output differs from %s; run go test -update and gen-oracle.sh", path)
			}

			// The seccomp package reads it back to the same verdicts.
			back, err := seccomp.ParseOCI(got)
			if err != nil {
				t.Fatal(err)
			}

			sameVerdicts(t, "ParseOCI(OCI())", c.Policy, back, c.Arches)
		})
	}
}

func loadBin(t *testing.T, path string) *seccomp.Filter {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	prog, err := cbpf.Decode(raw, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	return f
}

// TestLibseccompOracle is oracle 2: libseccomp's own compile of our OCI
// output (testdata/libseccomp, made by gen-oracle.sh) gives the same
// verdict as the compiled policy for every syscall number on every
// architecture of the target. Names libseccomp does not know are skipped by
// libseccomp, as by runc; the numbers of those calls are left out.
func TestLibseccompOracle(t *testing.T) {
	for _, tc := range oracleCases {
		t.Run(tc.name, func(t *testing.T) {
			c := compileCase(t, tc.file, tc.builtin, tc.target)
			run := runner(t, c.Policy)

			prefix := filepath.Join(libseccompDir, tc.name)

			if _, err := os.Stat(prefix + ".bin"); err != nil {
				t.Fatalf("%v (run gen-oracle.sh)", err)
			}

			bin := loadBin(t, prefix+".bin")

			unknown, _ := os.ReadFile(prefix + ".unknown")
			skipNames := strings.Fields(string(unknown))

			compared, skipped := 0, 0

			for _, arch := range c.Arches {
				skip := map[int32]bool{}

				for _, name := range skipNames {
					if nr, ok := arch.Syscall(name); ok {
						skip[nr] = true
					}
				}

				diffs := 0

				for _, nr := range numbers(arch) {
					if skip[nr] {
						skipped++

						continue
					}

					d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}

					want := run(d)

					got, err := bin.Run(d)
					if err != nil {
						t.Fatal(err)
					}

					compared++

					if got != want {
						name, _ := arch.SyscallName(nr &^ seccomp.X32SyscallBit)

						if diffs++; diffs <= 10 {
							t.Errorf("%s nr %d (%s): libseccomp %v, policy %v", arch, nr, name, got, want)
						}
					}
				}

				// Evaluate, the reference interpreter, on the calls the
				// rules name.
				for _, r := range c.Policy.Rules {
					nr, ok := arch.Syscall(r.Syscall)
					if !ok || skip[nr] || (len(r.Arches) > 0 && !slices.Contains(r.Arches, arch)) {
						continue
					}

					d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}

					got, err := bin.Run(d)
					if err != nil {
						t.Fatal(err)
					}

					if want := c.Policy.Evaluate(arch, d); got != want {
						t.Errorf("%s %s: libseccomp %v, Evaluate %v", arch, r.Syscall, got, want)
					}
				}
			}

			t.Logf("compared %d calls, left out %d that libseccomp skips", compared, skipped)
		})
	}
}
