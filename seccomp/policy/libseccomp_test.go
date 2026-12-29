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
	"github.com/tehmaze/bpf/internal/testenv"
	"github.com/tehmaze/bpf/seccomp"
)

var update = flag.Bool("update", false, "rewrite golden files")

const libseccompDir = "testdata/libseccomp"

var amd64ABIs = []string{"x86_64", "x86", "x32"}

// oracleCases are the policies whose OCI output libseccomp judges.
var oracleCases = func() []oracleCase {
	cases := []oracleCase{
		{name: "actions", file: "testdata/examples/actions.yaml"},
		{name: "allowlist", file: "testdata/examples/allowlist.yaml", target: Target{Architectures: amd64ABIs}},
	}

	// OCI has no per-architecture rules and the argument rules are not for
	// all architectures (i386 passes socket through socketcall), so the
	// profiles with arguments are compiled for one ABI at a time.
	for _, a := range seccomp.Arches() {
		abi := Target{Architectures: []string{a.String()}}

		cases = append(cases,
			oracleCase{name: "baseline-" + a.String(), builtin: "internet-facing-daemon", target: abi},
			oracleCase{name: "docker-default-" + a.String(), file: "testdata/docker-default.yaml", target: abi},
			oracleCase{name: "args-" + a.String(), file: "testdata/examples/args.yaml", target: abi},
			oracleCase{name: "echo-server-" + a.String(), file: "testdata/examples/echo-server.yaml", target: abi},
		)

		for _, tier := range []string{"production", "staging", "development"} {
			cases = append(cases, oracleCase{name: "ssh-shell-" + tier + "-" + a.String(), builtin: "ssh-shell-" + tier, target: abi})
		}
	}

	return cases
}()

type oracleCase struct {
	name    string
	file    string
	builtin string
	target  Target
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
	testenv.SkipUnderRace(t)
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

			sameVerdictsArgs(t, "ParseOCI(OCI())", c.Policy, back, seccomp.CompileOptions{}, seccomp.CompileOptions{}, c.Arches, nil)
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
	testenv.SkipUnderRace(t)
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
				// The sweep of x32 also tries the x86_64 numbers, which share
				// its audit architecture.
				skip := map[int32]bool{}

				for _, name := range skipNames {
					for _, a := range c.Arches {
						if a.AuditArch() != arch.AuditArch() {
							continue
						}

						if nr, ok := a.Syscall(name); ok {
							skip[nr] = true
						}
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

			// The calls with conditions, over the values of their arguments.
			probes := argProbes(c.Policy)
			args := 0

			for _, arch := range c.Arches {
				for name, idxs := range condArgs(arch, c.Policy) {
					nr, ok := arch.Syscall(name)
					if !ok || slices.Contains(skipNames, name) {
						continue
					}

					for _, idx := range idxs {
						diffs := 0

						for _, v := range probes {
							d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}
							d.Args[idx] = v

							got, err := bin.Run(d)
							if err != nil {
								t.Fatal(err)
							}

							args++

							if want := run(d); got != want {
								if diffs++; diffs <= 5 {
									t.Errorf("%s %s(arg%d = %#x): libseccomp %v, policy %v", arch, name, idx, v, got, want)
								}
							}
						}
					}
				}
			}

			t.Logf("compared %d calls and %d argument values, left out %d that libseccomp skips", compared, args, skipped)
		})
	}
}
