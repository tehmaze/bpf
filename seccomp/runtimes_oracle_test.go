package seccomp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	xbpf "golang.org/x/net/bpf"

	"github.com/tehmaze/bpf/cbpf"
)

var updateRuntimes = flag.Bool("update-runtimes", false, "rewrite the profiles of testdata/runtimes/profiles")

const runtimesDir = "testdata/runtimes"

// rtProfile is one input of the OCI runtime oracle: a policy, and the
// MarshalOCI output the runtimes got (testdata/runtimes/profiles).
type rtProfile struct {
	name   string
	goarch string // "" if the profile runs on every machine
	policy *Policy
}

// runtimeProfiles returns the policies the runtime oracle runs: the OCI
// profiles of the libseccomp corpus, containers-common's conversions of its
// fixtures, Docker's default profile for each architecture and overlapPolicy.
// The ones MarshalOCI refuses (containers-common's own profile, whose
// overlapping socket rules it cannot write exactly) are left out.
func runtimeProfiles(t testing.TB) []rtProfile {
	t.Helper()
	var out []rtProfile
	parse := func(file string) *Policy {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseOCI(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		return p
	}
	files, _ := filepath.Glob(filepath.Join(fixtureDir, "*.oci.json"))
	for _, f := range files {
		name := "libseccomp-" + strings.TrimSuffix(filepath.Base(f), ".oci.json")
		out = append(out, rtProfile{name: name, policy: parse(f)})
	}
	files, _ = filepath.Glob(filepath.Join("testdata/containers", "*.oci.json"))
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".oci.json")
		goarch := "amd64"
		if strings.Contains(base, ".arm64.") {
			goarch = "arm64"
		}
		out = append(out, rtProfile{name: "containers-" + base, goarch: goarch, policy: parse(f)})
	}
	data, err := os.ReadFile("testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, goarch := range []string{"amd64", "arm64"} {
		arch := map[string]Arch{"amd64": ArchX86_64, "arm64": ArchAARCH64}[goarch]
		p, err := ParseDocker(data, DockerOptions{Arch: arch, Caps: DockerDefaultCapabilities()})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rtProfile{name: "docker-default." + goarch, goarch: goarch, policy: p})
	}
	// Overlapping rules with different actions, which MarshalOCI rewrites.
	out = append(out, rtProfile{name: "overlap", policy: overlapPolicy()})
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// TestRuntimesProfiles checks that testdata/runtimes/profiles holds what
// MarshalOCI writes today, so that the runtimes' filters were made from our
// current output. -update-runtimes rewrites them; then run
// testdata/runtimes/oracle/gen.sh on an arm64 and an amd64 machine.
func TestRuntimesProfiles(t *testing.T) {
	dir := filepath.Join(runtimesDir, "profiles")
	want := map[string]bool{}
	for _, rp := range runtimeProfiles(t) {
		data, err := rp.policy.MarshalOCI()
		if errors.Is(err, ErrNotRepresentable) {
			t.Logf("%s: MarshalOCI cannot write it: %v", rp.name, err)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", rp.name, err)
		}
		file := filepath.Join(dir, rp.name+".json")
		want[file] = true
		if *updateRuntimes {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, data, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		have, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("%s: %v (run with -update-runtimes, then the oracle)", rp.name, err)
			continue
		}
		if !bytes.Equal(have, data) {
			t.Errorf("%s: MarshalOCI output changed since the oracle ran; run with -update-runtimes, then the oracle", rp.name)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		if !want[f] {
			if *updateRuntimes {
				_ = os.Remove(f)
				continue
			}
			t.Errorf("%s is no profile of the oracle any more", f)
		}
	}
}

// rtMachines are the machines the oracle ran on: the directory of their
// goldens, the native architecture and its GOARCH.
var rtMachines = []struct {
	dir    string
	native Arch
	goarch string
}{
	{"aarch64", ArchAARCH64, "arm64"},
	{"x86_64", ArchX86_64, "amd64"},
}

// rtRuntimes are the runtimes of the oracle and the program each installs
// for a policy, modelled with our compiler.
var rtRuntimes = []struct {
	name  string
	model func(testing.TB, *Policy) []cbpf.RawInstruction
}{
	{"runc", rtRuncModel},
	{"crun", rtCrunModel},
}

// rtDifference is a known difference between our compiler and a runtime. The
// test hides the listed system calls from both programs (on every
// architecture of the profile), checks that the rest is equivalent, and fails
// if the programs agree without the mask, so that a fixed difference is
// taken off the list.
type rtDifference struct {
	runtime  string   // "runc", "crun", or "" for both
	profiles []string // path.Match patterns of profile names
	syscalls []string // names, or "#N" for a number our tables lack
	reason   string
}

var rtDifferences = []rtDifference{
	{
		runtime:  "crun",
		profiles: []string{"overlap"},
		syscalls: []string{"socket"},
		reason: "crun 1.32 links libseccomp 2.6.1, whose BPF generator does not reload the accumulator " +
			"when it falls back from a test of one argument to a test of another (GHSA-35x7-vh54-jvqf, " +
			"fixed in 2.6.2, which runc links): after arg2 == 9 it compares arg2 against the arg0 values " +
			"and never reaches the ERRNO(22) entry for socket(16, _, 9)",
	},
	{
		profiles: []string{"docker-default.*"},
		syscalls: []string{"#463", "#464", "#465", "#466"},
		reason: "Docker's default profile allows setxattrat, getxattrat, listxattrat and removexattrat " +
			"(Linux 6.13, 463 to 466 on every architecture). libseccomp 2.6.2 knows them, our syscall " +
			"tables do not, so Compile skips the names and the calls get the default action (and " +
			"runc's -ENOSYS stub reaches 466, ours stops below)",
	},
}

// rtCompileOptions are the options our side of the comparison compiles with:
// libseccomp's handling of the multiplexed i386 calls, which both runtimes get
// from libseccomp.
var rtCompileOptions = CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp}

// rtCrunModel is what crun installs: libseccomp's filter for the profile.
func rtCrunModel(t testing.TB, p *Policy) []cbpf.RawInstruction {
	t.Helper()
	prog, err := p.CompileWith(rtCompileOptions)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// rtRuncModel is what runc installs: runcFilter, the port of runc's -ENOSYS
// stub in front of libseccomp's filter, with one correction. runc sizes the
// stub with libseccomp's numbers, and libseccomp gives the socketcall and ipc
// sub-calls on i386 (socket, shmdt, ...) negative pseudo numbers, so they
// never raise the largest number of i386. runc then fails the direct i386
// calls above it, such as socket (359), with ENOSYS; glibc falls back to
// socketcall, which the filter judges.
func rtRuncModel(t testing.TB, p *Policy) []cbpf.RawInstruction {
	t.Helper()
	filter := rtCrunModel(t, p)
	switch p.DefaultAction.Kind() {
	case ActAllow, ActLog, ActTraceBase:
		return filter
	}
	var other []Arch
	last := map[uint32]map[Arch]uint32{}
	for _, a := range p.Arches {
		if a != ArchI386 {
			other = append(other, a)
			continue
		}
		q := *p
		q.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(r Rule) bool { return rtMultiplexed(r.Syscall) })
		for k, v := range runcFindLastSyscalls(&q, []Arch{a}) {
			last[k] = v
		}
	}
	for k, v := range runcFindLastSyscalls(p, other) {
		last[k] = v
	}
	stub, err := runcGenerateEnosysStub(last)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := xbpf.Assemble(stub)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, filter...)
}

// rtMultiplexed reports whether libseccomp multiplexes name on i386.
func rtMultiplexed(name string) bool {
	for _, m := range []map[uint64]string{socketcallNames, ipcNames} {
		for _, n := range m {
			if n == name {
				return true
			}
		}
	}
	return false
}

// rtMask puts a test in front of prog that returns a fixed value for the
// listed system calls on every architecture of arches.
func rtMask(t testing.TB, prog []cbpf.RawInstruction, arches []Arch, syscalls []string) []cbpf.RawInstruction {
	t.Helper()
	var pre []xbpf.Instruction
	for _, a := range arches {
		for _, name := range syscalls {
			var nr uint32
			if n, ok := strings.CutPrefix(name, "#"); ok {
				v, err := strconv.ParseUint(n, 10, 32)
				if err != nil {
					t.Fatal(err)
				}
				nr = uint32(v)
				if a == ArchX32 {
					nr |= X32SyscallBit
				}
			} else {
				v, ok := a.Syscall(name)
				if !ok {
					continue
				}
				nr = uint32(v)
			}
			pre = append(pre,
				xbpf.LoadAbsolute{Off: 4, Size: 4},
				xbpf.JumpIf{Cond: xbpf.JumpEqual, Val: a.AuditArch(), SkipFalse: 3},
				xbpf.LoadAbsolute{Off: 0, Size: 4},
				xbpf.JumpIf{Cond: xbpf.JumpEqual, Val: nr, SkipFalse: 1},
				xbpf.RetConstant{Val: 0x7fff0000},
			)
		}
	}
	raw, err := xbpf.Assemble(pre)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, prog...)
}

// rtExplain describes the input w on which a and b differ.
func rtExplain(a, b []cbpf.RawInstruction, w *Data) string {
	run := func(prog []cbpf.RawInstruction) string {
		f, err := NewFilter(prog, binary.LittleEndian)
		if err != nil {
			return err.Error()
		}
		act, err := f.Run(w)
		if err != nil {
			return err.Error()
		}
		return act.String()
	}
	name := "?"
	for _, arch := range Arches() {
		if arch.AuditArch() == w.Arch {
			if n, ok := arch.SyscallName(w.NR); ok && (arch != ArchX32) == (uint32(w.NR)&X32SyscallBit == 0) {
				name = n
			}
		}
	}
	return fmt.Sprintf("arch %#x nr %d (%s) args %#x: ours %s, runtime %s", w.Arch, w.NR, name, w.Args, run(a), run(b))
}

// TestRuntimesOracle compares the filters runc and crun installed for the
// profiles of testdata/runtimes/profiles (made by
// testdata/runtimes/oracle/gen.sh) with what our compiler makes of the same
// profiles, modelled as each runtime builds its filter. The two programs must
// be equivalent; the differences of rtDifferences are checked to exist and
// masked.
func TestRuntimesOracle(t *testing.T) {
	profiles, err := filepath.Glob(filepath.Join(runtimesDir, "profiles", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) == 0 {
		t.Fatal("no profiles")
	}
	used := make([]bool, len(rtDifferences))
	for _, m := range rtMachines {
		info, err := os.ReadFile(filepath.Join(runtimesDir, m.dir, "INFO"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s:\n%s", m.dir, info)
		for _, file := range profiles {
			name := strings.TrimSuffix(filepath.Base(file), ".json")
			if !rtForArch(name, m.goarch) {
				continue
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParseOCI(data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// libseccomp's seccomp_init always adds the native architecture.
			if !slices.Contains(p.Arches, m.native) {
				p.Arches = append(p.Arches, m.native)
			}
			for _, rt := range rtRuntimes {
				t.Run(m.dir+"/"+name+"/"+rt.name, func(t *testing.T) {
					stem := filepath.Join(runtimesDir, m.dir, name+"."+rt.name)
					if msg, err := os.ReadFile(stem + ".error"); err == nil {
						t.Fatalf("%s refused the profile: %s", rt.name, msg)
					}
					dump, err := readDump(stem + ".filters")
					if err != nil {
						t.Fatal(err)
					}
					if len(dump) != 1 {
						t.Fatalf("%s installed %d filters, want 1", rt.name, len(dump))
					}
					got, want := dump[0], rt.model(t, p)
					var mask []string
					for i, d := range rtDifferences {
						if (d.runtime == "" || d.runtime == rt.name) && rtMatch(d.profiles, name) {
							used[i] = true
							mask = append(mask, d.syscalls...)
						}
					}
					eq, w, err := Equivalent(want, got)
					if err != nil {
						t.Fatal(err)
					}
					switch {
					case eq && len(mask) > 0:
						t.Errorf("the listed difference in %v is gone; take it off rtDifferences", mask)
					case !eq && len(mask) == 0:
						t.Errorf("not equivalent: %s", rtExplain(want, got, w))
					case !eq:
						t.Logf("listed difference: %s", rtExplain(want, got, w))
						eq, w, err = Equivalent(rtMask(t, want, p.Arches, mask), rtMask(t, got, p.Arches, mask))
						if err != nil {
							t.Fatal(err)
						}
						if !eq {
							t.Errorf("not equivalent outside %v: %s", mask, rtExplain(want, got, w))
						}
					}
				})
			}
		}
	}
	for i, u := range used {
		if !u {
			t.Errorf("rtDifferences[%d] matches no profile", i)
		}
	}
}

// rtForArch reports whether the profile name runs on goarch: true unless the
// name carries the tag of another architecture (as the oracle's forArch).
func rtForArch(name, goarch string) bool {
	for _, a := range []string{"amd64", "arm64"} {
		if strings.Contains(name, "."+a+".") || strings.HasSuffix(name, "."+a) {
			return a == goarch
		}
	}
	return true
}

func rtMatch(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}
