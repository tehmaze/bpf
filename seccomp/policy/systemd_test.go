package policy

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/testenv"
	"github.com/tehmaze/bpf/seccomp"
)

// sdRow is one distro build of systemd that the oracle runs (releases.tsv).
type sdRow struct {
	dir     string
	release int
}

func sdRows(t testing.TB) []sdRow {
	t.Helper()

	f, err := os.Open("../testdata/systemd/oracle/releases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	var rows []sdRow

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}

		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 2 {
			continue
		}

		// A row with a build (fifth column) is for a distribution whose
		// tables differ from the release's; no golden drop-ins are
		// committed for it (SystemdOptions.Build reaches its tables).
		if len(fields) > 4 && fields[4] != "" {
			continue
		}

		n, err := strconv.Atoi(fields[1])
		if err != nil {
			t.Fatal(err)
		}

		rows = append(rows, sdRow{fields[0], n})
	}

	return rows
}

// sdMachines are the machines the drop-ins are written for, with the
// architectures of each.
var sdMachines = []struct {
	name    string
	native  seccomp.Arch
	arches  []string
	spelled string
}{
	{"x86_64", seccomp.ArchX86_64, []string{"x86_64", "x86", "x32"}, "x86_64,x86,x32"},
	{"aarch64", seccomp.ArchAARCH64, []string{"aarch64", "arm"}, "aarch64,arm"},
}

// sdVariants are the two forms of the baseline drop-in: names only, and
// compressed into the groups of the release.
var sdVariants = []struct {
	unit   string
	groups bool
}{
	{"baseline", false},
	{"baseline-groups", true},
}

// argRuleNames are the rules of the baseline that were added with matchArgs.
var argRuleNames = []string{"address-families", "new-namespaces", "clone3-fallback", "lock-personality"}

// baselineDoc is the baseline as the oracle goldens know it, from before it
// had argument rules: the recorded filters of the real systemd are of that
// drop-in. baselineFullDoc is the baseline as it ships.
func baselineDoc(t testing.TB) *Document {
	t.Helper()

	d := baselineFullDoc(t)
	d.Spec.Rules = slices.DeleteFunc(slices.Clone(d.Spec.Rules), func(r Rule) bool { return slices.Contains(argRuleNames, r.Name) })

	return d
}

func baselineFullDoc(t testing.TB) *Document {
	t.Helper()

	f, err := Builtin("internet-facing-daemon")
	if err != nil {
		t.Fatal(err)
	}

	return f.Documents[0]
}

func baselineDropIn(t testing.TB, rel int, arches []string, groups bool) (*Compiled, []byte) {
	t.Helper()

	c, err := baselineDoc(t).Compile(Target{Architectures: arches, Systemd: strconv.Itoa(rel)})
	if err != nil {
		t.Fatal(err)
	}

	out, _, err := c.Systemd(SystemdOptions{Groups: groups})
	if err != nil {
		t.Fatalf("systemd %d: %v", rel, err)
	}

	return c, out
}

// TestSystemdGolden checks the baseline drop-in of every pinned release, for
// both machines, against testdata/systemd/<distro>/<unit>.<machine>.conf. Run
// with -update to rewrite them; gen.sh of the oracle installs these files.
func TestSystemdGolden(t *testing.T) {
	for _, row := range sdRows(t) {
		for _, m := range sdMachines {
			for _, v := range sdVariants {
				name := fmt.Sprintf("%s/%s.%s", row.dir, v.unit, m.name)

				t.Run(name, func(t *testing.T) {
					_, got := baselineDropIn(t, row.release, m.arches, v.groups)
					golden := filepath.Join("testdata", "systemd", name+".conf")

					if *update {
						if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
							t.Fatal(err)
						}

						if err := os.WriteFile(golden, got, 0o644); err != nil {
							t.Fatal(err)
						}
					}

					want, err := os.ReadFile(golden)
					if err != nil {
						t.Fatal(err)
					}

					if string(got) != string(want) {
						t.Errorf("drop-in differs from %s (run go test -update)\n--- got\n%s--- want\n%s", golden, got, want)
					}
				})
			}
		}
	}
}

// compiledRunner returns a function that runs the compiled filter of c.
func compiledRunner(t testing.TB, c *Compiled) func(*seccomp.Data) seccomp.Action {
	t.Helper()

	prog, err := c.BPF()
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	return func(d *seccomp.Data) seccomp.Action {
		act, err := f.Run(d)
		if err != nil {
			t.Fatal(err)
		}

		return act
	}
}

// sdProbe lists the system call numbers to compare on an architecture: all
// of its table and a few odd ones.
func sdProbe(a seccomp.Arch) []int32 {
	var nrs []int32

	for _, nr := range a.Syscalls() {
		nrs = append(nrs, nr)
	}

	slices.Sort(nrs)

	return append(slices.Compact(nrs), 1000, 4096, 0x3fffffff)
}

func sdData(a seccomp.Arch, nr int32) *seccomp.Data {
	if a == seccomp.ArchX32 {
		nr |= seccomp.X32SyscallBit
	}

	return &seccomp.Data{NR: nr, Arch: a.AuditArch()}
}

// TestSystemdReadBack folds each golden drop-in back with ParseSystemd, as
// the release reads it, and checks that the policy it gives has the verdicts
// of the compiled policy on every system call. It needs no systemd.
func TestSystemdReadBack(t *testing.T) {
	for _, row := range sdRows(t) {
		for _, m := range sdMachines {
			for _, v := range sdVariants {
				t.Run(fmt.Sprintf("%s/%s.%s", row.dir, v.unit, m.name), func(t *testing.T) {
					c, out := baselineDropIn(t, row.release, m.arches, v.groups)

					back, err := seccomp.ParseSystemd(out, seccomp.SystemdOptions{Release: row.release, Native: m.native, Strict: true})
					if err != nil {
						t.Fatal(err)
					}

					run := compiledRunner(t, c)
					prog, err := back.CompileWith(seccomp.CompileOptions{ByteOrder: binary.LittleEndian})
					if err != nil {
						t.Fatal(err)
					}

					f, err := seccomp.NewFilter(prog, binary.LittleEndian)
					if err != nil {
						t.Fatal(err)
					}

					var diffs int

					// Only the architectures of the machine can make a call.
					for _, a := range systemdFamily(m.native) {
						for _, nr := range sdProbe(a) {
							d := sdData(a, nr)

							got, err := f.Run(d)
							if err != nil {
								t.Fatal(err)
							}

							if want := run(d); got != want {
								if diffs++; diffs <= 10 {
									name, _ := a.SyscallName(nr)
									t.Errorf("%v nr %d (%s): drop-in %v, policy %v", a, nr, name, got, want)
								}
							}
						}
					}

					if diffs > 10 {
						t.Errorf("%d differences in all", diffs)
					}
				})
			}
		}
	}
}

// readDump reads a .filters file written by oraclectl: the filters of one
// process, oldest first.
func readDump(path string) ([]*seccomp.Filter, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var (
		filters []*seccomp.Filter
		cur     []byte
		want    int
	)

	flush := func() error {
		if want == 0 {
			return nil
		}

		prog, err := cbpf.Decode(cur, binary.LittleEndian)
		if err != nil {
			return err
		}

		if len(prog) != want {
			return fmt.Errorf("%s: filter has %d instructions, header says %d", path, len(prog), want)
		}

		flt, err := seccomp.NewFilter(prog, binary.LittleEndian)
		if err != nil {
			return err
		}

		filters = append(filters, flt)
		cur, want = nil, 0

		return nil
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())

		if rest, ok := strings.CutPrefix(line, "filter "); ok {
			if err := flush(); err != nil {
				return nil, err
			}

			fields := strings.Fields(rest)
			if len(fields) != 2 {
				return nil, fmt.Errorf("%s: bad header %q", path, line)
			}

			want, _ = strconv.Atoi(fields[1])

			continue
		}

		b, err := hex.DecodeString(line)
		if err != nil || len(b) != 8 {
			return nil, fmt.Errorf("%s: bad instruction %q", path, line)
		}

		cur = append(cur, b...)
	}

	if err := flush(); err != nil {
		return nil, err
	}

	return filters, sc.Err()
}

// runStack gives the verdict of the filters of a process as the kernel runs
// them: all of them, newest first, and the lowest action wins; of equal
// actions the first run wins.
func runStack(t testing.TB, s []*seccomp.Filter, d *seccomp.Data) seccomp.Action {
	t.Helper()

	ret := seccomp.ActAllow

	for i := len(s) - 1; i >= 0; i-- {
		v, err := s[i].Run(d)
		if err != nil {
			t.Fatal(err)
		}

		if int32(v&seccomp.RetActionFull) < int32(ret&seccomp.RetActionFull) {
			ret = v
		}
	}

	return ret
}

// sdOracleKernel is the Linux release whose system call set the libseccomp
// of a distro knows, found by running the oracle: systemd leaves the names its
// libseccomp does not know out of its filters, so a call newer than that is
// not denied, and the drop-in cannot do anything about it. The tables of this
// module go to Linux v7.4; set target.kernel to these values to say so in a
// policy.
//
//   - Ubuntu 20.04 (libseccomp 2.5.1) lacks mount_setattr (5.12) and
//     quotactl_fd (5.14);
//   - Ubuntu 22.04 (2.5.3) lacks set_mempolicy_home_node (5.17);
//   - Debian 12 (2.5.4), Ubuntu 24.04 and Fedora 41 (2.5.5) lack statmount
//     and listmount (6.8);
//   - Debian 13 and Ubuntu 26.04 (2.6.0) lack open_tree_attr (6.15).
var sdOracleKernel = map[string]bpf.KernelVersion{
	"v245-ubuntu2004": {Major: 5, Minor: 11},
	"v246-fedora33":   {Major: 5, Minor: 16},
	"v247-nixos2105":  {Major: 5, Minor: 11},
	"v248-fedora34":   {Major: 5, Minor: 16},
	"v249-ubuntu2204": {Major: 5, Minor: 16},
	"v250-nixos2205":  {Major: 5, Minor: 16},
	"v251-nixos2211":  {Major: 6, Minor: 7},
	"v252-debian12":   {Major: 6, Minor: 7},
	"v253-nixos2305":  {Major: 6, Minor: 7},
	"v254-nixos2311":  {Major: 6, Minor: 7},
	"v255-ubuntu2404": {Major: 6, Minor: 7},
	"v256-fedora41":   {Major: 6, Minor: 7},
	"v257-debian13":   {Major: 6, Minor: 14},
	"v259-ubuntu2604": {Major: 6, Minor: 14},
}

// sdOracleUnit is a unit of the policy oracle: a drop-in compiled from a
// policy, which the real systemd of a release installed (gen.sh with
// SDO_UNITS) and whose filters were dumped.
type sdOracleUnit struct {
	unit string

	// doc is the policy the drop-in was compiled from.
	doc func(testing.TB) *Document

	// docFor returns the policy of a release when it differs from doc
	// (nil: it does not).
	docFor func(release int) func(testing.TB) *Document

	// groups compresses the names into the groups of the release.
	groups bool

	// minRelease and maxRelease bound the releases the drop-in exists for
	// (0: no bound): the releases whose directives say the policy exactly.
	minRelease int
	maxRelease int
}

// in reports whether the unit has a drop-in for the release.
func (u sdOracleUnit) in(release int) bool {
	return (u.minRelease == 0 || release >= u.minRelease) && (u.maxRelease == 0 || release <= u.maxRelease)
}

// compile compiles the policy of the unit for the release and the machine.
func (u sdOracleUnit) compile(t testing.TB, release int, arches []string) (*Compiled, []byte, error) {
	t.Helper()

	doc := u.doc
	if u.docFor != nil {
		if alt := u.docFor(release); alt != nil {
			doc = alt
		}
	}

	c, err := doc(t).Compile(Target{Architectures: arches, Systemd: strconv.Itoa(release)})
	if err != nil {
		t.Fatal(err)
	}

	out, _, err := c.Systemd(SystemdOptions{Groups: u.groups})

	return c, out, err
}

// sdOracleUnits are every unit of the policy oracle: the baseline without and
// with its argument rules, a fixture per directive
// (testdata/systemd/directives) and the ssh-shell baselines.
func sdOracleUnits() []sdOracleUnit {
	units := []sdOracleUnit{
		{unit: "baseline", doc: baselineDoc},
		{unit: "baseline-groups", doc: baselineDoc, groups: true},
		{unit: "baseline-args", doc: baselineFullDoc, minRelease: 252},
		{unit: "baseline-args-groups", doc: baselineFullDoc, groups: true, minRelease: 252},
	}

	for _, d := range sdDirectiveFixtures {
		units = append(units, sdOracleUnit{unit: "directive-" + d.name, doc: d.doc, docFor: d.docFor, minRelease: d.minRelease, maxRelease: d.maxRelease})
	}

	units = append(units, sshOracleUnits()...)

	return units
}

// TestSystemdOracle is oracle 3: the real systemd of each distro container
// installed the golden drop-in as a drop-in of a service, and
// PTRACE_SECCOMP_GET_FILTER dumped the filters it holds (see
// ../../testdata/systemd/oracle/gen.sh and SDO_UNITS), on each machine. The
// stack of those filters must give the verdict of our compiled policy on
// every call of every architecture of the machine, and for the calls the
// policy has argument rules for, on every argument value that its
// conditions tell apart, the upper half of the 64-bit ones included.
func TestSystemdOracle(t *testing.T) {
	testenv.SkipUnderRace(t)
	var ran int

	for _, row := range sdRows(t) {
		dir := filepath.Join("testdata", "systemd", row.dir)

		for _, m := range sdMachines {
			for _, u := range sdOracleUnits() {
				path := filepath.Join(dir, m.name, u.unit+".filters")

				if _, err := os.Stat(path); err != nil {
					continue
				}

				ran++

				t.Run(row.dir+"/"+m.name+"/"+u.unit, func(t *testing.T) {
					if !u.in(row.release) {
						t.Fatalf("a dump for a release the unit has no drop-in for")
					}

					stack, err := readDump(path)
					if err != nil {
						t.Fatal(err)
					}

					c, _, err := u.compile(t, row.release, m.arches)
					if err != nil {
						t.Fatal(err)
					}

					sdCompareStack(t, row.dir, m.native, c, stack)
				})
			}
		}
	}

	if ran == 0 {
		t.Skip("no oracle goldens in testdata/systemd")
	}
}

// sdOracleSkipNR lists the call numbers a distro's libseccomp does not know
// although sdOracleKernel says it should, by oracle: Ubuntu 20.04's
// libseccomp 2.5.1 leaves openat2 (437), pidfd_getfd (438) and faccessat2
// (439) out of every filter (the same as in package seccomp's oracle test).
var sdOracleSkipNR = map[string]map[int32]bool{
	"v245-ubuntu2004": {437: true, 438: true, 439: true},
}

// sdCompareStack compares the dumped stack with the compiled policy c on the
// architectures of the machine native.
func sdCompareStack(t *testing.T, row string, native seccomp.Arch, c *Compiled, stack []*seccomp.Filter) {
	t.Helper()

	run := compiledRunner(t, c)

	known := map[seccomp.Arch]map[int32]bool{}

	if k, ok := sdOracleKernel[row]; ok {
		for _, a := range systemdFamily(native) {
			known[a] = map[int32]bool{}

			for _, nr := range a.SyscallsAt(k) {
				known[a][nr] = true
			}
		}
	}

	var diffs, compared int

	// Only the architectures of the machine can make a call; systemd
	// installs no filter for the others.
	for _, a := range systemdFamily(native) {
		for _, nr := range sdProbe(a) {
			name, inTable := a.SyscallName(nr)

			if k := known[a]; k != nil && inTable && !k[nr] {
				continue
			}

			if sdOracleSkipNR[row][nr&^seccomp.X32SyscallBit] {
				continue
			}

			args := [][6]uint64{{}}
			if inTable {
				args = sdArgProbes(c.Policy, a, name)
			}

			for _, v := range args {
				d := sdData(a, nr)
				d.Args = v
				compared++

				if got, want := runStack(t, stack, d), run(d); got != want {
					if diffs++; diffs <= 12 {
						t.Errorf("%v nr %d (%s) args %#x: systemd %v, policy %v", a, nr, name, v, got, want)
					}
				}
			}
		}
	}

	if diffs > 12 {
		t.Errorf("%d differences in %d calls", diffs, compared)
	}
}

// sdArgProbes lists the argument vectors to try a call with: all zero, each
// argument all ones, and when the policy has argument rules for the call,
// every value its conditions tell apart (see probes).
func sdArgProbes(p *seccomp.Policy, a seccomp.Arch, call string) [][6]uint64 {
	out := [][6]uint64{{}}

	for i := range 6 {
		var v [6]uint64

		v[i] = ^uint64(0)
		out = append(out, v)
	}

	for _, r := range p.Rules {
		if r.Syscall == call && len(r.Conds) > 0 && (len(r.Arches) == 0 || slices.Contains(r.Arches, a)) {
			return append(out, probes(p, p, nil, a, call)...)
		}
	}

	return out
}

// TestSystemdProbe checks what a unit under the drop-in saw: the probe unit
// of the oracle called mount, reboot and more, which the baselines deny
// with EPERM, next to a control run without the drop-in.
func TestSystemdProbe(t *testing.T) {
	read := func(path string) map[string]string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		out := map[string]string{}

		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			k, v, _ := strings.Cut(l, " ")
			out[k] = v
		}

		return out
	}

	var ran int

	for _, row := range sdRows(t) {
		dir := filepath.Join("testdata", "systemd", row.dir)

		for _, m := range sdMachines {
			units := []string{}
			for _, v := range append(slices.Clone(sdVariants), argVariants...) {
				units = append(units, v.unit)
			}

			for _, u := range sshUnits {
				units = append(units, u.unit)
			}

			for _, unit := range units {
				base := filepath.Join(dir, m.name, unit)

				if _, err := os.Stat(base + ".probe"); err != nil {
					continue
				}

				ran++

				t.Run(row.dir+"/"+m.name+"/"+unit, func(t *testing.T) {
					got, control := read(base+".probe"), read(base+".control")

					for _, name := range []string{"mount", "reboot", "swapoff", "settimeofday"} {
						if got[name] != "EPERM" {
							t.Errorf("%s under the drop-in: %q, want EPERM", name, got[name])
						}

						if control[name] == "EPERM" || control[name] == "" {
							t.Errorf("%s without the drop-in: %q, want any other error (the control)", name, control[name])
						}
					}

					if got["getpid"] != "ok" {
						t.Errorf("getpid under the drop-in: %q, want ok", got["getpid"])
					}
				})
			}
		}
	}

	if ran == 0 {
		t.Skip("no probe goldens in testdata/systemd")
	}
}

// TestSystemdOracleMachines checks that every release with dumps has them
// for both machines, file for file: the aarch64 ones come from a developer
// machine, the x86_64 ones from the systemd-oracle workflow.
func TestSystemdOracleMachines(t *testing.T) {
	var ran int

	for _, row := range sdRows(t) {
		dir := filepath.Join("testdata", "systemd", row.dir)

		list := func(m string) map[string]bool {
			ents, err := os.ReadDir(filepath.Join(dir, m))
			if err != nil {
				return nil
			}

			out := map[string]bool{}

			for _, e := range ents {
				if n := e.Name(); n != "INFO" {
					out[n] = true
				}
			}

			return out
		}

		arm, x86 := list("aarch64"), list("x86_64")
		if arm == nil && x86 == nil {
			continue
		}

		ran++

		t.Run(row.dir, func(t *testing.T) {
			for n := range arm {
				if !x86[n] {
					t.Errorf("aarch64/%s has no x86_64 counterpart", n)
				}
			}

			for n := range x86 {
				if !arm[n] {
					t.Errorf("x86_64/%s has no aarch64 counterpart", n)
				}
			}
		})
	}

	if ran == 0 {
		t.Skip("no oracle goldens in testdata/systemd")
	}
}

// TestSystemdDeniedIsEPERM checks, without any systemd, that the compiled
// baseline answers a denied call with EPERM and an allowed one with Allow, on
// every architecture of the target.
func TestSystemdDeniedIsEPERM(t *testing.T) {
	c, _ := baselineDropIn(t, 257, []string{"x86_64", "x86", "x32"}, false)
	run := compiledRunner(t, c)

	for _, a := range c.Arches {
		for _, name := range []string{"mount", "reboot", "bpf", "ptrace"} {
			nr, ok := a.Syscall(name)
			if !ok {
				continue
			}

			if got := run(sdData(a, nr)); got != seccomp.ActErrno(1) {
				t.Errorf("%v %s = %v, want EPERM", a, name, got)
			}
		}

		nr, _ := a.Syscall("read")
		if got := run(sdData(a, nr)); got != seccomp.ActAllow {
			t.Errorf("%v read = %v, want Allow", a, got)
		}
	}
}

func systemdDiag(t *testing.T, file string, o SystemdOptions, target Target) string {
	t.Helper()

	f, err := ParseFile(file, ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Documents[0].Compile(target)
	if err != nil {
		t.Fatal(err)
	}

	out, infos, err := c.Systemd(o)

	var sb strings.Builder

	sb.WriteString(infos.String())

	if err != nil {
		if !errors.Is(err, seccomp.ErrNotRepresentable) {
			t.Fatalf("error does not wrap ErrNotRepresentable: %v", err)
		}

		sb.WriteString(DiagnosticsOf(err).String())
		fmt.Fprintf(&sb, "failed\n")
	} else {
		sb.WriteString("--\n")
		sb.Write(out)
	}

	return sb.String()
}

// TestSystemdGoldenDiagnostics checks the diagnostics for policies a drop-in
// cannot express, with and without Lossy: Strict.
func TestSystemdGoldenDiagnostics(t *testing.T) {
	cases := []struct {
		name  string
		file  string
		opts  SystemdOptions
		input Target
	}{
		{"unrepresentable", "unrepresentable", SystemdOptions{}, Target{Systemd: "257"}},
		{"unrepresentable-strict", "unrepresentable", SystemdOptions{Lossy: LossyStrict}, Target{Systemd: "257"}},
		{"default-trap", "default-trap", SystemdOptions{}, Target{Systemd: "252"}},
		{"default-trap-strict", "default-trap", SystemdOptions{Lossy: LossyStrict}, Target{Systemd: "252"}},
		{"bad-arch", "bad-arch", SystemdOptions{}, Target{Systemd: "257"}},
		{"bad-arch-strict", "bad-arch", SystemdOptions{Lossy: LossyStrict}, Target{Systemd: "257"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := systemdDiag(t, filepath.Join("testdata", "systemd", "diag", tc.file+".yaml"), tc.opts, tc.input)
			golden := filepath.Join("testdata", "systemd", "diag", tc.name+".golden")

			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}

			if got != string(want) {
				t.Errorf("differs from %s\n--- got\n%s--- want\n%s", golden, got, want)
			}
		})
	}
}

// TestSystemdStrictOnlyTightens compiles the policy that a drop-in cannot say
// with Lossy: Strict, reads the drop-in back and checks that no call is
// allowed that the policy denies, and that kill-thread became kill-process.
func TestSystemdStrictOnlyTightens(t *testing.T) {
	f, err := ParseFile("testdata/systemd/diag/unrepresentable.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Without the rule that nothing can express (a deny of write).
	doc := f.Documents[0]
	doc.Spec.Rules = slices.DeleteFunc(doc.Spec.Rules, func(r Rule) bool { return r.Name == "no-write" })

	c, err := doc.Compile(Target{Systemd: "257"})
	if err != nil {
		t.Fatal(err)
	}

	out, infos, err := c.Systemd(SystemdOptions{Lossy: LossyStrict})
	if err != nil {
		t.Fatal(err)
	}

	if len(infos.filter(SeverityInfo)) != 3 {
		t.Errorf("want one info per replaced rule (3), got:\n%s", infos)
	}

	for _, d := range infos {
		if d.Code != CodeLossy || d.Pos.Line == 0 || d.Rule == "" {
			t.Errorf("replacement info without code, position or rule: %v", d)
		}
	}

	back, err := seccomp.ParseSystemd(out, seccomp.SystemdOptions{Release: 257, Strict: true})
	if err != nil {
		t.Fatal(err)
	}

	for _, a := range c.Arches {
		for _, name := range []string{"mount", "umount2", "ptrace", "iopl", "reboot", "read"} {
			nr, ok := a.Syscall(name)
			if !ok {
				continue
			}

			d := sdData(a, nr)
			want, got := c.Policy.Evaluate(a, d), back.Evaluate(a, d)

			if seccomp.MoreRestrictive(got, want) > 0 {
				t.Errorf("%v %s: drop-in %v is less restrictive than policy %v", a, name, got, want)
			}
		}
	}

	nr, _ := seccomp.ArchX86_64.Syscall("mount")
	if got := back.Evaluate(seccomp.ArchX86_64, sdData(seccomp.ArchX86_64, nr)); got != seccomp.ActKillProcess {
		t.Errorf("mount: %v, want kill-process", got)
	}
}

func TestSystemdNativeArchitecture(t *testing.T) {
	c, err := baselineDoc(t).Compile(Target{Systemd: "257"})
	if err != nil {
		t.Fatal(err)
	}

	out, infos, err := c.Systemd(SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if len(infos) != 1 || infos[0].Code != CodeSystemdNative {
		t.Errorf("want one %s info, got:\n%s", CodeSystemdNative, infos)
	}

	if strings.Contains(string(out), "SystemCallArchitectures=native") {
		t.Errorf("the family of x86_64 is covered, native is not needed:\n%s", out)
	}

	aarch, _, err := c.Systemd(SystemdOptions{Native: seccomp.ArchAARCH64})
	if err != nil {
		t.Fatal(err)
	}

	if string(aarch) == string(out) || !strings.Contains(string(aarch), "on aarch64") {
		t.Errorf("a drop-in for aarch64 says so in its header:\n%s", aarch)
	}

	if _, _, err := c.Systemd(SystemdOptions{Release: 244}); err == nil {
		t.Error("release 244 has no table, want an error")
	}
}

func TestSystemdResetAndDialect(t *testing.T) {
	c, err := baselineDoc(t).Compile(Target{Architectures: []string{"x86_64"}, Systemd: "245"})
	if err != nil {
		t.Fatal(err)
	}

	old, _, err := c.Systemd(SystemdOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(old), "SystemCallLog") {
		t.Errorf("systemd 245 has no SystemCallLog:\n%s", old)
	}

	if !strings.Contains(string(old), "SystemCallFilter=\n") {
		t.Errorf("no reset line:\n%s", old)
	}

	bare, _, err := c.Systemd(SystemdOptions{NoReset: true})
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(bare), "SystemCallFilter=\n") {
		t.Errorf("NoReset left a reset line:\n%s", bare)
	}

	// The release of the options beats the target's.
	newer, _, err := c.Systemd(SystemdOptions{Release: 257})
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(newer), "SystemCallLog=") {
		t.Errorf("systemd 257 has SystemCallLog:\n%s", newer)
	}
}
