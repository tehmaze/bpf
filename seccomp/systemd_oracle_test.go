package seccomp

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// sdOracle is one distro build of systemd with its dumped filters
// (testdata/systemd/<dir>).
type sdOracle struct {
	dir     string
	release int
	machine string
	native  Arch
	kernel  bpf.KernelVersion
	info    map[string]string
}

// sdOracleKernels is the Linux release whose system call set the libseccomp
// of each oracle knows, found by running the oracle (see TestSystemdOracle).
// Debian 12 and Alma 9 have libseccomp 2.5.x; the newer ones 2.6.
// sdOracleSkipNR lists the call numbers an oracle's distro build treats
// differently from the pinned upstream table, with the reason:
//
//   - v245-ubuntu2004: libseccomp 2.5.1 does not know openat2 (437) and
//     faccessat2 (439), and Ubuntu's systemd lists pidfd_getfd (438) in @debug,
//     which upstream v245.4 does not.
var sdOracleSkipNR = map[string]map[int32]bool{
	"v245-ubuntu2004": {437: true, 438: true, 439: true},
}

// sdOracleSkipForeign lists units whose foreign architectures are skipped:
// systemd 245 lets a SystemCallArchitectures= entry that the machine does not
// run (x86-64 on arm64) through unfiltered, where later releases kill it,
// and a policy cannot say "allowed, but without the rules".
var sdOracleSkipForeign = map[string]bool{
	"v245-ubuntu2004/archs-multi": true,
}

var sdOracleKernels = map[string]bpf.KernelVersion{
	"v256-fedora41": {Major: 6, Minor: 7},
}

func loadSystemdOracles(t testing.TB) []sdOracle {
	t.Helper()

	dirs, err := filepath.Glob("testdata/systemd/v*-*")
	if err != nil {
		t.Fatal(err)
	}

	var out []sdOracle

	for _, d := range dirs {
		raw, err := os.ReadFile(filepath.Join(d, "INFO"))
		if err != nil {
			continue
		}

		o := sdOracle{dir: d, info: map[string]string{}}

		for _, l := range strings.Split(string(raw), "\n") {
			if k, v, ok := strings.Cut(l, ": "); ok {
				o.info[k] = v
			}
		}

		o.release, _ = strconv.Atoi(o.info["release"])
		o.machine = o.info["machine"]
		o.kernel = sdOracleKernels[filepath.Base(d)]

		switch o.machine {
		case "aarch64":
			o.native = ArchAARCH64
		case "x86_64":
			o.native = ArchX86_64
		default:
			continue
		}

		out = append(out, o)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].dir < out[j].dir })

	return out
}

// readDump reads a .filters file written by oraclectl: the filters of one
// process, oldest first.
func readDump(path string) ([][]cbpf.RawInstruction, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var (
		filters [][]cbpf.RawInstruction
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

		filters = append(filters, prog)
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

// sdStack is the filters of a process, as the kernel runs them.
type sdStack []*Filter

func newSdStack(progs [][]cbpf.RawInstruction) (sdStack, error) {
	var s sdStack

	for _, p := range progs {
		f, err := NewFilter(p, binary.LittleEndian)
		if err != nil {
			return nil, err
		}

		s = append(s, f)
	}

	return s, nil
}

// run gives the verdict of the stack: every filter runs, newest first, and
// the one with the lowest action wins; of equal actions the first run wins
// (the kernel compares the action bits as a signed number and keeps the first
// on a tie, so kill-process ranks below everything).
func (s sdStack) run(d *Data) Action {
	ret := ActAllow

	for i := len(s) - 1; i >= 0; i-- {
		v, err := s[i].Run(d)
		if err != nil {
			panic(err)
		}

		if int32(v&RetActionFull) < int32(ret&RetActionFull) {
			ret = v
		}
	}

	return ret
}

func readUnit(t testing.TB, name string) (conf string, since int) {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("testdata/systemd/units", name+".conf"))
	if err != nil {
		t.Fatal(err)
	}

	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "# since: "); ok {
			since, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}

	return string(b), since
}

// sdProbe yields the calls a verdict comparison covers on an architecture:
// every number of the table, a margin beyond it and a few odd ones.
func sdProbe(a Arch) []int32 {
	var nrs []int32

	var maxNR int32

	for _, nr := range a.Syscalls() {
		nrs = append(nrs, nr)
		maxNR = max(maxNR, nr)
	}

	// The numbers above the tables (Linux v6.12) are left out: newer
	// libseccomp releases name calls from later kernels, which a table that
	// stops at v6.12 cannot.
	return append(nrs, 1000, 4096, 0x3fffffff)
}

func sdData(a Arch, nr int32) *Data {
	if a == ArchX32 {
		nr |= X32SyscallBit
	}

	return &Data{NR: nr, Arch: a.AuditArch()}
}

// TestSystemdOracle runs each fixture unit through ParseSystemd and checks
// that its policy gives the verdicts of the filters the distro's systemd
// installed for the same unit.
func TestSystemdOracle(t *testing.T) {
	oracles := loadSystemdOracles(t)
	if len(oracles) == 0 {
		t.Skip("no oracle goldens in testdata/systemd")
	}

	for _, o := range oracles {
		t.Run(filepath.Base(o.dir), func(t *testing.T) {
			files, err := filepath.Glob(filepath.Join(o.dir, o.machine, "*.filters"))
			if err != nil {
				t.Fatal(err)
			}

			if len(files) == 0 {
				t.Fatal("no goldens")
			}

			for _, f := range files {
				unit := strings.TrimSuffix(filepath.Base(f), ".filters")

				t.Run(unit, func(t *testing.T) {
					conf, _ := readUnit(t, unit)

					progs, err := readDump(f)
					if err != nil {
						t.Fatal(err)
					}

					stack, err := newSdStack(progs)
					if err != nil {
						t.Fatal(err)
					}

					var warnings []string

					p, err := ParseSystemd([]byte(conf), SystemdOptions{
						Release: o.release,
						Native:  o.native,
						Kernel:  o.kernel,
						Warn:    func(line int, msg string) { warnings = append(warnings, fmt.Sprintf("%d: %s", line, msg)) },
					})
					if err != nil {
						t.Fatal(err)
					}

					diffs := map[string]int{}
					var first []string

					for _, a := range Arches() {
						if sdOracleSkipForeign[filepath.Base(o.dir)+"/"+unit] && !slicesContainsArch(p.Arches, a) {
							continue
						}

						for _, nr := range sdProbe(a) {
							if sdOracleSkipNR[filepath.Base(o.dir)][nr] {
								continue
							}

							d := sdData(a, nr)
							want := stack.run(d)
							got := p.Evaluate(a, d)

							if got == want {
								continue
							}

							name, _ := a.SyscallName(nr)
							diffs[name]++

							if len(first) < 12 {
								first = append(first, fmt.Sprintf("%v nr %d (%s): systemd %v, policy %v", a, nr, name, want, got))
							}
						}
					}

					if len(diffs) > 0 {
						t.Errorf("%d calls differ (warnings %v):\n%s", len(diffs), warnings, strings.Join(first, "\n"))
					}
				})
			}
		})
	}
}

func slicesContainsArch(l []Arch, a Arch) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}

	return false
}

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// parseAnalyze reads the output of `systemd-analyze syscall-filter`: a line
// per group, then its members indented, after a comment with its help text.
// The trailing comment block lists names no group has.
func parseAnalyze(t testing.TB, path string) map[string]map[string]bool {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	groups := map[string]map[string]bool{}

	var cur map[string]bool

	for _, l := range strings.Split(ansiRE.ReplaceAllString(string(b), ""), "\n") {
		switch {
		case strings.HasPrefix(l, "@"):
			cur = map[string]bool{}
			groups[strings.TrimSpace(l)] = cur
		case strings.HasPrefix(l, "    # "), strings.HasPrefix(l, "#"), strings.TrimSpace(l) == "":
		case strings.HasPrefix(l, "    ") && cur != nil:
			cur[strings.TrimSpace(l)] = true
		}
	}

	return groups
}

// sdAnalyzeDeviations are the members a distro's systemd has that the
// pinned upstream table lacks ("+") or the other way ("-"), per oracle
// (group:name), with the reason.
var sdAnalyzeDeviations = map[string]map[string]string{
	// Ubuntu 20.04 backports newer system calls into the groups of 245.4.
	"v245-ubuntu2004": {
		"+@file-system:faccessat2": "backported",
		"+@file-system:openat2":    "backported",
		"+@debug:pidfd_getfd":      "backported",
	},

	// Ubuntu 22.04's @known leaves out the calls only s390 and arm have;
	// upstream 249.11 lists every call of its syscall-list.txt.
	"v249-ubuntu2204": {
		"-@known:arm_fadvise64_64":     "distro",
		"-@known:s390_guarded_storage": "distro",
		"-@known:s390_pci_mmio_read":   "distro",
		"-@known:s390_pci_mmio_write":  "distro",
		"-@known:s390_runtime_instr":   "distro",
		"-@known:s390_sthyi":           "distro",
	},
}

// TestSystemdGroupsOracle checks the generated group tables against what
// each distro's own `systemd-analyze syscall-filter` lists.
func TestSystemdGroupsOracle(t *testing.T) {
	oracles := loadSystemdOracles(t)
	if len(oracles) == 0 {
		t.Skip("no oracle goldens in testdata/systemd")
	}

	for _, o := range oracles {
		t.Run(filepath.Base(o.dir), func(t *testing.T) {
			analyze := parseAnalyze(t, filepath.Join(o.dir, "syscall-filter.txt"))

			rel, err := sdLookup(o.release)
			if err != nil {
				t.Fatal(err)
			}

			dev := sdAnalyzeDeviations[filepath.Base(o.dir)]
			seen := map[string]bool{}

			var diffs []string

			for name, want := range analyze {
				got := map[string]bool{}
				for _, m := range rel.direct[name] {
					got[m] = true
				}

				if _, ok := rel.direct[name]; !ok {
					diffs = append(diffs, "group "+name+" is not in the table")

					continue
				}

				for m := range want {
					if !got[m] {
						k := "+" + name + ":" + m
						seen[k] = true

						if _, ok := dev[k]; !ok {
							diffs = append(diffs, fmt.Sprintf("%s: systemd lists %s, the table does not", name, m))
						}
					}
				}

				for m := range got {
					if !want[m] {
						k := "-" + name + ":" + m
						seen[k] = true

						if _, ok := dev[k]; !ok {
							diffs = append(diffs, fmt.Sprintf("%s: the table lists %s, systemd does not", name, m))
						}
					}
				}
			}

			for _, g := range rel.order {
				if _, ok := analyze[g]; !ok {
					diffs = append(diffs, "group "+g+" is not listed by systemd")
				}
			}

			for k := range dev {
				if !seen[k] {
					diffs = append(diffs, "stale deviation "+k)
				}
			}

			sort.Strings(diffs)

			if len(diffs) > 0 {
				t.Errorf("%d differences:\n%s", len(diffs), strings.Join(diffs[:min(len(diffs), 30)], "\n"))
			}
		})
	}
}
