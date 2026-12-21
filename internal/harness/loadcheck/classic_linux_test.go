//go:build linux

package loadcheck_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/seccomp"
)

func loadDD(t *testing.T, path string) []cbpf.RawInstruction {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	prog, err := cbpf.ParseDD(f)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// TestOracleClassicFixtures attaches every libpcap program of the test data
// (tcpdump -dd) and the programs with Linux extensions to a socket.
func TestOracleClassicFixtures(t *testing.T) {
	for _, dir := range []string{"filters", "ext"} {
		files, _ := filepath.Glob(repoPath("cbpf", "testdata", dir, "*.dd"))
		if len(files) == 0 {
			t.Fatalf("no cbpf/testdata/%s/*.dd", dir)
		}
		for _, f := range files {
			name := dir + "/" + strings.TrimSuffix(filepath.Base(f), ".dd")
			t.Run(name, func(t *testing.T) {
				prog := loadDD(t, f)
				res, err := loadcheck.LoadSocketFilter(prog)
				if err != nil {
					t.Fatal(err)
				}
				rec := loadcheck.Record{
					Suite: "classic-fixture", Feature: "classic-fixture:" + name,
					Loaded: res.Loaded, Errno: int(res.Errno), Expected: loadcheck.VerdictPresent,
				}
				rec.Verdict = loadcheck.VerdictPresent
				if !res.Loaded {
					rec.Verdict = loadcheck.VerdictAbsent
					rec.Detail = res.Errno.Error()
				}
				if record(t, rec) {
					t.Errorf("%s (%d instructions) rejected by kernel %v: %v", name, len(prog), runningKernel(), res.Errno)
				}
			})
		}
	}
}

// diffCase is one program of the differential corpus.
type diffCase struct {
	name string
	prog []cbpf.RawInstruction
}

const (
	opLd  = 0x00
	opLdx = 0x01
	opSt  = 0x02
	opStx = 0x03
	opAlu = 0x04
	opJmp = 0x05
	opRet = 0x06
	opMsc = 0x07

	szW = 0x00
	szH = 0x08
	szB = 0x10

	mdImm = 0x00
	mdAbs = 0x20
	mdInd = 0x40
	mdMem = 0x60
	mdLen = 0x80
	mdMsh = 0xa0
)

func ins(op uint16, jt, jf uint8, k uint32) cbpf.RawInstruction {
	return cbpf.RawInstruction{Op: op, Jt: jt, Jf: jf, K: k}
}

func ret(k uint32) cbpf.RawInstruction { return ins(opRet, 0, 0, k) }

func nopLoads(n int) []cbpf.RawInstruction {
	p := make([]cbpf.RawInstruction, n)
	for i := range p {
		p[i] = ins(opLd|mdImm, 0, 0, 0)
	}
	return p
}

// edgeCases are programs on the border of what bpf_check_classic accepts,
// each one built to test one rule.
func edgeCases() []diffCase {
	skfAd := func(n uint32) uint32 { return uint32(0xfffff000) + n } // SKF_AD_OFF + n
	var c []diffCase
	add := func(name string, p ...cbpf.RawInstruction) { c = append(c, diffCase{name, p}) }
	add("empty")
	add("ret 0", ret(0))
	add("ret a", ins(opRet|0x10, 0, 0, 0))
	add("ret x", ins(opRet|0x08, 0, 0, 0))
	add("ret bad src", ins(opRet|0x18, 0, 0, 0))
	add("no ret", ins(opLd|mdImm, 0, 0, 1))
	add("ja last", ins(opJmp, 0, 0, 0))
	add("ld abs w", ins(opLd|szW|mdAbs, 0, 0, 14), ret(0xffff))
	add("ld abs h", ins(opLd|szH|mdAbs, 0, 0, 14), ret(0xffff))
	add("ld abs b", ins(opLd|szB|mdAbs, 0, 0, 14), ret(0xffff))
	add("ld abs huge", ins(opLd|szW|mdAbs, 0, 0, 0x7fffffff), ret(1))
	add("ld abs -1", ins(opLd|szW|mdAbs, 0, 0, 0xffffffff), ret(1))
	add("ld abs net", ins(opLd|szW|mdAbs, 0, 0, 0xfff00000), ret(1))
	add("ld abs ll", ins(opLd|szW|mdAbs, 0, 0, 0xffe00000), ret(1))
	add("ld abs net h", ins(opLd|szH|mdAbs, 0, 0, 0xfff00002), ret(1))
	add("ld ind", ins(opLdx|mdImm, 0, 0, 4), ins(opLd|szW|mdInd, 0, 0, 2), ret(1))
	add("ld ind h", ins(opLd|szH|mdInd, 0, 0, 2), ret(1))
	add("ld ind b", ins(opLd|szB|mdInd, 0, 0, 0), ret(1))
	add("ld imm", ins(opLd|mdImm, 0, 0, 7), ret(1))
	add("ld len", ins(opLd|mdLen, 0, 0, 0), ret(1))
	add("ld len h", ins(opLd|szH|mdLen, 0, 0, 0), ret(1))
	add("ldx len", ins(opLdx|mdLen, 0, 0, 0), ret(1))
	add("ldx imm", ins(opLdx|mdImm, 0, 0, 3), ret(1))
	add("ldx msh", ins(opLdx|szB|mdMsh, 0, 0, 14), ret(1))
	add("ldx msh w", ins(opLdx|szW|mdMsh, 0, 0, 14), ret(1))
	add("ldx abs", ins(opLdx|szW|mdAbs, 0, 0, 14), ret(1))
	add("ldx ind", ins(opLdx|szW|mdInd, 0, 0, 14), ret(1))
	add("ldx b imm", ins(opLdx|szB|mdImm, 0, 0, 3), ret(1))
	add("st/ld mem 0", ins(opSt, 0, 0, 0), ins(opLd|mdMem, 0, 0, 0), ret(1))
	add("st/ld mem 15", ins(opSt, 0, 0, 15), ins(opLd|mdMem, 0, 0, 15), ret(1))
	add("st mem 16", ins(opSt, 0, 0, 16), ret(1))
	add("stx mem 15", ins(opStx, 0, 0, 15), ret(1))
	add("stx mem 16", ins(opStx, 0, 0, 16), ret(1))
	add("ld mem 16", ins(opSt, 0, 0, 0), ins(opLd|mdMem, 0, 0, 16), ret(1))
	add("ld mem uninit", ins(opLd|mdMem, 0, 0, 3), ret(1))
	add("ldx mem uninit", ins(opLdx|mdMem, 0, 0, 3), ret(1))
	add("ld mem after st other", ins(opSt, 0, 0, 1), ins(opLd|mdMem, 0, 0, 2), ret(1))
	add("ld mem uninit on one path",
		ins(opJmp|0x10, 1, 0, 0), ins(opSt, 0, 0, 5), ins(opLd|mdMem, 0, 0, 5), ret(1))
	add("ld mem init on both paths",
		ins(opJmp|0x10, 1, 0, 0), ins(opSt, 0, 0, 5), ins(opSt, 0, 0, 5), ins(opLd|mdMem, 0, 0, 5), ret(1))
	add("ldx mem init", ins(opStx, 0, 0, 2), ins(opLdx|mdMem, 0, 0, 2), ret(1))
	add("div k0", ins(opAlu|0x30, 0, 0, 0), ret(1))
	add("div k1", ins(opAlu|0x30, 0, 0, 1), ret(1))
	add("div x", ins(opAlu|0x30|0x08, 0, 0, 0), ret(1))
	add("mod k0", ins(opAlu|0x90, 0, 0, 0), ret(1))
	add("mod k5", ins(opAlu|0x90, 0, 0, 5), ret(1))
	add("mod x", ins(opAlu|0x90|0x08, 0, 0, 0), ret(1))
	add("lsh 31", ins(opAlu|0x60, 0, 0, 31), ret(1))
	add("lsh 32", ins(opAlu|0x60, 0, 0, 32), ret(1))
	add("rsh 32", ins(opAlu|0x70, 0, 0, 32), ret(1))
	add("lsh x big", ins(opLdx|mdImm, 0, 0, 99), ins(opAlu|0x60|0x08, 0, 0, 0), ret(1))
	add("neg", ins(opAlu|0x80, 0, 0, 0), ret(1))
	add("neg k", ins(opAlu|0x80, 0, 0, 5), ret(1))
	add("xor", ins(opAlu|0xa0, 0, 0, 5), ret(1))
	add("alu 0xb0", ins(opAlu|0xb0, 0, 0, 5), ret(1))
	add("alu 0xf0", ins(opAlu|0xf0, 0, 0, 5), ret(1))
	add("tax", ins(opMsc, 0, 0, 0), ret(1))
	add("txa", ins(opMsc|0x80, 0, 0, 0), ret(1))
	add("misc 0x10", ins(opMsc|0x10, 0, 0, 0), ret(1))
	add("misc 0x08", ins(opMsc|0x08, 0, 0, 0), ret(1))
	add("ja 0", ins(opJmp, 0, 0, 0), ret(1))
	add("ja 1", ins(opJmp, 0, 0, 1), ret(1), ret(2))
	add("ja to end", ins(opJmp, 0, 0, 1), ret(1))
	add("ja huge", ins(opJmp, 0, 0, 0xffffffff), ret(1))
	add("ja k wrap", ins(opJmp, 0, 0, 0x7fffffff), ret(1))
	add("jeq ok", ins(opJmp|0x10, 1, 0, 5), ret(1), ret(2))
	add("jeq jt oob", ins(opJmp|0x10, 2, 0, 5), ret(1), ret(2))
	add("jeq jf oob", ins(opJmp|0x10, 0, 3, 5), ret(1), ret(2))
	add("jeq jt 255", ins(opJmp|0x10, 255, 0, 5), ret(1))
	add("jeq to last", ins(opJmp|0x10, 1, 1, 5), ret(1), ret(2))
	add("jgt", ins(opJmp|0x20, 1, 0, 5), ret(1), ret(2))
	add("jge", ins(opJmp|0x30, 1, 0, 5), ret(1), ret(2))
	add("jset", ins(opJmp|0x40, 1, 0, 5), ret(1), ret(2))
	add("jmp 0x50", ins(opJmp|0x50, 1, 0, 5), ret(1), ret(2))
	add("jmp 0xf0", ins(opJmp|0xf0, 1, 0, 5), ret(1), ret(2))
	add("jeq x", ins(opJmp|0x10|0x08, 1, 0, 0), ret(1), ret(2))
	add("ja with jt", ins(opJmp, 1, 1, 0), ret(1), ret(2))
	add("ld w abs unaligned", ins(opLd|szW|mdAbs, 0, 0, 3), ret(1))
	add("ld mode 0xc0", ins(opLd|0xc0, 0, 0, 0), ret(1))
	add("ld mode 0xe0", ins(opLd|0xe0, 0, 0, 0), ret(1))
	add("ld size 0x18", ins(opLd|0x18|mdAbs, 0, 0, 0), ret(1))
	add("ret high bits", ins(0xff06, 0, 0, 1))
	add("jt set on ld", ins(opLd|mdImm, 7, 7, 1), ret(1))
	// Ancillary loads: every SKF_AD_* value the kernel knows, and some it
	// does not.
	for n := uint32(0); n <= 72; n += 4 {
		add(fmt.Sprintf("ancillary %d", n), ins(opLd|szW|mdAbs, 0, 0, skfAd(n)), ret(1))
	}
	add("ancillary unaligned", ins(opLd|szW|mdAbs, 0, 0, skfAd(2)), ret(1))
	add("ancillary h", ins(opLd|szH|mdAbs, 0, 0, skfAd(0)), ret(1))
	add("ancillary b", ins(opLd|szB|mdAbs, 0, 0, skfAd(12)), ret(1))
	add("ancillary ind", ins(opLd|szW|mdInd, 0, 0, skfAd(0)), ret(1))
	add("ancillary ldx msh", ins(opLdx|szB|mdMsh, 0, 0, skfAd(0)), ret(1))
	add("ancillary nlattr x", ins(opLdx|mdImm, 0, 0, 1), ins(opLd|szW|mdAbs, 0, 0, skfAd(56)), ret(1))
	// Length limits.
	add("4095 + ret", append(nopLoads(4095), ret(1))...)
	add("4096 + ret", append(nopLoads(4096), ret(1))...)
	add("4096 exactly", append(nopLoads(4095), ret(1))...)
	add("8 rets", ret(1), ret(1), ret(1), ret(1), ret(1), ret(1), ret(1), ret(1))
	return c
}

// randomCases builds programs that are mostly well formed and then break one
// rule at a time, so that both verdicts are common.
func randomCases(n int) []diffCase {
	rng := rand.New(rand.NewPCG(0x6c6f6164, 0x636865636b))
	pick := func(xs ...uint32) uint32 { return xs[rng.IntN(len(xs))] }
	var out []diffCase
	for i := range n {
		length := 2 + rng.IntN(24)
		p := make([]cbpf.RawInstruction, length)
		for j := range p[:length-1] {
			rem := length - 1 - j // instructions after this one
			var in cbpf.RawInstruction
			switch rng.IntN(12) {
			case 0:
				in = ins(opLd|szW|mdAbs, 0, 0, uint32(rng.IntN(100)))
			case 1:
				in = ins(opLd|pickU16(rng, szW, szH, szB)|pickU16(rng, mdAbs, mdInd), 0, 0, uint32(rng.IntN(64)))
			case 2:
				in = ins(opLd|mdImm, 0, 0, rng.Uint32())
			case 3:
				in = ins(opLd|mdMem, 0, 0, uint32(rng.IntN(17)))
			case 4:
				in = ins(opSt+uint16(rng.IntN(2)), 0, 0, uint32(rng.IntN(17)))
			case 5:
				in = ins(opAlu|uint16(rng.IntN(12))<<4|pickU16(rng, 0, 0x08), 0, 0, pick(0, 1, 7, 31, 32, 255, rng.Uint32()))
			case 6:
				in = ins(opLdx|pickU16(rng, mdImm, mdMem, mdLen, szB|mdMsh), 0, 0, uint32(rng.IntN(20)))
			case 7:
				in = ins(opMsc|pickU16(rng, 0, 0x80), 0, 0, 0)
			case 8:
				in = ins(opJmp, 0, 0, uint32(rng.IntN(rem+1)))
			default:
				op := opJmp | uint16(1+rng.IntN(4))<<4 | pickU16(rng, 0, 0x08)
				in = ins(op, uint8(rng.IntN(rem+1)), uint8(rng.IntN(rem+1)), uint32(rng.IntN(100)))
			}
			p[j] = in
		}
		p[length-1] = ret(pick(0, 1, 0xffff, rng.Uint32()))
		// Break one rule in a third of the programs.
		if rng.IntN(3) == 0 {
			j := rng.IntN(length)
			switch rng.IntN(7) {
			case 0:
				p[j].Op = uint16(rng.Uint32())
			case 1:
				p[j].K = pick(0, 16, 32, 0xffffffff, 0xfffff000+uint32(rng.IntN(80)), uint32(rng.IntN(5000)))
			case 2:
				p[j].Jt = uint8(rng.IntN(256))
			case 3:
				p[j].Jf = uint8(rng.IntN(256))
			case 4:
				p[length-1] = ins(opLd|mdImm, 0, 0, 1)
			case 5:
				p[j] = ins(opAlu|0x30, 0, 0, 0) // division by zero
			case 6:
				p[j] = ins(opLd|mdMem, 0, 0, uint32(rng.IntN(16))) // maybe uninitialised
			}
		}
		out = append(out, diffCase{fmt.Sprintf("random %d", i), p})
	}
	return out
}

func pickU16(rng *rand.Rand, xs ...uint16) uint16 { return xs[rng.IntN(len(xs))] }

func dumpProg(p []cbpf.RawInstruction) string {
	var b strings.Builder
	for i, in := range p {
		if i == 8 && len(p) > 10 {
			fmt.Fprintf(&b, "... (%d more)", len(p)-8)
			break
		}
		fmt.Fprintf(&b, "{%#04x %d %d %#x} ", in.Op, in.Jt, in.Jf, in.K)
	}
	return b.String()
}

// diff is the part of a differential run that does not depend on the mode.
type diffStats struct {
	total, bothAccept, bothReject, skipped int
	validateOnly                           []string // Validate accepts, the kernel rejects
	kernelOnly                             []string // the kernel accepts, Validate rejects
}

func (s *diffStats) report(t *testing.T, mode string) {
	t.Helper()
	t.Logf("%s: %d programs: %d accepted by both, %d rejected by both, %d inconclusive, %d accepted only by Validate, %d accepted only by the kernel",
		mode, s.total, s.bothAccept, s.bothReject, s.skipped, len(s.validateOnly), len(s.kernelOnly))
	for _, l := range s.validateOnly[:min(25, len(s.validateOnly))] {
		t.Errorf("%s: Validate accepts, kernel %v rejects: %s", mode, runningKernel(), l)
	}
	for _, l := range s.kernelOnly[:min(25, len(s.kernelOnly))] {
		t.Errorf("%s: Validate rejects, kernel %v accepts: %s", mode, runningKernel(), l)
	}
}

func (s *diffStats) add(t *testing.T, c diffCase, validateErr error, res loadcheck.Result) {
	s.total++
	kernelOK := res.Loaded
	switch {
	case !kernelOK && res.Errno == syscall.ENOMEM:
		s.skipped++ // the socket's option memory is exhausted, not a verdict on the program
		return
	case validateErr == nil && kernelOK:
		s.bothAccept++
	case validateErr != nil && !kernelOK:
		s.bothReject++
	case validateErr == nil:
		s.validateOnly = append(s.validateOnly, fmt.Sprintf("%s [%d insns] errno %v: %s", c.name, len(c.prog), res.Errno, dumpProg(c.prog)))
	default:
		s.kernelOnly = append(s.kernelOnly, fmt.Sprintf("%s [%d insns] Validate: %v: %s", c.name, len(c.prog), validateErr, dumpProg(c.prog)))
	}
}

// TestDifferentialClassic compares cbpf.Validate with the kernel's verdict on
// SO_ATTACH_FILTER for a generated corpus of well formed, almost well formed
// and ill formed programs.
func TestDifferentialClassic(t *testing.T) {
	cases := append(edgeCases(), randomCases(800)...)
	if len(cases) < 200 {
		t.Fatalf("corpus has %d programs", len(cases))
	}
	var st diffStats
	for _, c := range cases {
		res, err := loadcheck.LoadSocketFilter(c.prog)
		if err != nil {
			t.Fatal(err)
		}
		st.add(t, c, cbpf.Validate(c.prog), res)
	}
	rec := loadcheck.Record{Suite: "classic-diff", Feature: "classic-diff:validate", Verdict: loadcheck.VerdictPresent,
		Expected: loadcheck.VerdictPresent, Loaded: true,
		Detail: fmt.Sprintf("%d programs, %d disagreements", st.total, len(st.validateOnly)+len(st.kernelOnly))}
	if len(st.validateOnly)+len(st.kernelOnly) > 0 {
		rec.Verdict, rec.Loaded = loadcheck.VerdictAbsent, false
	}
	record(t, rec)
	st.report(t, "socket filter")
	if st.bothAccept < 50 || st.bothReject < 50 {
		t.Errorf("the corpus is lopsided: %d accepted, %d rejected", st.bothAccept, st.bothReject)
	}
}

// TestDifferentialSeccomp does the same for seccomp.ValidateFilter and
// seccomp(2), which adds the rules of seccomp_check_filter. Every program is
// installed in a child process, so the corpus is smaller.
func TestDifferentialSeccomp(t *testing.T) {
	needSeccomp(t)
	cases := edgeCases()
	cases = append(cases, randomCases(200)...)
	// seccomp's own rules, one at a time.
	for _, k := range []uint32{0, 4, 60, 63, 64, 68, 0xfffff000} {
		cases = append(cases, diffCase{fmt.Sprintf("seccomp ld w abs %#x", k), []cbpf.RawInstruction{ins(opLd|szW|mdAbs, 0, 0, k), ret(uint32(seccomp.ActAllow))}})
	}
	for _, sz := range []uint16{szH, szB} {
		cases = append(cases, diffCase{fmt.Sprintf("seccomp ld abs size %#x", sz), []cbpf.RawInstruction{ins(opLd|sz|mdAbs, 0, 0, 0), ret(uint32(seccomp.ActAllow))}})
		cases = append(cases, diffCase{fmt.Sprintf("seccomp ld ind size %#x", sz), []cbpf.RawInstruction{ins(opLd|sz|mdInd, 0, 0, 0), ret(uint32(seccomp.ActAllow))}})
	}
	cases = append(cases,
		diffCase{"seccomp ld w ind", []cbpf.RawInstruction{ins(opLd|szW|mdInd, 0, 0, 0), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp ldx msh", []cbpf.RawInstruction{ins(opLdx|szB|mdMsh, 0, 0, 0), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp mod k", []cbpf.RawInstruction{ins(opAlu|0x90, 0, 0, 3), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp mod x", []cbpf.RawInstruction{ins(opAlu|0x90|0x08, 0, 0, 0), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp ld len", []cbpf.RawInstruction{ins(opLd|mdLen, 0, 0, 0), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp ldx len", []cbpf.RawInstruction{ins(opLdx|mdLen, 0, 0, 0), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp ld imm", []cbpf.RawInstruction{ins(opLd|mdImm, 0, 0, 5), ret(uint32(seccomp.ActAllow))}},
		diffCase{"seccomp 4096", append(nopLoads(4095), ret(uint32(seccomp.ActAllow)))},
		diffCase{"seccomp 4097", append(nopLoads(4096), ret(uint32(seccomp.ActAllow)))},
		diffCase{"seccomp ret unknown action", []cbpf.RawInstruction{ret(0x7ff10000)}},
	)
	var st diffStats
	for _, c := range cases {
		res, err := loadcheck.LoadSeccomp(c.prog, 0)
		if err != nil {
			t.Fatal(err)
		}
		st.add(t, c, seccomp.ValidateFilter(c.prog), res)
	}
	rec := loadcheck.Record{Suite: "classic-diff", Feature: "classic-diff:validate-seccomp", Verdict: loadcheck.VerdictPresent,
		Expected: loadcheck.VerdictPresent, Loaded: true,
		Detail: fmt.Sprintf("%d programs, %d disagreements", st.total, len(st.validateOnly)+len(st.kernelOnly))}
	if len(st.validateOnly)+len(st.kernelOnly) > 0 {
		rec.Verdict, rec.Loaded = loadcheck.VerdictAbsent, false
	}
	record(t, rec)
	st.report(t, "seccomp")
	if st.bothAccept < 20 || st.bothReject < 20 {
		t.Errorf("the corpus is lopsided: %d accepted, %d rejected", st.bothAccept, st.bothReject)
	}
}

// TestDifferentialClassicOpcodes tries every 16-bit opcode with a handful of
// operands in programs of the shapes that make each class valid, and
// compares Validate with the kernel. It is the exhaustive version of the
// corpus tests above.
func TestDifferentialClassicOpcodes(t *testing.T) {
	if testing.Short() {
		t.Skip("exhaustive, use without -short")
	}
	ks := []uint32{0, 4, 16, 32, 0xfffff000, 0xfffff000 + 60, 0xfffff000 + 64}
	var st diffStats
	for op := range 0x10000 {
		for _, k := range ks {
			for shape := range 3 {
				var p []cbpf.RawInstruction
				switch shape {
				case 0:
					p = []cbpf.RawInstruction{ins(uint16(op), 0, 0, k), ret(1)}
				case 1:
					// Initialised scratch memory and X, so that loads from it pass.
					p = []cbpf.RawInstruction{ins(opSt, 0, 0, k&15), ins(opStx, 0, 0, k&15), ins(uint16(op), 0, 0, k), ret(1)}
				case 2:
					p = []cbpf.RawInstruction{ins(uint16(op), 1, 2, k), ret(1), ret(2), ret(3)}
				}
				c := diffCase{fmt.Sprintf("op %#04x k %#x shape %d", op, k, shape), p}
				res, err := loadcheck.LoadSocketFilter(p)
				if err != nil {
					t.Fatal(err)
				}
				st.add(t, c, cbpf.Validate(p), res)
			}
		}
	}
	st.report(t, "opcode sweep")
}
