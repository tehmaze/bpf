package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

const (
	objectDir  = "../../ebpf/testdata/object/"
	netprogDir = "../../ebpf/testdata/netprog/"
)

func exec(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()

	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)

	return code, out.String(), errOut.String()
}

func TestExitStatus(t *testing.T) {
	xdp := netprogDir + "xdp_parse.o"

	for _, tt := range []struct {
		name string
		args []string
		want int

		// stdout and stderr are parts of the output; an empty stdout means
		// that there is none.
		stdout, stderr string
	}{
		{"accepted", []string{xdp}, exitOK, "accepted", ""},
		{"accepted on an old release", []string{"-kernel", "4.19", xdp}, exitOK, "4.19", ""},
		{"help", []string{"-h"}, exitOK, "exit status:", ""},
		{"refused", []string{"-prog", "cgroup_skb_prog", objectDir + "progtypes.bpfel.o"}, exitRefused, "refused", ""},
		{"refused and unverified", []string{objectDir + "progtypes.bpfel.o"}, exitRefused, "unverified", ""},
		{"unverified", []string{objectDir + "core.bpfel.o"}, exitUnverified, "missing: kernel BTF", ""},
		{"accepted and unverified", []string{"-kernel", "7.3", objectDir + "tailcall.bpfel.o"}, exitUnverified, "accepted", ""},
		{"big-endian", []string{objectDir + "lines.bpfeb.o"}, exitUnverified, "big-endian", ""},
		{"no file", nil, exitUsage, "", "usage: bpf-verify"},
		{"two files", []string{xdp, xdp}, exitUsage, "", "usage: bpf-verify"},
		{"missing file", []string{"missing.o"}, exitUsage, "", "missing.o"},
		{"not an object", []string{"main.go"}, exitUsage, "", "bpf-verify: main.go: "},
		{"unknown flag", []string{"-x", xdp}, exitUsage, "", "-x"},
		{"unknown program", []string{"-prog", "nope", xdp}, exitUsage, "", `no program "nope" (it has xdp_parse)`},
		{"unknown kernel", []string{"-kernel", "rhel-3", xdp}, exitUsage, "", `unknown kernel "rhel-3"`},
		{"old release", []string{"-kernel", "4.18", xdp}, exitUsage, "", `unknown release "4.18"`},
		{"future release", []string{"-kernel", "99.0", xdp}, exitUsage, "", `unknown release "99.0"`},
		{"release zero", []string{"-kernel", "0.0", xdp}, exitUsage, "", `invalid kernel version "0.0"`},
		{"release that never was", []string{"-kernel", "5.20", xdp}, exitUsage, "", "the last 5.x release is 5.19"},
		{"release string", []string{"-kernel", "5.10.0-9-amd64", xdp}, exitUsage, "", "unknown kernel"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := exec(t, "", tt.args...)
			if code != tt.want {
				t.Errorf("exit %d, want %d\n%s%s", code, tt.want, stdout, stderr)
			}

			if !strings.Contains(stdout, tt.stdout) || tt.stdout == "" && stdout != "" {
				t.Errorf("stdout %q, want %q in it", stdout, tt.stdout)
			}

			if !strings.Contains(stderr, tt.stderr) || tt.stderr == "" && stderr != "" {
				t.Errorf("stderr %q, want %q in it", stderr, tt.stderr)
			}
		})
	}
}

// TestNoPrograms checks that an object without programs is no success.
func TestNoPrograms(t *testing.T) {
	code, stdout, stderr := exec(t, string(buildObject("socket", nil)), "-")
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "no programs") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestText(t *testing.T) {
	code, stdout, stderr := exec(t, "", "-kernel", "6.1", objectDir+"maps.bpfel.o")

	const want = `kernel Linux 6.1

PROGRAM     6.1
tail_a      accepted
tail_b      accepted
maps_entry  refused
maps_inner  accepted

maps_entry: refused
  insn 58: program of this type cannot use helper get_current_pid_tgid#14
  ./src/maps.c:135
`

	if code != exitRefused || stdout != want || stderr != "" {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
}

// TestDefaultKernel checks that the default is the newest mainline release
// with a profile, and that the output says so.
func TestDefaultKernel(t *testing.T) {
	newest := newestRelease()
	if newest.IsZero() {
		t.Fatal("no newest release")
	}

	for _, p := range kernel.Profiles() {
		if set, err := kernel.Profile(p.Name); err == nil && p.Distro == "mainline" && set.Kernel().Compare(newest) > 0 {
			t.Errorf("profile %s is newer than %v", p.Name, newest)
		}
	}

	_, stdout, _ := exec(t, "", netprogDir+"xdp_parse.o")
	if want := "kernel Linux " + newest.String() + " (the newest release known"; !strings.HasPrefix(stdout, want) {
		t.Errorf("output starts with %.80q, want %q", stdout, want)
	}
}

// TestInsnZero checks that a refusal of the first instruction keeps its
// number.
func TestInsnZero(t *testing.T) {
	_, stdout, _ := exec(t, "", "-kernel", "4.19", "-prog", "globals_xdp", objectDir+"globals.bpfel.o")
	if !strings.Contains(stdout, "insn 0: ") {
		t.Errorf("no insn 0 in:\n%s", stdout)
	}
}

// TestSourceLine checks a refusal against the source of an object that holds
// its source text.
func TestSourceLine(t *testing.T) {
	c, err := object.LoadFile(objectDir + "lines.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}

	p := *c.Programs[0]
	p.Instructions = slices.Clone(p.Instructions)
	p.Instructions[0] = ebpf.LdxB(ebpf.R0, ebpf.R0, 0) // R0 holds nothing yet
	c.Programs[0] = &p

	res := judge(c, &p, mainline(newestRelease()))

	want, ok := p.Lines.Lookup(0)
	if !ok {
		t.Fatal("the fixture has no line for instruction 0")
	}

	if res.Verdict != refused || res.Insn != 0 || res.Line == nil || res.Line.Line != int(want.Line) || res.Line.File != want.File {
		t.Errorf("got %+v, line %+v, want line %+v", res, res.Line, want)
	}
}

func TestMissing(t *testing.T) {
	for _, tt := range []struct {
		object, prog string
		want         []input
	}{
		{"core", "core_sk_buff", []input{inputKernelBTF}},
		{"progtypes", "fentry_prog", []input{inputKernelBTF}},
		{"progtypes", "lsm_prog", []input{inputKernelBTF}},
		{"progtypes", "unknown_section_prog", []input{inputProgramType}},
		{"externs", "untyped_ksym_prog", []input{inputKernelSymbols}},
		{"externs_typed", "typed_ksym_prog", []input{inputKernelBTF}},
		{"funcs", "calls_filter", []input{inputFunctions}},
		{"progtypes", "sockops_prog", nil},
	} {
		t.Run(tt.prog, func(t *testing.T) {
			data, err := os.ReadFile(objectDir + tt.object + ".bpfel.o")
			if err != nil {
				t.Fatal(err)
			}

			for _, p := range judgeAll(t, data, []string{"7.3"}).Programs {
				if r := p.Results[0]; p.Name == tt.prog && (r.Verdict != unverified || r.Reason == "" || !slices.Equal(r.Missing, tt.want)) {
					t.Errorf("got %+v, want missing %q", r, tt.want)
				}
			}
		})
	}
}

// TestUnusedMap checks that a map which neither the kernel nor the
// interpreter has does not decide about a program that leaves it alone.
func TestUnusedMap(t *testing.T) {
	c, err := object.LoadFile(objectDir + "lines.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}

	arena, err := object.LoadFile(objectDir + "arena.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}

	c.Maps = append(c.Maps, arena.Maps...)

	for _, v := range []string{"4.19", "7.3"} {
		target, err := parseTarget(v)
		if err != nil {
			t.Fatal(err)
		}

		if r := judge(c, c.Programs[0], target); r.Verdict != accepted {
			t.Errorf("%s: %+v", v, r)
		}
	}
}

// TestAttachTargetText checks the text that verdictOf looks for in the
// verifier's errors, for a hook that the section does not name.
func TestAttachTargetText(t *testing.T) {
	_, err := verifier.Verify(&verifier.Program{
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
		Type:         progs.TypeTracing, AttachType: progs.AttachTraceFentry, GPL: true,
	}, verifier.WithFeatures(mainline(newestRelease()).set))

	if r := verdictOf(&object.Program{}, err); r.Verdict != unverified || len(r.Missing) != 1 {
		t.Errorf("verdict %+v of %v, want one missing input", r, err)
	}
}
