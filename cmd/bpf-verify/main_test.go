package main

import (
	"bytes"
	"encoding/json"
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
	config := objectDir + "config.bpfel.o"
	types := objectDir + "progtypes.bpfel.o"

	for _, tt := range []struct {
		name string
		args []string
		want int

		// stdout and stderr are parts of the output; an empty stdout means
		// that there is none.
		stdout, stderr string
	}{
		{"accepted", []string{xdp}, exitOK, "accepted", ""},
		{"accepted on several", []string{"-kernel", "4.19,rhel-9.4", xdp}, exitOK, "rhel-9.4", ""},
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
		{"unknown format", []string{"-format", "xml", xdp}, exitUsage, "", `unknown format "xml"`},
		{"unknown program", []string{"-prog", "nope", xdp}, exitUsage, "", `no program "nope" (it has xdp_parse)`},
		{"unknown profile", []string{"-kernel", "5.10,rhel-3", xdp}, exitUsage, "", `unknown kernel "rhel-3"`},
		{"empty kernel", []string{"-kernel", "5.10,", xdp}, exitUsage, "", "empty kernel name"},
		{"old release", []string{"-kernel", "4.18", xdp}, exitUsage, "", `unknown release "4.18"`},
		{"future release", []string{"-kernel", "99.0", xdp}, exitUsage, "", `unknown release "99.0"`},
		{"release zero", []string{"-kernel", "0.0", xdp}, exitUsage, "", `invalid kernel version "0.0"`},
		{"release that never was", []string{"-kernel", "5.20", xdp}, exitUsage, "", "the last 5.x release is 5.19"},
		{"set", []string{"-set", "cfg_port=0x1f90", "-set", "cfg_enable=false", "-set", "cfg_mac=hex:010203040506", config}, exitOK, "accepted", ""},
		{"set without value", []string{"-set", "cfg_port", config}, exitUsage, "", `"cfg_port": want NAME=VALUE`},
		{"set unknown", []string{"-set", "nope=1", config}, exitUsage, "", `unknown variable: "nope"`},
		{"set too large", []string{"-set", "cfg_port=65536", config}, exitUsage, "", "65536 does not fit in 16 bits"},
		{"set a structure", []string{"-set", "cfg_mac=1", config}, exitUsage, "", "the variable has 6 bytes"},
		{"attach without target", []string{"-attach", "fentry_prog", types}, exitUsage, "", `"fentry_prog": want PROGRAM=TARGET`},
		{"attach unknown program", []string{"-attach", "nope=f", xdp}, exitUsage, "", `no program "nope" (the object has xdp_parse)`},
		{"attach XDP", []string{"-attach", "xdp_parse=f", xdp}, exitUsage, "", "no part in the verdict on a program of type xdp"},
		{"attach twice", []string{"-attach", "fentry_prog=a", "-attach", "fentry_prog=b", types}, exitUsage, "", "fentry_prog: a second target"},
		{"log on several kernels", []string{"-log", "-kernel", "6.1,7.3", xdp}, exitUsage, "", "-log: choose one kernel"},
		{"log of several programs", []string{"-log", objectDir + "progtypes.bpfel.o"}, exitUsage, "", "-log: choose one kernel"},
		{"BTF without a kernel name", []string{"-kernel", "6.1,7.3", "-btf", "vmlinux", xdp}, exitUsage, "", "as in 6.1=vmlinux"},
		{"BTF of another kernel", []string{"-kernel", "6.1,7.3", "-btf", "5.10=vmlinux", xdp}, exitUsage, "", "5.10 is not one of the kernels"},
		{"BTF of an unknown kernel", []string{"-btf", "rhel-3=vmlinux", xdp}, exitUsage, "", `unknown kernel "rhel-3"`},
		{"missing BTF", []string{"-btf", "vmlinux", xdp}, exitUsage, "", "-btf: open vmlinux: "},
		{"not BTF", []string{"-btf", "main.go", xdp}, exitUsage, "", "-btf: main.go: "},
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
	code, stdout, stderr := exec(t, "", "-kernel", "5.4,6.1,7.3", objectDir+"maps.bpfel.o")

	const want = `kernel Linux 5.4
kernel Linux 6.1
kernel Linux 7.3

PROGRAM     5.4       6.1       7.3
tail_a      accepted  accepted  accepted
tail_b      accepted  accepted  accepted
maps_entry  refused   refused   accepted
maps_inner  accepted  accepted  accepted

maps_entry: refused on 5.4
  map events: the kernel has no map type ringbuf

maps_entry: refused on 6.1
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

func TestParseTargets(t *testing.T) {
	targets, err := parseTargets("6.1, rhel-9,5.10.270,rhel-9.8,5.10")
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, tt := range targets {
		names = append(names, tt.Name+"="+tt.Rules.String())
	}

	if want := []string{"6.1=6.1", "rhel-9.8=5.14", "5.10=5.10"}; !slices.Equal(names, want) {
		t.Errorf("targets %q, want %q", names, want)
	}
}

func TestJSON(t *testing.T) {
	data, err := os.ReadFile(objectDir + "maps.bpfel.o")
	if err != nil {
		t.Fatal(err)
	}

	code, stdout, _ := exec(t, string(data), "-format", "json", "-prog", "maps_entry", "-kernel", "rhel-9.4,5.4,7.3", "-")
	if code != exitRefused {
		t.Errorf("exit %d", code)
	}

	const want = `{
  "object": "-",
  "kernels": [
    {
      "name": "rhel-9.4",
      "release": "RELEASE",
      "rules": "5.14"
    },
    {
      "name": "5.4",
      "rules": "5.4"
    },
    {
      "name": "7.3",
      "rules": "7.3"
    }
  ],
  "programs": [
    {
      "name": "maps_entry",
      "section": "xdp",
      "type": "xdp",
      "results": [
        {
          "kernel": "rhel-9.4",
          "verdict": "refused",
          "reason": "program of this type cannot use helper get_current_pid_tgid#14",
          "insn": 58,
          "line": {
            "file": "./src/maps.c",
            "line": 135,
            "column": 19
          }
        },
        {
          "kernel": "5.4",
          "verdict": "refused",
          "reason": "map events: the kernel has no map type ringbuf"
        },
        {
          "kernel": "7.3",
          "verdict": "accepted"
        }
      ]
    }
  ]
}
`

	set, err := kernel.Profile("rhel-9.4")
	if err != nil {
		t.Fatal(err)
	}

	if want := strings.Replace(want, "RELEASE", set.Release(), 1); stdout != want {
		t.Errorf("got %s", stdout)
	}
}

// TestInsnZero checks that a refusal of the first instruction keeps its
// number in both formats.
func TestInsnZero(t *testing.T) {
	args := []string{"-kernel", "4.19", "-prog", "globals_xdp", objectDir + "globals.bpfel.o"}

	if _, stdout, _ := exec(t, "", args...); !strings.Contains(stdout, "insn 0: ") {
		t.Errorf("no insn 0 in:\n%s", stdout)
	}

	_, stdout, _ := exec(t, "", append([]string{"-format", "json"}, args...)...)

	var r jsonReport
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}

	if insn := r.Programs[0].Results[0].Insn; insn == nil || *insn != 0 {
		t.Errorf("insn %v, want 0", insn)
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

	res := judge(c, &p, mainline(newestRelease()), nil)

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

			for _, p := range judgeJSON(t, data, []string{"7.3"}).Programs {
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

		if r := judge(c, c.Programs[0], target, nil); r.Verdict != accepted {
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
