package main

import (
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

func encodeProgram(t *testing.T, insns ...ebpf.Instruction) []byte {
	t.Helper()

	code, err := ebpf.Encode(insns, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

// TestAttach judges a program whose section names a placeholder.
func TestAttach(t *testing.T) {
	file := writeKernelBTF(t, "6.1")
	object := string(buildObject("fentry/placeholder", encodeProgram(t, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())))

	for _, tt := range []struct {
		name     string
		args     []string
		want     verdict
		attachTo string
	}{
		{"section", nil, unverified, "placeholder"},
		{"function", []string{"-attach", "prog=do_test"}, accepted, "do_test"},
		{"no such function", []string{"-attach", "prog=other"}, unverified, "other"},
	} {
		args := append(tt.args, "-kernel", "6.1", "-btf", file, "-format", "json", "-")
		_, stdout, stderr := exec(t, object, args...)

		var r jsonReport
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatalf("%s: %v\n%s", tt.name, err, stderr)
		}

		p := r.Programs[0]
		if p.Results[0].Verdict != tt.want || p.AttachTo != tt.attachTo {
			t.Errorf("%s: %+v attached to %q, want %s for %q", tt.name, p.Results[0], p.AttachTo, tt.want, tt.attachTo)
		}
	}
}

// TestProbeRead judges a program that calls all four helpers that loaders
// replace on a kernel without bpf_probe_read_kernel.
func TestProbeRead(t *testing.T) {
	var insns []ebpf.Instruction

	for _, id := range []int32{113, 112, 115, 114, 113} {
		insns = append(insns,
			ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -8),
			ebpf.Mov64Imm(ebpf.R2, 8), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.CallImm(id))
	}

	object := string(buildObject("kprobe/f", encodeProgram(t, append(insns, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())...)))
	_, stdout, _ := exec(t, object, "-kernel", "5.4,5.5", "-format", "json", "-")

	var r jsonReport
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}

	old, recent := r.Programs[0].Results[0], r.Programs[0].Results[1]
	want := []rewrite{
		{"bpf_probe_read_kernel", "bpf_probe_read"},
		{"bpf_probe_read_user", "bpf_probe_read"},
		{"bpf_probe_read_kernel_str", "bpf_probe_read_str"},
		{"bpf_probe_read_user_str", "bpf_probe_read_str"},
	}

	if old.Verdict != accepted || !slices.Equal(old.Rewrites, want) {
		t.Errorf("5.4: %+v, want accepted with %v", old, want)
	}

	if recent.Verdict != accepted || recent.Rewrites != nil {
		t.Errorf("5.5: %+v, want accepted as it is", recent)
	}

	// The text names the change although the program is accepted.
	_, stdout, _ = exec(t, object, "-kernel", "5.4,5.5", "-")
	if !strings.Contains(stdout, "prog: accepted on 5.4\n  with bpf_probe_read in place of bpf_probe_read_kernel") || strings.Contains(stdout, "accepted on 5.4, 5.5") {
		t.Errorf("text:\n%s", stdout)
	}
}
