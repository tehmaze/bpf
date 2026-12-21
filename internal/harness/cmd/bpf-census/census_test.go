package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

func TestTetragonPick(t *testing.T) {
	all := map[string]bool{"": true, "_v53": true, "_v511": true, "_v61": true, "_v310": true}
	noV53 := map[string]bool{"": true, "_v511": true, "_v61": true}
	onlyNew := map[string]bool{"_v511": true, "_v61": true}
	for _, tc := range []struct {
		family string
		have   map[string]bool
		kernel string
		want   string
		ok     bool
	}{
		{"bpf_generic_kprobe", all, "4.19", "", true},
		{"bpf_generic_kprobe", all, "5.4", "_v53", true},
		{"bpf_generic_kprobe", all, "5.10", "_v53", true},
		{"bpf_generic_kprobe", all, "5.15", "_v511", true},
		{"bpf_generic_kprobe", all, "6.1", "_v61", true},
		{"bpf_generic_kprobe", all, "7.3", "_v61", true},
		{"bpf_cgroup_mkdir", noV53, "5.10", "", true},
		{"bpf_multi_uprobe", onlyNew, "6.1", "", false},
		{"bpf_multi_uprobe", onlyNew, "6.6", "_v61", true},
		{"bpf_multi_kprobe", all, "5.15", "", false},
		{"bpf_multi_kprobe", all, "6.1", "_v61", true},
		{"bpf_generic_lsm_core", noV53, "5.4", "", false},
		{"bpf_generic_lsm_core", noV53, "5.10", "", true},
		{"bpf_generic_lsm_ima_file", onlyNew, "5.10", "", false},
		{"bpf_generic_fentry", all, "5.4", "", false},
		{"bpf_generic_fentry", all, "5.10", "_v53", true},
	} {
		k, err := parseSeries(tc.kernel)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := tetragonPick(tc.family, tc.have, k)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s on %s: %q %v, want %q %v", tc.family, tc.kernel, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCiliumJobs(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"bpf_lxc_510_1.o", "bpf_lxc_61_2.o", "bpf_host_netnext_3.o"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jobs, err := ciliumJobs(dir, []string{"5.10", "6.1", "7.3"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, j := range jobs {
		got[filepath.Base(j.object)] = j.kernel
	}
	want := map[string]string{"bpf_lxc_510_1.o": "5.10", "bpf_lxc_61_2.o": "6.1", "bpf_host_netnext_3.o": "7.3"}
	for f, k := range want {
		if got[f] != k {
			t.Errorf("%s on %q, want %s", f, got[f], k)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bpf_odd.o"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ciliumJobs(dir, []string{"7.3"}); err == nil {
		t.Error("an object without a kernel suffix is accepted")
	}
}

func TestReason(t *testing.T) {
	for _, tc := range []struct{ msg, prog, want string }{
		{"ebpf: program not verified: verifier: not implemented: helper fib_lookup#69 has no prototype", "p",
			"helper fib_lookup#N has no prototype"},
		{"insn 212: math between map_value pointer and register with unbounded min value is not allowed", "p",
			"insn N: math between map_value pointer and register with unbounded min value is not allowed"},
		{"program: object: CO-RE relocation: 2 record(s) in event_exit_x, the first", "event_exit_x",
			"program: object: CO-RE relocation: N record(s) in PROG, the first"},
	} {
		if got := reason(tc.msg, tc.prog); got != tc.want {
			t.Errorf("reason(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestSummarize(t *testing.T) {
	table := header + "\n" + strings.Join([]string{
		"cilium\ta.o\tp1\tsched_cls\t6.1\tverified\t\tn",
		"cilium\ta.o\tp2\tsched_cls\t6.1\trefused by the verifier\tinsn 3: R1 invalid mem access 'scalar'\tn",
		"cilium\tb.o\tp3\tsched_cls\t6.1\trefused by the verifier\tinsn 9: R4 invalid mem access 'scalar'\tn",
		"tetragon\tc.o\tq\tkprobe\t5.10\ttimeout\tno verdict in 1m0s\tn",
	}, "\n") + "\n"
	path := filepath.Join(t.TempDir(), "census.tsv")
	if err := os.WriteFile(path, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if err := summarize(&sb, path); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{
		"| 6.1 | 3 | 1 | 2 | 0 | 0 | 0 | 0 | 0 |",
		"| 2 | insn N: Rn invalid mem access 'scalar' | a.o p2 on 6.1",
		"| 5.10 | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
}

func TestFixupProbeRead(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.CallImm(helperProbeReadKernel),
		ebpf.CallImm(helperProbeReadUserStr),
		ebpf.CallImm(1),
		ebpf.Mov64Imm(ebpf.R0, helperProbeReadKernel),
		ebpf.Exit(),
	}
	if !fixupProbeRead(insns) {
		t.Fatal("nothing changed")
	}
	got := []int32{insns[0].Imm, insns[1].Imm, insns[2].Imm, insns[3].Imm}
	if want := []int32{helperProbeRead, helperProbeReadStr, 1, helperProbeReadKernel}; !slices.Equal(got, want) {
		t.Errorf("immediates %v, want %v", got, want)
	}
	if fixupProbeRead(insns) {
		t.Error("a second pass changed something")
	}
}

func TestRecorderSkipsSlots(t *testing.T) {
	own := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	other := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()}
	r := &recorder{own: own}
	if _, err := r.Verify(other, ebpf.VerifyInput{}); !errors.Is(err, ebpf.ErrNotVerified) || r.asked {
		t.Errorf("slot: err %v, asked %v; want unverified and not asked", err, r.asked)
	}
	// An unspec program is beyond the checker; what matters is that it was asked.
	if _, err := r.Verify(own, ebpf.VerifyInput{}); errors.Is(err, errSlot) || !r.asked {
		t.Errorf("own program: err %v, asked %v; want the checker asked", err, r.asked)
	}
}

func TestSleepableGate(t *testing.T) {
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	for _, tc := range []struct {
		object, prog string
		k            bpf.KernelVersion
		skip         bool
	}{
		{"bpf_generic_uprobe_v61.o", "generic_sleepable_offload", v(6, 12), true},
		{"bpf_generic_uprobe_v61.o", "generic_sleepable_offload", v(6, 18), false},
		{"bpf_generic_usdt_v61.o", "generic_sleepable_offload", v(6, 1), false},
		{"bpf_generic_usdt_v511.o", "generic_sleepable_offload", v(5, 15), true},
		{"bpf_generic_uprobe_v61.o", "generic_sleepable_preload", v(7, 3), true}, // no target BTF given
		{"bpf_generic_uprobe_v61.o", "generic_kprobe_event", v(4, 19), false},
	} {
		if got := sleepableGate(tc.object, tc.prog, tc.k, nil) != ""; got != tc.skip {
			t.Errorf("%s %s on %v: skipped %v, want %v", tc.object, tc.prog, tc.k, got, tc.skip)
		}
	}
}
