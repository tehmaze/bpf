package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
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
	jobs, err := ciliumJobs(dir, []string{"5.10", "6.1", "7.3"}, "defaults")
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
	if _, err := ciliumJobs(dir, []string{"7.3"}, "defaults"); err == nil {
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

func TestCiliumLoads(t *testing.T) {
	// Cilium's CI runs without -short, so enable_lrp is tried both ways.
	for prog, want := range map[string]int{"bpf_lxc": 6, "bpf_host": 5, "bpf_overlay": 1, "bpf_sock": 2, "bpf_wireguard": 1, "bpf_xdp": 2} {
		l, ok := ciliumProgram(prog + "_510_1.o")
		if !ok {
			t.Fatalf("%s: no loads", prog)
		}
		if got := len(l.loads()); got != want {
			t.Errorf("%s: %d loads, want %d", prog, got, want)
		}
	}
	l, _ := ciliumProgram("bpf_lxc_61_2.o")
	var got []string
	for _, s := range l.loads() {
		got = append(got, describe(l, s))
	}
	want := []string{
		"policy_deny_response_enabled=false,hybrid_routing_enabled=false,enable_lrp=false",
		"policy_deny_response_enabled=true,hybrid_routing_enabled=false,enable_lrp=false",
		"policy_deny_response_enabled=true,hybrid_routing_enabled=true,enable_lrp=false",
		"policy_deny_response_enabled=false,hybrid_routing_enabled=false,enable_lrp=true",
		"policy_deny_response_enabled=true,hybrid_routing_enabled=false,enable_lrp=true",
		"policy_deny_response_enabled=true,hybrid_routing_enabled=true,enable_lrp=true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lxc loads:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	h, _ := ciliumProgram("bpf_host_netnext_1.o")
	if d := describe(h, h.loads()[3]); !strings.Contains(d, "eth_header_length=0") {
		t.Errorf("host load 3: %s, want eth_header_length=0", d)
	}
	if d := describe(h, h.loads()[0]); !strings.Contains(d, "eth_header_length=14") {
		t.Errorf("host load 0: %s, want eth_header_length=14", d)
	}
	if _, ok := ciliumProgram("bpf_alignchecker.o"); ok {
		t.Error("bpf_alignchecker has loads")
	}
}

func TestCiliumCIJobs(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"bpf_lxc_510_1.o", "bpf_host_61_2.o"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jobs, err := ciliumJobs(dir, []string{"5.10", "6.1", "7.3"}, "ci")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, j := range jobs {
		if j.source != "cilium-ci" || !strings.HasPrefix(j.notes, ciliumCINotes) {
			t.Errorf("%s: source %q notes %q", j.name(), j.source, j.notes)
		}
		names = append(names, j.name())
	}
	if len(names) != 11 || names[0] != "bpf_host_61_2.o#0" || names[10] != "bpf_lxc_510_1.o#5" {
		t.Errorf("jobs %v", names)
	}
	if _, err := ciliumJobs(dir, []string{"7.3"}, "other"); err == nil {
		t.Error("an unknown -cilium-config is accepted")
	}
}

// reachProgram loads a byte of .rodata.config, branches on it and exits
// with 1 or 2: with flag set, "if r1 == 0 goto +2" is not taken.
func reachProgram(flag byte) ([]ebpf.Instruction, *object.Collection) {
	insns := []ebpf.Instruction{
		{Op: ebpf.OpLdImm64, Dst: ebpf.R1, Src: ebpf.PseudoMapValue, Imm: 0, Imm64: 4 << 32},
		{Op: ebpf.Opcode(ebpf.ClassLDX) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(ebpf.SizeB), Dst: ebpf.R1, Src: ebpf.R1},
		{Op: ebpf.Opcode(ebpf.ClassJMP) | ebpf.Opcode(ebpf.JumpEQ) | ebpf.Opcode(ebpf.SourceK), Dst: ebpf.R1, Off: 2, Imm: 0},
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 2),
		ebpf.Exit(),
	}
	c := &object.Collection{ByteOrder: binary.LittleEndian, Maps: []*object.MapSpec{
		{Name: ".rodata.config", Internal: true, ReadOnly: true, Init: []byte{0, 0, 0, 0, flag, 0, 0, 0}},
	}}
	return insns, c
}

func TestLiveInsns(t *testing.T) {
	insns, c := reachProgram(1)
	if got, want := liveInsns(insns, c), []bool{true, true, true, true, true, false, false}; !slices.Equal(got, want) {
		t.Errorf("flag set: live %v, want %v", got, want)
	}
	insns, c = reachProgram(0)
	if got, want := liveInsns(insns, c), []bool{true, true, true, false, false, true, true}; !slices.Equal(got, want) {
		t.Errorf("flag clear: live %v, want %v", got, want)
	}
	// A writable section can change at run time: both ways stay live.
	insns, c = reachProgram(1)
	c.Maps[0].ReadOnly = false
	if got := liveInsns(insns, c); slices.Contains(got, false) {
		t.Errorf("writable section: live %v, want all", got)
	}
	// A write to the register between the load and the branch hides it.
	insns, c = reachProgram(1)
	insns = slices.Insert(insns, 2, ebpf.Add64Imm(ebpf.R1, 1))
	if got := liveInsns(insns, c); slices.Contains(got, false) {
		t.Errorf("register changed: live %v, want all", got)
	}
}

// TestCiliumObjects reads the Cilium CI objects, when they are in the
// cache: every load's constants exist in every object, and the ARP
// responder's tail call is loaded only when the responder is on.
func TestCiliumObjects(t *testing.T) {
	dir := defaultCiliumDir()
	files, _ := filepath.Glob(filepath.Join(dir, "*.o"))
	if len(files) == 0 {
		t.Skipf("no Cilium CI objects in %s", dir)
	}
	for _, f := range files {
		l, ok := ciliumProgram(filepath.Base(f))
		if !ok {
			t.Errorf("%s: no loads", f)
			continue
		}
		for i, s := range l.loads() {
			c, err := object.LoadFile(f, object.WithSectionPrefixes())
			if err != nil {
				t.Fatal(err)
			}
			if err := apply(c, s); err != nil {
				t.Errorf("%s load %d: %v", filepath.Base(f), i, err)
			}
		}
	}
	f := filepath.Join(dir, "bpf_lxc_510_1.o")
	c, err := object.LoadFile(f, object.WithSectionPrefixes())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unloaded(c)["tail_handle_arp"]; !ok {
		t.Error("defaults: tail_handle_arp is loaded, but the ARP responder is off")
	}
	l, _ := ciliumProgram("bpf_lxc_510_1.o")
	if err := apply(c, l.loads()[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok := unloaded(c)["tail_handle_arp"]; ok {
		t.Error("CI load 0: tail_handle_arp is not loaded, but the ARP responder is on")
	}
}

func TestSummaryDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.tsv")
	table := header + "\n" + strings.Join([]string{
		"cilium\ta.o\tentry\tsched_cls\t6.1\tverified\t\tn\tloads",
		"cilium\ta.o\ttail_x\tsched_cls\t6.1\trefused by the verifier\tinsn 3: bad\tn\tdrops",
		"tetragon\tb.o\tp\tkprobe\t6.1\tverified\t\tn\t",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := summarize(&b, path); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"## cilium\n",
		"| 6.1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |",
		"## cilium, programs Cilium's loader drops\n",
		"| 6.1 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 |",
		"### cilium, programs Cilium's loader drops, refused by the verifier",
		"## tetragon\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "### cilium, refused") {
		t.Errorf("a dropped program's refusal is counted with the loaded ones:\n%s", out)
	}
}

func TestFinished(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.tsv.partial")
	whole := "cilium\ta.o#0\tp\tsched_cls\t6.1\tverified\t\tn\tloads\n"
	if err := os.WriteFile(path, []byte(whole+"cilium\tb.o\tq\tsched_c"), 0o644); err != nil {
		t.Fatal(err)
	}
	done, err := finished(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 || !done["cilium\ta.o#0\t6.1"] {
		t.Errorf("finished = %v, want only a.o#0 on 6.1", done)
	}
	b, _ := os.ReadFile(path)
	if string(b) != whole {
		t.Errorf("the cut line stays: %q", b)
	}
	if done, err := finished(filepath.Join(t.TempDir(), "none")); err != nil || len(done) != 0 {
		t.Errorf("no file: %v, %v", done, err)
	}
}
