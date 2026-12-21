package ebpf

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/since"
)

// readTable returns the non-empty lines of a file in testdata/kernel, split
// into n fields.
func readTable(t testing.TB, name string, n int) [][]string {
	t.Helper()
	b, err := os.ReadFile("testdata/kernel/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.SplitN(line, " ", n)
		if len(f) < n {
			t.Fatalf("%s: short line %q", name, line)
		}
		out = append(out, f)
	}
	return out
}

func mustVersion(t testing.TB, s string) bpf.KernelVersion {
	t.Helper()
	v, err := bpf.ParseKernelVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// prevMinor is the release before v: one minor version earlier.
func prevMinor(v bpf.KernelVersion) bpf.KernelVersion {
	if v.Minor > 0 {
		return bpf.KernelVersion{Major: v.Major, Minor: v.Minor - 1}
	}
	switch v.Major {
	case 5:
		return bpf.KernelVersion{Major: 4, Minor: 20}
	case 6:
		return bpf.KernelVersion{Major: 5, Minor: 19}
	}
	return bpf.KernelVersion{Major: v.Major - 1}
}

// releases lists the kernels of the tables, 4.19 to 7.3, oldest first.
var releases = func() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{Major: 4, Minor: 19}, {Major: 4, Minor: 20}}
	for m := uint16(0); m <= 19; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 5, Minor: m})
	}
	for m := uint16(0); m <= 19; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 6, Minor: m})
	}
	for m := uint16(0); m <= 3; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 7, Minor: m})
	}
	return vs
}()

// helperInfo is a helper of internal/since in the form the tests use.
type helperInfo struct {
	id    int32
	name  string
	since bpf.KernelVersion
}

// helperTable lists the helpers of internal/since.
var helperTable = func() []helperInfo {
	var t []helperInfo
	for _, h := range since.Helpers {
		t = append(t, helperInfo{int32(h.ID), h.Name, h.Since})
	}
	return t
}()

// TestFeatureTable checks that every feature has its row in internal/since,
// in order, with a description for the error messages.
func TestFeatureTable(t *testing.T) {
	if len(since.ISA) != int(numFeatures) {
		t.Fatalf("internal/since has %d ISA features, ebpf %d", len(since.ISA), numFeatures)
	}
	for i, row := range since.ISA {
		f := featureTable[i]
		if f.name != row.Name || f.since != row.Since {
			t.Errorf("feature %d: internal/since %q %v, ebpf %q %v", i, row.Name, row.Since, f.name, f.since)
		}
		if featureText[i] == "" {
			t.Errorf("feature %s has no description", row.Name)
		}
	}
}

// TestHelperIDStability checks what cannot change in a UAPI enum: IDs are
// dense and start at 1, and a later helper was never introduced before an
// earlier one. (internal/since/gen.sh additionally fails if any ID changes its name
// between two tags.)
func TestHelperIDStability(t *testing.T) {
	prev := bpf.KernelVersion{}
	names := map[string]bool{}
	for i, h := range helperTable {
		if h.id != int32(i+1) {
			t.Fatalf("helper %q has ID %d at index %d: IDs must be dense", h.name, h.id, i)
		}
		if names[h.name] {
			t.Errorf("duplicate helper name %q", h.name)
		}
		names[h.name] = true
		if !prev.IsZero() && h.since.Compare(prev) < 0 {
			t.Errorf("helper %d %q since %v is older than helper %d since %v", h.id, h.name, h.since, h.id-1, prev)
		}
		prev = h.since
		if h.since.Compare(kernelFloor) < 0 {
			t.Errorf("helper %q since %v is below the floor", h.name, h.since)
		}
	}
	// Anchors from the Linux UAPI, frozen since they were added.
	anchors := map[int32]string{
		1: "map_lookup_elem", 2: "map_update_elem", 3: "map_delete_elem", 4: "probe_read",
		5: "ktime_get_ns", 6: "trace_printk", 7: "get_prandom_u32", 8: "get_smp_processor_id",
		12: "tail_call", 14: "get_current_pid_tgid", 25: "perf_event_output", 112: "probe_read_user",
		130: "ringbuf_output", 211: "cgrp_storage_delete",
	}
	for id, name := range anchors {
		if got, ok := HelperName(id); !ok || got != name {
			t.Errorf("HelperName(%d) = %q, %v; want %q", id, got, ok, name)
		}
	}
	// The default helpers keep their documented IDs.
	for id, name := range map[int32]string{
		HelperMapLookupElem: "map_lookup_elem", HelperMapUpdateElem: "map_update_elem",
		HelperMapDeleteElem: "map_delete_elem", HelperKtimeGetNS: "ktime_get_ns",
		HelperTracePrintk: "trace_printk", HelperGetPrandomU32: "get_prandom_u32",
		HelperGetSMPProcessorID: "get_smp_processor_id", HelperTailCall: "tail_call",
		HelperGetCurrentPidTgid: "get_current_pid_tgid",
	} {
		if got, _ := HelperName(id); got != name {
			t.Errorf("HelperName(%d) = %q, want %q", id, got, name)
		}
	}
	if _, ok := HelperName(0); ok {
		t.Error("helper 0 (unspec) is not a helper")
	}
	if _, ok := HelperName(int32(len(helperTable)) + 1); ok {
		t.Error("an ID beyond the table is known")
	}
	if _, ok := HelperSince(-1); ok {
		t.Error("HelperSince(-1) is known")
	}
	if v, ok := HelperSince(HelperKtimeGetNS); !ok || v != kernelFloor {
		t.Errorf("HelperSince(ktime_get_ns) = %v, %v", v, ok)
	}
	if v, ok := HelperSince(211); !ok || v != (bpf.KernelVersion{Major: 6, Minor: 2}) {
		t.Errorf("HelperSince(211) = %v, %v", v, ok)
	}
}

type gateCase struct {
	feat  feature
	insns []Instruction
	opts  []Option

	// after is the error expected once the kernel has the feature; nil for
	// programs that are valid.
	after error
}

func gateCases() []gateCase {
	arr := WithMaps(maps.NewArray(16, 1))
	alu := func(class Class, op ALUOp, src Source, off int16, imm int32) Instruction {
		return Instruction{Op: Opcode(class) | Opcode(op) | Opcode(src), Dst: R1, Src: R2, Off: off, Imm: imm}
	}
	return []gateCase{
		{feat: featJmp32, insns: prog(movK(R0, 0), Instruction{Op: Opcode(ClassJMP32) | Opcode(JumpEQ), Dst: R0}, exit())},
		{feat: featCallLocal, insns: prog(movK(R0, 0), call(1), exit(), exit())},
		{feat: featLdimm64MapValue, insns: prog(movK(R0, 0), ldMapValue(R1, 0, 8), exit()), opts: []Option{arr}},
		{feat: featCallKfunc, insns: prog(movK(R0, 0), Instruction{Op: OpCall, Src: CallKfunc, Imm: 7}, exit()), after: bpf.ErrInvalidInstruction},
		{feat: featAtomicAdd32, insns: prog(movK(R0, 0), atomicOp(SizeW, AtomicAdd, R10, R1, -8), exit())},
		{feat: featAtomicLogic, insns: prog(movK(R0, 0), atomicOp(SizeDW, AtomicOr, R10, R1, -8), exit())},
		{feat: featAtomicFetch, insns: prog(movK(R0, 0), atomicOp(SizeW, AtomicAdd|AtomicFetch, R10, R1, -8), exit())},
		{feat: featAtomicXchg, insns: prog(movK(R0, 0), atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit())},
		{feat: featAtomicCmpxchg, insns: prog(movK(R0, 0), atomicOp(SizeDW, AtomicCmpXchg, R10, R1, -8), exit())},
		{feat: featMemsx, insns: prog(movK(R0, 0), ldxsx(SizeB, R1, R10, -1), exit())},
		{feat: featSdiv, insns: prog(movK(R0, 0), alu(ClassALU64, ALUDiv, SourceX, 1, 0), exit())},
		{feat: featMovsx, insns: prog(movK(R0, 0), alu(ClassALU64, ALUMov, SourceX, 8, 0), exit())},
		{feat: featBswap, insns: prog(movK(R0, 0), alu(ClassALU64, ALUEnd, SourceK, 0, 16), exit())},
		{feat: featGotol, insns: prog(movK(R0, 0), gotol(0), exit())},
		{feat: featLdimm64Func, insns: prog(movK(R0, 0), ldFunc(R1, 2), exit(), movK(R0, 1), exit())},
		{feat: featMayGoto, insns: prog(movK(R0, 0), MayGoto(0), exit())},
		{feat: featAddrSpaceCast, insns: prog(movK(R0, 0), AddrSpaceCast(R1, R2, 0, 1), exit())},
		{feat: featAtomicLoadStore, insns: prog(movK(R0, 0), AtomicLoadAcq64(R1, R10, -8), exit())},
		// With no jump table behind it, the register of a gotox is rejected
		// on any kernel that has the instruction.
		{feat: featGotox, insns: prog(movK(R0, 0), Gotox(R1)), after: bpf.ErrInvalidInstruction},
	}
}

// wantUnsupported checks err is an unsupported-by-kernel InstructionError at
// pc 1 that names the kernel that has the feature.
func wantUnsupported(t *testing.T, err error, since bpf.KernelVersion) {
	t.Helper()
	if !errors.Is(err, ErrUnsupportedByKernel) {
		t.Fatalf("err = %v, want ErrUnsupportedByKernel", err)
	}
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) || ie.PC != 1 {
		t.Fatalf("err = %v, want an InstructionError at PC 1", err)
	}
	if want := "requires kernel " + since.String(); !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err, want)
	}
}

func TestKernelGatesFeatures(t *testing.T) {
	cases := gateCases()
	if len(cases) != int(numFeatures) {
		t.Fatalf("%d gating cases for %d features", len(cases), numFeatures)
	}
	for _, c := range cases {
		info := featureTable[c.feat]
		t.Run(info.name, func(t *testing.T) {
			opts := func(v bpf.KernelVersion) []Option { return append(slices.Clone(c.opts), WithKernel(v)) }
			if info.since.Compare(kernelFloor) <= 0 {
				// Below the floor: nothing to reject, even for an older target.
				for _, v := range []bpf.KernelVersion{{Major: 3, Minor: 10}, kernelFloor, {}} {
					if err := Validate(c.insns, opts(v)...); err != nil {
						t.Errorf("target %v: %v", v, err)
					}
				}
				return
			}
			wantUnsupported(t, Validate(c.insns, opts(prevMinor(info.since))...), info.since)
			_, err := New(c.insns, opts(prevMinor(info.since))...)
			wantUnsupported(t, err, info.since)
			wantUnsupported(t, Validate(c.insns, opts(bpf.KernelVersion{Major: 4, Minor: 19})...), info.since)
			if err := Validate(c.insns, opts(info.since)...); !errors.Is(err, c.after) || (c.after == nil && err != nil) {
				t.Errorf("target %v: err = %v, want %v", info.since, err, c.after)
			}
			for _, v := range []bpf.KernelVersion{{Major: 7, Minor: 3}, {Major: 9, Minor: 0}, {}} {
				err := Validate(c.insns, opts(v)...)
				if errors.Is(err, ErrUnsupportedByKernel) || !errors.Is(err, c.after) || (c.after == nil && err != nil) {
					t.Errorf("target %v: err = %v, want %v", v, err, c.after)
				}
			}
		})
	}
}

// TestKernelGatesStructureFirst checks that an invalid instruction is
// reported as invalid whatever the kernel, not as unsupported.
func TestKernelGatesStructureFirst(t *testing.T) {
	bad := prog(movK(R0, 0), Instruction{Op: Opcode(ClassALU64) | Opcode(ALUMov) | Opcode(SourceK), Dst: R1, Off: 8}, exit())
	err := Validate(bad, WithKernel(bpf.KernelVersion{Major: 5, Minor: 0}))
	if !errors.Is(err, bpf.ErrInvalidInstruction) || errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("err = %v, want only ErrInvalidInstruction", err)
	}
}

func TestKernelGatesHelpers(t *testing.T) {
	for _, h := range helperTable {
		set := NewHelperSet()
		set.Register(h.id, func(*Call) (uint64, error) { return 0, nil })
		insns := prog(movK(R0, 0), callH(h.id), exit())
		opts := func(v bpf.KernelVersion) []Option { return []Option{WithHelpers(set), WithKernel(v)} }
		if h.since == kernelFloor {
			for _, v := range []bpf.KernelVersion{{Major: 4, Minor: 4}, kernelFloor} {
				if err := Validate(insns, opts(v)...); err != nil {
					t.Errorf("helper %s at %v: %v", h.name, v, err)
				}
			}
			continue
		}
		err := Validate(insns, opts(prevMinor(h.since))...)
		wantUnsupported(t, err, h.since)
		if want := "bpf_" + h.name + " "; !strings.Contains(err.Error(), want) {
			t.Errorf("helper %s: error %q does not name the helper", h.name, err)
		}
		for _, v := range []bpf.KernelVersion{h.since, {Major: 6, Minor: 12}, {}} {
			if err := Validate(insns, opts(v)...); err != nil {
				t.Errorf("helper %s at %v: %v", h.name, v, err)
			}
		}
	}
}

func TestKernelMessages(t *testing.T) {
	err := Validate(prog(movK(R0, 0), atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit()), WithKernel(mustVersion(t, "5.11")))
	const want = "ebpf: unsupported by the target kernel: atomic exchange requires kernel 5.12 (target 5.11)"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("err = %q, want it to contain %q", err, want)
	}
	set := DefaultHelpers()
	set.Register(125, func(*Call) (uint64, error) { return 0, nil })
	err = Validate(prog(movK(R0, 0), callH(125), exit()), WithHelpers(set), WithKernel(mustVersion(t, "5.5")))
	if !strings.Contains(err.Error(), "helper bpf_ktime_get_boot_ns requires kernel 5.8 (target 5.5)") {
		t.Errorf("err = %q", err)
	}
}

// TestKernelUnknownHelperUngated checks that a helper outside the table, as a
// custom one, is not restricted by the kernel.
func TestKernelUnknownHelperUngated(t *testing.T) {
	set := NewHelperSet()
	set.Register(5000, func(*Call) (uint64, error) { return 0, nil })
	if err := Validate(prog(callH(5000), exit()), WithHelpers(set), WithKernel(mustVersion(t, "4.19"))); err != nil {
		t.Error(err)
	}
}

// TestKernelZeroIsLatest runs a program that uses everything under no kernel
// and under the zero version.
func TestKernelZeroIsLatest(t *testing.T) {
	arr := maps.NewArray(16, 1)
	set := NewHelperSet()
	var all []any
	for _, h := range helperTable {
		set.Register(h.id, func(*Call) (uint64, error) { return 0, nil })
		all = append(all, callH(h.id))
	}
	all = append(all, ldMapValue(R1, 0, 8), atomicOp(SizeDW, AtomicCmpXchg, R10, R1, -8), ldxsx(SizeH, R1, R10, -2),
		Instruction{Op: Opcode(ClassJMP32) | Opcode(JumpEQ), Dst: R0}, gotol(0),
		MayGoto(0), AddrSpaceCast(R1, R2, 0, 1), AtomicLoadAcq64(R1, R10, -8), AtomicStoreRel8(R10, R1, -1))
	insns := prog(append(all, exit())...)
	for name, opts := range map[string][]Option{
		"none":   {WithMaps(arr), WithHelpers(set)},
		"zero":   {WithMaps(arr), WithHelpers(set), WithKernel(bpf.KernelVersion{})},
		"latest": {WithMaps(arr), WithHelpers(set), WithKernel(mustVersion(t, "latest"))},
		"7.3":    {WithMaps(arr), WithHelpers(set), WithKernel(mustVersion(t, "7.3"))},
	} {
		if err := Validate(insns, opts...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := New(insns, opts...); err != nil {
			t.Errorf("%s: New: %v", name, err)
		}
	}
	if err := Validate(insns, WithMaps(arr), WithHelpers(set), WithKernel(mustVersion(t, "6.5"))); !errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("6.5: %v", err)
	}
}

// TestKernelFirstErrorWins checks that the earliest offending instruction is
// reported.
func TestKernelFirstErrorWins(t *testing.T) {
	insns := prog(movK(R0, 0), gotol(0), atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit())
	var ie *bpf.InstructionError
	err := Validate(insns, WithKernel(mustVersion(t, "5.0")))
	if !errors.As(err, &ie) || ie.PC != 1 {
		t.Errorf("err = %v, want PC 1", err)
	}
}

// bccAlias maps names that bcc spells differently to ours.
var bccAlias = map[string]string{
	// bcc's docs/kernel-versions.md has a typo.
	"skc_to_mctcp_sock": "skc_to_mptcp_sock",
}

// bccDisagree documents every helper whose version differs between bcc and
// the release tags: name -> {bcc, ours}. In each case bcc lists the release
// whose development cycle the commit was written in, and the helper's name is
// absent from include/uapi/linux/bpf.h at bcc's tag and present at ours, so
// the tag is authoritative (gen.sh derives ours from the tagged headers).
var bccDisagree = map[string][2]string{
	"csum_level":                     {"5.7", "5.8"},
	"get_current_ancestor_cgroup_id": {"5.6", "5.7"},
	"jiffies64":                      {"5.5", "5.6"},
	"read_branch_records":            {"5.6", "5.7"},
	"send_signal_thread":             {"5.5", "5.6"},
	"seq_printf":                     {"5.7", "5.8"},
	"seq_write":                      {"5.7", "5.8"},
	"sk_ancestor_cgroup_id":          {"5.7", "5.8"},
	"sk_assign":                      {"5.6", "5.7"},
	"sk_cgroup_id":                   {"5.7", "5.8"},
	"tcp_gen_syncookie":              {"5.3", "5.4"},
	"tcp_send_ack":                   {"5.5", "5.6"},
	"xdp_output":                     {"5.6", "5.7"},
}

// TestHelperSinceAgainstBCC compares the helper versions with bcc's
// docs/kernel-versions.md (golden derived by gen.sh). Versions older than
// the 4.19 floor are clamped to it.
func TestHelperSinceAgainstBCC(t *testing.T) {
	ours := map[string]bpf.KernelVersion{}
	for _, h := range helperTable {
		ours[h.name] = h.since
	}
	var agree, disagree, onlyBCC int
	seen := map[string]bool{}
	for _, r := range readTable(t, "bcc_helpers.txt", 2) {
		name, ver := r[0], mustVersion(t, r[1])
		if a, ok := bccAlias[name]; ok {
			name = a
		}
		want, ok := ours[name]
		if !ok {
			onlyBCC++
			t.Errorf("bcc knows helper %q, we do not", name)
			continue
		}
		seen[name] = true
		if ver.Compare(kernelFloor) < 0 {
			ver = kernelFloor
		}
		if ver == want {
			agree++
			if _, ok := bccDisagree[name]; ok {
				t.Errorf("%s agrees now; remove it from bccDisagree", name)
			}
			continue
		}
		disagree++
		d, ok := bccDisagree[name]
		if !ok {
			t.Errorf("helper %s: bcc says %v, tags say %v, undocumented", name, ver, want)
		} else if d != [2]string{ver.String(), want.String()} {
			t.Errorf("helper %s: bcc %v, ours %v, documented %v", name, ver, want, d)
		}
	}
	onlyOurs := 0
	for name := range ours {
		if !seen[name] {
			onlyOurs++
			t.Errorf("we know helper %q, bcc does not", name)
		}
	}
	t.Logf("bcc cross-check: %d agree, %d disagree (documented), %d only ours, %d only bcc", agree, disagree, onlyOurs, onlyBCC)
	if agree+disagree != len(helperTable) {
		t.Errorf("compared %d helpers, have %d", agree+disagree, len(helperTable))
	}
}

// TestFeaturesAgainstBCC checks the instruction set features that bcc dates
// as well (kernel-versions.md "Main features") against the tags.
func TestFeaturesAgainstBCC(t *testing.T) {
	// From docs/kernel-versions.md: bpf-to-bpf calls 4.16, JMP32 5.1 (bcc
	// does not list it), atomics 5.12, kfuncs 5.13, map value loads 5.2.
	// These are checked against the tag-derived table.
	want := map[feature]string{featCallLocal: "4.19", featJmp32: "5.1", featLdimm64MapValue: "5.2",
		featAtomicFetch: "5.12", featAtomicXchg: "5.12", featAtomicCmpxchg: "5.12", featAtomicLogic: "5.12",
		featCallKfunc: "5.13", featAtomicAdd32: "4.19", featMemsx: "6.6", featSdiv: "6.6", featMovsx: "6.6",
		featBswap: "6.6", featGotol: "6.6", featLdimm64Func: "5.13", featMayGoto: "6.9", featAddrSpaceCast: "6.9",
		featAtomicLoadStore: "6.15", featGotox: "6.19"}
	for f, v := range want {
		if got := featureTable[f].since.String(); got != v {
			t.Errorf("%s since %s, want %s", featureTable[f].name, got, v)
		}
	}
}

// fuzzKernelMonotonic checks that a newer kernel never rejects what an older
// one accepts, and that a kernel only ever adds unsupported-by-kernel
// rejections to those of the same program without a kernel.
func fuzzKernelMonotonic(t *testing.T, insns []Instruction, opts []Option, kv uint16) {
	t.Helper()
	set := NewHelperSet()
	for _, h := range helperTable {
		set.Register(h.id, func(*Call) (uint64, error) { return 0, nil })
	}
	insns = slices.Clone(insns)
	for i := range insns {
		if insns[i].Op == OpCall && insns[i].Src == CallHelper {
			insns[i].Imm &= 0xff // make the helper IDs reachable
		}
	}
	opts = append(slices.Clone(opts), WithHelpers(set))
	vs := append(slices.Clone(releases), bpf.KernelVersion{})
	i, j := int(kv)%len(vs), int(kv)/len(vs)%len(vs)
	if i > j {
		i, j = j, i
	}
	older, newer := Validate(insns, append(slices.Clone(opts), WithKernel(vs[i]))...), Validate(insns, append(slices.Clone(opts), WithKernel(vs[j]))...)
	none := Validate(insns, opts...)
	if older == nil && newer != nil {
		t.Fatalf("kernel %v accepts, newer %v rejects: %v", vs[i], vs[j], newer)
	}
	if none != nil && older == nil {
		t.Fatalf("no kernel rejects (%v), kernel %v accepts", none, vs[i])
	}
	if none == nil && older != nil && !errors.Is(older, ErrUnsupportedByKernel) {
		t.Fatalf("no kernel accepts, kernel %v rejects for another reason: %v", vs[i], older)
	}
	if errors.Is(newer, ErrUnsupportedByKernel) && older == nil {
		t.Fatalf("newer kernel %v rejects, older %v accepts", vs[j], vs[i])
	}
}
