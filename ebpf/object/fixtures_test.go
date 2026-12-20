package object

import (
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const objectDir = "../testdata/object"

func loadObject(t testing.TB, name, endian string) *Collection {
	t.Helper()
	c, err := LoadFile(objectDir + "/" + name + "." + endian + ".o")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func eachObjectEndian(t *testing.T, fn func(t *testing.T, endian string)) {
	t.Helper()
	for _, e := range endians {
		t.Run(e, func(t *testing.T) { fn(t, e) })
	}
}

// TestProgTypes checks the type, attach type and attach point of every
// section of progtypes.c. Each program returns its position in the file.
func TestProgTypes(t *testing.T) {
	type want struct {
		name      string
		section   string
		typ       progs.Type
		attach    progs.AttachType
		attachTo  string
		sleepable bool
	}
	table := []want{
		{"socket_prog", "socket", progs.TypeSocketFilter, 0, "", false},
		{"xdp_prog", "xdp", progs.TypeXDP, progs.AttachXDP, "", false},
		{"xdp_frags_prog", "xdp.frags", progs.TypeXDP, progs.AttachXDP, "", false},
		{"tc_prog", "tc", progs.TypeSchedCLS, 0, "", false},
		{"classifier_prog", "classifier", progs.TypeSchedCLS, 0, "", false},
		{"kprobe_prog", "kprobe/do_sys_openat2", progs.TypeKprobe, 0, "do_sys_openat2", false},
		{"kretprobe_prog", "kretprobe/do_sys_openat2", progs.TypeKprobe, 0, "do_sys_openat2", false},
		{"ksyscall_prog", "ksyscall/execve", progs.TypeKprobe, 0, "execve", false},
		{"tracepoint_prog", "tracepoint/syscalls/sys_enter_openat", progs.TypeTracepoint, 0, "syscalls/sys_enter_openat", false},
		{"tp_prog", "tp/sched/sched_switch", progs.TypeTracepoint, 0, "sched/sched_switch", false},
		{"raw_tracepoint_prog", "raw_tracepoint/sys_enter", progs.TypeRawTracepoint, 0, "sys_enter", false},
		{"tp_btf_prog", "tp_btf/sched_switch", progs.TypeTracing, progs.AttachTraceRawTP, "sched_switch", false},
		{"fentry_prog", "fentry/do_unlinkat", progs.TypeTracing, progs.AttachTraceFentry, "do_unlinkat", false},
		{"fexit_prog", "fexit/do_unlinkat", progs.TypeTracing, progs.AttachTraceFexit, "do_unlinkat", false},
		{"lsm_prog", "lsm/file_open", progs.TypeLSM, progs.AttachLSMMAC, "file_open", false},
		{"lsm_sleepable_prog", "lsm.s/bprm_check_security", progs.TypeLSM, progs.AttachLSMMAC, "bprm_check_security", true},
		{"cgroup_skb_prog", "cgroup_skb/ingress", progs.TypeCgroupSKB, progs.AttachCgroupInetIngress, "", false},
		{"cgroup_sock_addr_prog", "cgroup/connect4", progs.TypeCgroupSockAddr, progs.AttachCgroupInet4Connect, "", false},
		{"sk_skb_prog", "sk_skb/stream_verdict", progs.TypeSKSKB, progs.AttachSKSKBStreamVerdict, "", false},
		{"sk_msg_prog", "sk_msg", progs.TypeSKMsg, progs.AttachSKMsgVerdict, "", false},
		{"sockops_prog", "sockops", progs.TypeSockOps, progs.AttachCgroupSockOps, "", false},
		{"perf_event_prog", "perf_event", progs.TypePerfEvent, 0, "", false},
		{"uprobe_prog", "uprobe//bin/sh:main", progs.TypeKprobe, 0, "/bin/sh:main", false},
		{"iter_task_prog", "iter/task", progs.TypeTracing, progs.AttachTraceIter, "task", false},
		{"syscall_prog", "syscall", progs.TypeSyscall, 0, "", true},
		{"unknown_section_prog", "mystery/thing", progs.TypeUnspec, 0, "", false},
	}
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "progtypes", endian)
		if len(c.Programs) != len(table) {
			t.Fatalf("%d programs, want %d", len(c.Programs), len(table))
		}
		for i, w := range table {
			p := c.Programs[i]
			got := want{p.Name, p.Section, p.Type, p.AttachType, p.AttachTo, p.Sleepable}
			if got != w {
				t.Errorf("program %d: %+v, want %+v", i, got, w)
			}
			if w.typ == progs.TypeUnspec {
				if !errors.Is(p.Err, ErrUnknownSection) {
					t.Errorf("%s: err %v, want ErrUnknownSection", p.Name, p.Err)
				}
			} else if p.Err != nil {
				t.Errorf("%s: %v", p.Name, p.Err)
			}
			// Even the unknown section is linked.
			if len(p.Instructions) != 2 {
				t.Errorf("%s: %d instructions", p.Name, len(p.Instructions))
				continue
			}
			vm, err := c.NewVM(p.Name)
			if err != nil {
				t.Errorf("%s: %v", p.Name, err)
				continue
			}
			if got, err := vm.Run(make([]byte, 64)); err != nil || got != uint64(i+1) {
				t.Errorf("%s returned %d, %v; want %d", p.Name, got, err, i+1)
			}
		}
	})
}

// TestObjectMaps checks the map definitions of maps.c against the source.
func TestObjectMaps(t *testing.T) {
	want := map[string]MapSpec{
		"legacy_hash":   {Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 16},
		"counters":      {Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		"flows":         {Type: maps.TypeHash, KeySize: 8, ValueSize: 16, MaxEntries: 64},
		"percpu_counts": {Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		"recent":        {Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 32},
		"events":        {Type: maps.TypeRingBuf, MaxEntries: 4096},
		"jumps":         {Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		"inner_map1":    {Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		"inner_map2":    {Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		"outer_maps":    {Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 3},
	}
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "maps", endian)
		if c.Maps[0].Name != "legacy_hash" {
			t.Errorf("first map is %q: legacy maps come first", c.Maps[0].Name)
		}
		seen := 0
		for _, m := range c.Maps {
			w, ok := want[m.Name]
			if !ok {
				if !m.Internal { // .rodata.cst16: a merged constant section
					t.Errorf("unexpected map %q", m.Name)
				}
				continue
			}
			seen++
			if m.Err != nil || m.Type != w.Type || m.KeySize != w.KeySize || m.ValueSize != w.ValueSize || m.MaxEntries != w.MaxEntries || m.Flags != 0 {
				t.Errorf("%s: %+v, want %+v", m.Name, m, w)
			}
		}
		if seen != len(want) {
			t.Errorf("%d of %d maps found", seen, len(want))
		}
		typed := func(name string) *MapSpec { return c.Map(name) }
		if m := typed("flows"); m.Key == 0 || m.Value == 0 || c.BTF.Type(m.Key).Name != "flow_key" || c.BTF.Type(m.Value).Name != "flow_val" {
			t.Errorf("flows: BTF key %d value %d", m.Key, m.Value)
		}
		jumps := c.Map("jumps")
		if !slices.Equal(jumps.Slots, []MapSlot{{Index: 0, Map: -1, Program: "tail_a"}, {Index: 1, Map: -1, Program: "tail_b"}}) {
			t.Errorf("jumps slots %+v", jumps.Slots)
		}
		outer := c.Map("outer_maps")
		if outer.Inner == nil || outer.Inner.Type != maps.TypeArray || outer.Inner.ValueSize != 4 || outer.Inner.MaxEntries != 1 {
			t.Errorf("outer_maps inner %+v", outer.Inner)
		}
		idx := func(name string) int {
			return slices.IndexFunc(c.Maps, func(m *MapSpec) bool { return m.Name == name })
		}
		if !slices.Equal(outer.Slots, []MapSlot{{Index: 0, Map: idx("inner_map1")}, {Index: 1, Map: idx("inner_map2")}}) {
			t.Errorf("outer_maps slots %+v", outer.Slots)
		}

		// The entry program uses the maps by their index.
		p := c.Program("maps_entry")
		if p == nil || p.Err != nil {
			t.Fatalf("maps_entry: %+v", p)
		}
		var used []string
		for _, mi := range p.Maps {
			used = append(used, c.Maps[mi].Name)
		}
		slices.Sort(used)
		if w := []string{"counters", "events", "flows", "jumps", "legacy_hash", "percpu_counts", "recent"}; !slices.Equal(used, w) {
			t.Errorf("maps_entry uses %v, want %v", used, w)
		}

		// Every map is created, the map of maps with its two inner maps in
		// the slots.
		ms, err := c.NewMaps()
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range c.Maps {
			if ms[i] == nil {
				t.Errorf("%s: not created", m.Name)
			}
		}
		mm, ok := ms[idx("outer_maps")].(*maps.MapOfMaps)
		if !ok {
			t.Fatalf("outer_maps = %T", ms[idx("outer_maps")])
		}
		for i, name := range []string{"inner_map1", "inner_map2"} {
			if got := mm.Get([]byte{byte(i), 0, 0, 0}); got != ms[idx(name)] {
				t.Errorf("outer_maps[%d] = %v, want %s", i, got, name)
			}
		}
		if got := mm.Get([]byte{2, 0, 0, 0}); got != nil {
			t.Errorf("outer_maps[2] = %v, want empty", got)
		}
		pa := ms[idx("jumps")].(*maps.ProgArray)
		for i, name := range []string{"tail_a", "tail_b"} {
			vm, ok := pa.Get(uint32(i)).(*ebpf.VM)
			if !ok {
				t.Fatalf("jumps[%d] = %T", i, pa.Get(uint32(i)))
			}
			if got, err := vm.Run(make([]byte, 64)); err != nil || got != uint64(i+1) {
				t.Errorf("%s via the program array: %d, %v", name, got, err)
			}
		}
		if _, err := c.NewVM("maps_entry"); err != nil {
			t.Errorf("NewVM(maps_entry): %v", err)
		}

		// maps_inner finds inner_map2 through the outer map and returns its
		// first entry: empty slot 1 gives 0, a value the host stored gives it.
		vm, err := c.NewVM("maps_inner")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := vm.Run(make([]byte, 64)); err != nil || got != 0 {
			t.Errorf("maps_inner = %d, %v; want 0", got, err)
		}
		if err := ms[idx("inner_map2")].Update(make([]byte, 4), []byte{42, 0, 0, 0}, maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		vm, err = c.NewVM("maps_inner", ebpf.WithMaps(ms...))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := vm.Run(make([]byte, 64)); err != nil || got != 42 {
			t.Errorf("maps_inner over the host's maps = %d, %v; want 42", got, err)
		}
	})
}

// TestGlobalsRun runs globals.c end to end. With global_counter = 7,
// ro_table = {42, 5, 11, 17}, custom_value = 99 and the string "globals", the
// first program computes by hand:
//
//	acc = 7; acc += ro_table[7 & 3] (17)    -> 24
//	acc += custom_value (99)                -> 123
//	acc += static_scale(123) (369)          -> 492
//	acc = global_add(492, 3)                -> 495
//	ro_msg[495 & 7] is the NUL, not 'g'
//	bpf_loop(8, sum_cb): acc += 0+1+...+7   -> 523
//	bss_total += 523; global_counter = 523; return 523 & 3 = 3
//
// and the second returns (global_counter + 1) & 1, which is 0 for 7 + 1
// and 0 for 523 + 1.
func TestGlobalsRun(t *testing.T) {
	// The data of a big-endian object is big endian and the guest is
	// little endian: run the little-endian build only.
	c := loadObject(t, "globals", "bpfel")
	wantMaps := map[string][]byte{
		".data":        {7, 0, 0, 0},
		".rodata":      append([]byte{42, 0, 0, 0, 5, 0, 0, 0, 11, 0, 0, 0, 17, 0, 0, 0}, "globals\x00"...),
		".data.custom": {99, 0, 0, 0},
		".bss":         make([]byte, 8),
	}
	if len(c.Maps) != len(wantMaps) {
		t.Fatalf("%d maps, want %d", len(c.Maps), len(wantMaps))
	}
	for name, w := range wantMaps {
		m := c.Map(name)
		if m == nil || !m.Internal || !slices.Equal(m.Init, w) || m.ReadOnly != (name == ".rodata") {
			t.Errorf("%s: %+v, want init %x", name, m, w)
		}
	}
	ms, err := c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	vm := func(name string) *ebpf.VM {
		t.Helper()
		p := c.Program(name)
		if p == nil || p.Err != nil {
			t.Fatalf("%s: %+v", name, p)
		}
		v, err := ebpf.New(p.Instructions, ebpf.WithMaps(ms...))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	value := func(name string) []byte {
		for i, m := range c.Maps {
			if m.Name == name {
				return ms[i].Lookup(make([]byte, 4))
			}
		}
		t.Fatalf("no map %s", name)
		return nil
	}
	if got, err := vm("globals_xdp_second").Run(make([]byte, 64)); err != nil || got != 0 {
		t.Errorf("second before the first: %d, %v", got, err)
	}
	if got, err := vm("globals_xdp").Run(make([]byte, 64)); err != nil || got != 3 {
		t.Errorf("globals_xdp returned %d, %v; want 3", got, err)
	}
	if got := binary.LittleEndian.Uint32(value(".data")); got != 523 {
		t.Errorf("global_counter = %d, want 523", got)
	}
	if got := binary.LittleEndian.Uint64(value(".bss")); got != 523 {
		t.Errorf("bss_total = %d, want 523", got)
	}
	if got, err := vm("globals_xdp_second").Run(make([]byte, 64)); err != nil || got != 0 {
		t.Errorf("second after the first: %d, %v", got, err)
	}
	// The same through NewVM, which makes fresh maps.
	nv, err := c.NewVM("globals_xdp")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nv.Run(make([]byte, 64)); err != nil || got != 3 {
		t.Errorf("NewVM: %d, %v; want 3", got, err)
	}
	// Both builds link the same subprograms.
	for _, endian := range endians {
		p := loadObject(t, "globals", endian).Program("globals_xdp")
		if !slices.Equal(p.Subprograms, []string{"static_scale", "global_add", "sum_cb"}) {
			t.Errorf("%s: subprograms %v", endian, p.Subprograms)
		}
	}
}

// TestCOREObject checks that every program of core.c carries ErrCORE and the
// relocations of the kinds its source uses.
func TestCOREObject(t *testing.T) {
	want := map[string][]btf.COREKind{
		"core_task_fields": {btf.COREFieldByteOffset, btf.COREFieldByteSize, btf.COREFieldExists, btf.COREFieldSigned},
		"core_sk_buff": {btf.COREFieldByteOffset, btf.COREFieldByteSize, btf.COREFieldExists, btf.COREFieldSigned,
			btf.COREFieldLShiftU64, btf.COREFieldRShiftU64},
		"core_types_and_enums": {btf.CORETypeExists, btf.CORETypeSize, btf.CORETypeIDLocal, btf.CORETypeIDTarget,
			btf.COREEnumvalExists, btf.COREEnumvalValue},
		"core_offsets": {btf.CORETypeSize, btf.COREFieldByteOffset},
		"core_flags": {btf.COREFieldExists, btf.COREFieldSigned, btf.COREEnumvalExists, btf.COREFieldByteOffset,
			btf.COREEnumvalValue, btf.COREFieldByteSize},
	}
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "core", endian)
		if len(c.Programs) != len(want) {
			t.Fatalf("%d programs, want %d", len(c.Programs), len(want))
		}
		for _, p := range c.Programs {
			if !errors.Is(p.Err, ErrCORE) || p.Instructions != nil || p.linked == nil {
				t.Errorf("%s: err %v, %d instructions, %d linked", p.Name, p.Err, len(p.Instructions), len(p.linked))
			}
			var kinds []btf.COREKind
			for _, r := range p.core {
				kinds = append(kinds, r.Relo.Kind)
				if r.Slot < 0 || slotIndex(p.linked, r.Slot) < 0 {
					t.Errorf("%s: record at slot %d is not an instruction", p.Name, r.Slot)
				}
			}
			for _, k := range want[p.Name] {
				if !slices.Contains(kinds, k) {
					t.Errorf("%s: no %v record among %v", p.Name, k, kinds)
				}
			}
			if _, err := c.NewVM(p.Name); err == nil {
				t.Errorf("%s: NewVM must fail", p.Name)
			}
		}
		if p := c.Program("core_task_fields"); len(p.core) != 7 {
			t.Errorf("core_task_fields: %d records, want 7", len(p.core))
		}
	})
}

// TestLinesObject checks the line table of lines.c against its source: the
// program and the appended copy of step carry the lines of their own text.
func TestLinesObject(t *testing.T) {
	srcBytes, err := os.ReadFile(objectDir + "/src/lines.c")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.Split(string(srcBytes), "\n")
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "lines", endian)
		p := c.Program("lines_prog")
		if p == nil || p.Err != nil || !slices.Equal(p.Subprograms, []string{"step"}) || len(p.FuncInfo) != 2 {
			t.Fatalf("lines_prog: %+v", p)
		}
		stepAt := int(p.FuncInfo[1].InsnOff)
		for _, li := range p.Lines {
			if !strings.HasSuffix(li.File, "lines.c") || li.Line < 1 || int(li.Line) > len(src) {
				t.Fatalf("bad entry %+v", li)
			}
			if li.Source != "" && strings.TrimSpace(li.Source) != strings.TrimSpace(src[li.Line-1]) {
				t.Errorf("slot %d: %q, source line %d is %q", li.Insn, li.Source, li.Line, src[li.Line-1])
			}
		}
		// Slot 0 is the first statement of lines_prog; the entry of step
		// is in the body of step.
		first, ok := p.Lines.Lookup(0)
		if !ok || first.Insn != 0 {
			t.Fatalf("no line for slot 0: %+v", first)
		}
		if def := slices.IndexFunc(src, func(l string) bool { return strings.HasPrefix(l, "int lines_prog") }); int(first.Line) < def+1 {
			t.Errorf("slot 0 is on line %d, before lines_prog at line %d", first.Line, def+1)
		}
		l, ok := p.Lines.Lookup(stepAt)
		if !ok || !strings.Contains(src[l.Line-1], "y") && !strings.Contains(src[l.Line-1], "step") {
			t.Errorf("copy of step at slot %d: %+v", stepAt, l)
		}
		// The call sites sit on the line of the loop body, and the lines
		// of the copy come after the lines of the program.
		var inLoop bool
		for slot, ins := range p.Instructions {
			if ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo {
				if l, ok := p.Lines.Lookup(slot); ok && strings.Contains(src[l.Line-1], "step(i)") {
					inLoop = true
				}
			}
		}
		if !inLoop {
			t.Error("no call to step is attributed to the line that calls step(i)")
		}
		last, _ := p.Lines.Lookup(slotsOf(p.Instructions) - 1)
		if last.Insn < stepAt {
			t.Errorf("last slot is on a line recorded at %d, before the copy of step at %d", last.Insn, stepAt)
		}
	})
}
