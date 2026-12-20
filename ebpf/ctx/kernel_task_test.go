package ctx

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// memberOff returns the byte offset of a direct member of a struct, found by
// walking the BTF without the Kernel under test.
func memberOff(t testing.TB, s *btf.Spec, typ, name string) (uint64, bool) {
	t.Helper()
	ts := s.TypesByName(typ, btf.KindStruct)
	if len(ts) == 0 {
		t.Fatalf("no struct %s", typ)
	}
	for _, m := range ts[0].Members {
		if m.Name == name {
			if m.Offset%8 != 0 {
				t.Fatalf("%s.%s is a bitfield", typ, name)
			}
			return uint64(m.Offset / 8), true
		}
	}
	return 0, false
}

// load reads an unsigned integer of size bytes at addr.
func load(t testing.TB, m *Memory, addr uint64, size int) uint64 {
	t.Helper()
	var b [8]byte
	if err := m.Read(b[:size], addr); err != nil {
		t.Fatal(err)
	}
	return binary.LittleEndian.Uint64(b[:])
}

// taskSpec is a task_struct as an old kernel might have it: no loginuid and no
// time namespaces.
func taskSpec(t testing.TB) *btf.Spec {
	b := newSpecBuilder()
	i32 := b.int("int", 4)
	u32 := b.int("unsigned int", 4)
	chr := b.int("char", 1)
	comm := b.array(chr, u32, 16)
	kuid := b.strct("", 4, member{name: "val", typ: u32})
	kuidT := b.ref(btf.KindTypedef, "kuid_t", kuid)
	kgid := b.strct("", 4, member{name: "val", typ: u32})
	kgidT := b.ref(btf.KindTypedef, "kgid_t", kgid)
	cred := b.strct("cred", 32,
		member{name: "uid", typ: kuidT}, member{name: "gid", typ: kgidT, bit: 32},
		member{name: "suid", typ: kuidT, bit: 64}, member{name: "sgid", typ: kgidT, bit: 96},
		member{name: "euid", typ: kuidT, bit: 128}, member{name: "egid", typ: kgidT, bit: 160},
		member{name: "fsuid", typ: kuidT, bit: 192}, member{name: "fsgid", typ: kgidT, bit: 224})
	common := b.strct("ns_common", 4, member{name: "inum", typ: u32})
	uts := b.strct("uts_namespace", 4, member{name: "ns", typ: common})
	pidNS := b.strct("pid_namespace", 8, member{name: "level", typ: u32}, member{name: "ns", typ: common, bit: 32})
	nsp := b.strct("nsproxy", 16,
		member{name: "uts_ns", typ: b.ptr(uts)},
		member{name: "pid_ns_for_children", typ: b.ptr(pidNS), bit: 64})
	credP, nsP := b.ptr(cred), b.ptr(nsp)
	// The task pointer is the next type and struct task_struct the one after.
	self := b.ptr(b.n + 2)
	b.strct("task_struct", 96,
		member{name: "pid", typ: i32},
		member{name: "tgid", typ: i32, bit: 32},
		member{name: "real_parent", typ: self, bit: 64},
		member{name: "parent", typ: self, bit: 128},
		member{name: "group_leader", typ: self, bit: 192},
		member{name: "cred", typ: credP, bit: 256},
		member{name: "real_cred", typ: credP, bit: 320},
		member{name: "nsproxy", typ: nsP, bit: 384},
		member{name: "comm", typ: comm, bit: 448})
	return b.spec(t)
}

func TestTask(t *testing.T) {
	s := taskSpec(t)
	off := func(typ, name string) uint64 {
		o, ok := memberOff(t, s, typ, name)
		if !ok {
			t.Fatalf("%s.%s missing", typ, name)
		}
		return o
	}
	tests := []struct {
		name      string
		task      Task
		sameLead  bool
		pidNSInum uint64
	}{
		{"process", Task{PID: 5, TGID: 5, UID: 1000, GID: 100, Comm: "bash"}, true, 0xeffffffc},
		{"thread", Task{PID: 9, TGID: 5, UID: 0, GID: 7, Comm: "a-very-long-command-name", NSIno: 4026531836}, false, 4026531836},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := NewKernel(s)
			task := tt.task
			o, err := k.Task(&task)
			if err != nil {
				t.Fatal(err)
			}
			if task.Addr != o.Addr() {
				t.Fatalf("Addr = %#x, want %#x", task.Addr, o.Addr())
			}
			m := k.Memory()
			ptr := func(base uint64, typ, name string) uint64 { return load(t, m, base+off(typ, name), 8) }
			if got := load(t, m, o.Addr()+off("task_struct", "pid"), 4); got != uint64(tt.task.PID) {
				t.Errorf("pid = %d", got)
			}
			if got := load(t, m, o.Addr()+off("task_struct", "tgid"), 4); got != uint64(tt.task.TGID) {
				t.Errorf("tgid = %d", got)
			}
			var comm [16]byte
			if err := m.Read(comm[:], o.Addr()+off("task_struct", "comm")); err != nil {
				t.Fatal(err)
			}
			want := tt.task.Comm
			if len(want) > 15 {
				want = want[:15]
			}
			if got := string(comm[:len(want)]); got != want || comm[len(want)] != 0 {
				t.Errorf("comm = %q", comm)
			}
			lead := ptr(o.Addr(), "task_struct", "group_leader")
			if (lead == o.Addr()) != tt.sameLead {
				t.Errorf("group_leader = %#x for task %#x", lead, o.Addr())
			}
			if got := load(t, m, lead+off("task_struct", "pid"), 4); got != uint64(tt.task.TGID) {
				t.Errorf("leader pid = %d", got)
			}
			parent := ptr(o.Addr(), "task_struct", "real_parent")
			if parent != ptr(o.Addr(), "task_struct", "parent") || load(t, m, parent+off("task_struct", "pid"), 4) != 1 {
				t.Errorf("parents %#x", parent)
			}
			cred := ptr(o.Addr(), "task_struct", "cred")
			if cred == 0 || cred != ptr(o.Addr(), "task_struct", "real_cred") {
				t.Errorf("cred %#x", cred)
			}
			for _, f := range []string{"uid", "suid", "euid", "fsuid"} {
				if got := load(t, m, cred+off("cred", f), 4); got != uint64(tt.task.UID) {
					t.Errorf("%s = %d", f, got)
				}
			}
			for _, f := range []string{"gid", "sgid", "egid", "fsgid"} {
				if got := load(t, m, cred+off("cred", f), 4); got != uint64(tt.task.GID) {
					t.Errorf("%s = %d", f, got)
				}
			}
			ns := ptr(o.Addr(), "task_struct", "nsproxy")
			pidNS := ptr(ns, "nsproxy", "pid_ns_for_children")
			if got := load(t, m, pidNS+off("pid_namespace", "level"), 4); got != 0 {
				t.Errorf("level = %d", got)
			}
			if got := load(t, m, pidNS+off("pid_namespace", "ns"), 4); got != tt.pidNSInum&0xffffffff {
				t.Errorf("pid ns inum = %d", got)
			}
			uts := ptr(ns, "nsproxy", "uts_ns")
			if load(t, m, uts+off("uts_namespace", "ns"), 4) == 0 {
				t.Error("uts inum is 0")
			}
		})
	}
	t.Run("a BTF without task_struct", func(t *testing.T) {
		b := newSpecBuilder()
		b.int("int", 4)
		if _, err := NewKernel(b.spec(t)).Task(&Task{}); !errors.Is(err, ErrNoType) {
			t.Fatalf("error = %v", err)
		}
	})
}

// cachedKernelBTFs returns the raw vmlinux BTF of every kernel image in the
// loadcheck cache (BPF_KERNEL_CACHE), by directory name. Package ctx cannot
// import the helper of package btf, which would pull in a cycle.
func cachedKernelBTFs(t testing.TB) map[string]*btf.Spec {
	t.Helper()
	dir := os.Getenv("BPF_KERNEL_CACHE")
	if dir == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			t.Skip("no cache directory")
		}
		dir = filepath.Join(c, "bpf-loadcheck")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*-amd64", "vmlinux.btf"))
	if len(files) == 0 {
		t.Skipf("no cached kernel BTF in %s", dir)
	}
	out := map[string]*btf.Spec{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s, err := btf.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[filepath.Base(filepath.Dir(f))] = s
	}
	return out
}

func TestTaskKernelBTF(t *testing.T) {
	for name, s := range cachedKernelBTFs(t) {
		t.Run(name, func(t *testing.T) {
			k := NewKernel(s)
			task := Task{PID: 7, TGID: 5, UID: 1000, GID: 100, Comm: "bash", NSIno: 4026531836}
			o, err := k.Task(&task)
			if err != nil {
				t.Fatal(err)
			}
			m := k.Memory()
			field := func(base uint64, typ, name string, size int) uint64 {
				off, ok := memberOff(t, s, typ, name)
				if !ok {
					t.Fatalf("%s.%s missing", typ, name)
				}
				return load(t, m, base+off, size)
			}
			if field(o.Addr(), "task_struct", "pid", 4) != 7 || field(o.Addr(), "task_struct", "tgid", 4) != 5 {
				t.Error("pid or tgid")
			}
			if v, err := o.Get("pid"); err != nil || v != 7 {
				t.Errorf("Get pid = %d, %v", v, err)
			}
			lead := field(o.Addr(), "task_struct", "group_leader", 8)
			if lead == o.Addr() || field(lead, "task_struct", "pid", 4) != 5 {
				t.Errorf("group_leader %#x", lead)
			}
			parent := field(o.Addr(), "task_struct", "real_parent", 8)
			if parent == 0 || field(o.Addr(), "task_struct", "parent", 8) != parent {
				t.Errorf("parents %#x", parent)
			}
			cred := field(o.Addr(), "task_struct", "cred", 8)
			if cred == 0 || cred != field(o.Addr(), "task_struct", "real_cred", 8) {
				t.Fatalf("cred %#x", cred)
			}
			// kuid_t and kgid_t are one-member structs, so the member offset is the value's.
			for _, f := range []string{"uid", "suid", "euid", "fsuid"} {
				if got := field(cred, "cred", f, 4); got != 1000 {
					t.Errorf("%s = %d", f, got)
				}
			}
			for _, f := range []string{"gid", "sgid", "egid", "fsgid"} {
				if got := field(cred, "cred", f, 4); got != 100 {
					t.Errorf("%s = %d", f, got)
				}
			}
			if _, ok := memberOff(t, s, "task_struct", "loginuid"); ok {
				if got := field(o.Addr(), "task_struct", "loginuid", 4); got != 1000 {
					t.Errorf("loginuid = %d", got)
				}
			}
			ns := field(o.Addr(), "task_struct", "nsproxy", 8)
			if ns == 0 {
				t.Fatal("nsproxy is NULL")
			}
			for _, nm := range nsMembers {
				if _, ok := memberOff(t, s, "nsproxy", nm.member); !ok {
					t.Logf("no nsproxy.%s", nm.member)
					continue
				}
				if field(ns, "nsproxy", nm.member, 8) == 0 {
					t.Errorf("nsproxy.%s is NULL", nm.member)
				}
			}
			pidNS := field(ns, "nsproxy", "pid_ns_for_children", 8)
			if field(pidNS, "pid_namespace", "level", 4) != 0 {
				t.Error("pid namespace level")
			}
			ns2, err := k.Alloc("pid_namespace")
			if err != nil {
				t.Fatal(err)
			}
			if inum, err := ns2.Get("ns.inum"); err != nil || inum != 0 {
				t.Errorf("fresh ns.inum = %d, %v", inum, err)
			}
			var inum uint64
			if off, err := ns2.Offset("ns.inum"); err == nil {
				inum = load(t, m, pidNS+uint64(off), 4)
			} else {
				t.Fatal(err)
			}
			if inum != 4026531836 {
				t.Errorf("pid ns inum = %d", inum)
			}
			if v := field(o.Addr(), "task_struct", "mm", 8); v != 0 {
				t.Errorf("mm = %#x, want NULL", v)
			}
		})
	}
}

func TestKsymKernelBTF(t *testing.T) {
	for name, s := range cachedKernelBTFs(t) {
		t.Run(name, func(t *testing.T) {
			k := NewKernel(s)
			base := k.PerCPU(2)
			pv := "cpu_number"
			if len(s.TypesByName(pv, btf.KindVar)) == 0 {
				pv = "pcpu_hot"
			}
			o0, err := k.PerCPUObject(pv, 0)
			if err != nil {
				t.Fatal(err)
			}
			o1, _ := k.PerCPUObject(pv, 1)
			off := k.Ksyms()[pv]
			if o0.Addr() != base(0)+off || o1.Addr() != base(1)+off {
				t.Fatalf("%s: addresses %#x %#x with ksym %#x", pv, o0.Addr(), o1.Addr(), off)
			}
			if off == 0 || off >= 1<<20 {
				t.Fatalf("offset %#x", off)
			}
		})
	}
}
