package ctx

import "testing"

func vmaSpecBuilder() *specBuilder {
	b := newSpecBuilder()
	u64 := b.int("unsigned long", 8)
	ptr := b.ptr(u64)
	path := b.strct("path", 16, member{name: "mnt", typ: ptr}, member{name: "dentry", typ: ptr, bit: 64})
	b.strct("file", 48, member{name: "f_mode", typ: u64}, member{name: "f_path", typ: path, bit: 64})
	file := b.n
	b.strct("vm_area_struct", 40,
		member{name: "vm_start", typ: u64}, member{name: "vm_end", typ: u64, bit: 64},
		member{name: "vm_flags", typ: u64, bit: 128}, member{name: "vm_pgoff", typ: u64, bit: 192},
		member{name: "vm_file", typ: b.ptr(file), bit: 256})
	return b
}

func TestAddVMA(t *testing.T) {
	k := NewKernel(vmaSpecBuilder().spec(t))
	task := &Task{Addr: 0x1000}
	env := &Env{Kernel: k.Memory(), Task: task}
	anon := &VMA{Start: 0x1000, End: 0x3000, Flags: 3}
	lib := &VMA{Start: 0x7f0000, End: 0x7f2000, Flags: 5, Pgoff: 4, File: "/lib/libc.so.6"}
	for _, v := range []*VMA{anon, lib} {
		if err := k.AddVMA(task, v); err != nil {
			t.Fatal(err)
		}
	}
	if len(task.VMAs) != 2 {
		t.Fatalf("%d VMAs, want 2", len(task.VMAs))
	}
	for i, want := range []uint64{0x1000, 0x3000, 3, 0} {
		if got := load(t, k.Memory(), anon.Addr+uint64(8*i), 8); got != want {
			t.Errorf("anonymous word %d = %#x, want %#x", i, got, want)
		}
	}
	if got := load(t, k.Memory(), anon.Addr+32, 8); got != 0 {
		t.Errorf("anonymous vm_file = %#x, want NULL", got)
	}
	for i, want := range []uint64{0x7f0000, 0x7f2000, 5, 4} {
		if got := load(t, k.Memory(), lib.Addr+uint64(8*i), 8); got != want {
			t.Errorf("file word %d = %#x, want %#x", i, got, want)
		}
	}
	file := load(t, k.Memory(), lib.Addr+32, 8)
	if file == 0 || lib.PathAddr != file+8 {
		t.Errorf("vm_file = %#x, PathAddr = %#x, want f_path 8 bytes in", file, lib.PathAddr)
	}
	if s, ok := env.FindPath(lib.PathAddr); !ok || s != "/lib/libc.so.6" {
		t.Errorf("FindPath = %q, %v", s, ok)
	}
	if _, ok := env.FindPath(0); ok {
		t.Error("FindPath found address 0")
	}
	for _, tc := range []struct {
		addr uint64
		want *VMA
	}{{0x1000, anon}, {0x2fff, anon}, {0x3000, nil}, {0x7f1000, lib}, {0, nil}} {
		if got := task.FindVMA(tc.addr); got != tc.want {
			t.Errorf("FindVMA(%#x) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestEnvFindTaskAndPath(t *testing.T) {
	k := NewKernel(vmaSpecBuilder().spec(t))
	other := &Task{Addr: 0x2000}
	env := &Env{Task: &Task{Addr: 0x1000}, Tasks: []*Task{other}}
	if env.FindTask(0x1000) != env.Task || env.FindTask(0x2000) != other || env.FindTask(0x3000) != nil || env.FindTask(0) != nil {
		t.Error("FindTask returned the wrong task")
	}
	p, err := k.Path(env, "/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := env.FindPath(p.Addr()); !ok || s != "/etc/passwd" {
		t.Errorf("FindPath = %q, %v", s, ok)
	}
	var nilEnv *Env
	if nilEnv.FindTask(1) != nil {
		t.Error("nil Env found a task")
	}
}
