package object

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// kptrRig runs the programs of kptr.c on one set of maps.
type kptrRig struct {
	t    *testing.T
	c    *Collection
	ms   []maps.Map
	task *ctx.Task
	env  *ctx.Env
	opts []ebpf.Option
}

func newKptrRig(t *testing.T, opts ...ebpf.Option) *kptrRig {
	t.Helper()
	c := loadObject(t, "kptr", "bpfel")
	ms, err := c.NewMaps()
	if err != nil {
		t.Fatal(err)
	}
	task := &ctx.Task{PID: 100, TGID: 100, Addr: 0xffff888000100000}
	return &kptrRig{t: t, c: c, ms: ms, task: task, opts: opts, env: &ctx.Env{
		Task:  &ctx.Task{PID: 1, TGID: 1, Addr: 0xffff888000200000},
		Tasks: []*ctx.Task{task},
	}}
}

func (r *kptrRig) m(name string) maps.Map { return r.c.MapsByName(r.ms)[name] }

func (r *kptrRig) run(prog string) (uint64, error) {
	r.t.Helper()
	p := r.c.Program(prog)
	if p == nil || p.Instructions == nil {
		r.t.Fatalf("program %s does not load", prog)
	}
	vm, err := ebpf.New(p.Instructions, append(r.c.options(p, r.ms), r.opts...)...)
	if err != nil {
		r.t.Fatalf("%s: %v", prog, err)
	}
	return vm.RunContext(ctx.NewXDP(make([]byte, 64)), r.env)
}

func (r *kptrRig) mustRun(prog string, want uint64) {
	r.t.Helper()
	got, err := r.run(prog)
	if err != nil {
		r.t.Fatalf("%s: %v", prog, err)
	}
	if got != want {
		r.t.Fatalf("%s returned %d, want %d", prog, got, want)
	}
}

func (r *kptrRig) slot(name string, key uint32, off int) uint64 {
	r.t.Helper()
	k := binary.LittleEndian.AppendUint32(nil, key)
	v := r.m(name).Lookup(k)
	if v == nil {
		r.t.Fatalf("%s has no key %d", name, key)
	}
	return binary.LittleEndian.Uint64(v[off:])
}

func (r *kptrRig) refs(want int64) {
	r.t.Helper()
	if got := r.task.Refs(); got != want {
		r.t.Fatalf("task refs = %d, want %d", got, want)
	}
}

// TestKptrStash follows a task through a map value: a program stores it with
// bpf_kptr_xchg, the map keeps the reference, and a later run takes it out.
func TestKptrStash(t *testing.T) {
	key0 := make([]byte, 4)
	t.Run("stash and take out", func(t *testing.T) {
		r := newKptrRig(t)
		r.mustRun("stash_prog", 2)
		r.refs(1)
		if got := r.slot("stash_map", 0, 8); got != r.task.Addr {
			t.Errorf("slot holds %#x, want the task %#x", got, r.task.Addr)
		}
		v, err := maps.LookupElem(r.m("stash_map"), key0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v[8:16], make([]byte, 8)) {
			t.Errorf("user space sees the slot %x, want zeroes", v[8:16])
		}
		r.mustRun("unstash_prog", 2)
		r.refs(0)
		if got := r.slot("stash_map", 0, 8); got != 0 {
			t.Errorf("slot holds %#x after xchg out", got)
		}
		r.mustRun("unstash_prog", 1)
	})
	t.Run("stashing again moves the reference", func(t *testing.T) {
		r := newKptrRig(t)
		r.mustRun("stash_prog", 2)
		r.mustRun("stash_prog", 2)
		r.refs(1)
	})
	t.Run("unknown task", func(t *testing.T) {
		r := newKptrRig(t)
		r.env.Tasks = nil
		r.mustRun("stash_prog", 1)
		if got := r.slot("stash_map", 0, 8); got != 0 {
			t.Errorf("slot holds %#x", got)
		}
	})
	t.Run("user space update keeps the reference", func(t *testing.T) {
		// A collection's maps follow the newest kernel, 7.1 and later,
		// where an array update leaves the reference in the slot.
		r := newKptrRig(t)
		r.mustRun("stash_prog", 2)
		if err := r.m("stash_map").Update(key0, make([]byte, r.m("stash_map").ValueSize()), maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		r.refs(1)
		r.mustRun("unstash_prog", 2)
		r.refs(0)
	})
	t.Run("hash delete releases", func(t *testing.T) {
		r := newKptrRig(t)
		h := r.m("stash_hash")
		if err := h.Update(key0, make([]byte, h.ValueSize()), maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		r.mustRun("stash_hash_prog", 2)
		r.refs(1)
		if err := h.Delete(key0); err != nil {
			t.Fatal(err)
		}
		r.refs(0)
	})
	t.Run("hash update releases", func(t *testing.T) {
		r := newKptrRig(t)
		h := r.m("stash_hash")
		if err := h.Update(key0, make([]byte, h.ValueSize()), maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		r.mustRun("stash_hash_prog", 2)
		if err := h.Update(key0, make([]byte, h.ValueSize()), maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		r.refs(0)
		r.mustRun("stash_hash_prog", 2)
		r.refs(1)
	})
	t.Run("close releases", func(t *testing.T) {
		r := newKptrRig(t)
		r.mustRun("stash_prog", 2)
		r.m("stash_map").(maps.KptrMap).Close()
		r.refs(0)
		if got := r.slot("stash_map", 0, 8); got != 0 {
			t.Errorf("slot holds %#x after Close", got)
		}
	})
}

// TestKptrRefused checks the runs that the interpreter must not guess at.
func TestKptrRefused(t *testing.T) {
	v519 := bpf.KernelVersion{Major: 5, Minor: 19}
	tests := []struct {
		name string
		prog string
		opts []ebpf.Option
		want error
	}{
		{"leaked reference", "leak_prog", nil, ebpf.ErrReferenceLeak},
		{"unreferenced slot", "stash_peek_prog", nil, bpf.ErrInvalidProgram},
		{"not a slot", "stash_plain_prog", nil, bpf.ErrInvalidProgram},
		{"slot of a nested struct", "stash_nested_prog", nil, nil},
		{"old tag on a new kernel", "old_ref_prog", nil, bpf.ErrInvalidProgram},
		{"new tag on a new kernel", "old_unref_prog", nil, nil},
		{"per-CPU slot", "old_pcpu_prog", nil, ebpf.ErrKptrUnsupported},
		{"old tag on 5.19", "old_ref_prog", []ebpf.Option{ebpf.WithKernel(v519)}, nil},
		{"old unreferenced tag on 5.19", "old_unref_prog", []ebpf.Option{ebpf.WithKernel(v519)}, bpf.ErrInvalidProgram},
		{"per-CPU tag on 5.19", "old_pcpu_prog", []ebpf.Option{ebpf.WithKernel(v519)}, bpf.ErrInvalidProgram},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newKptrRig(t, tt.opts...)
			_, err := r.run(tt.prog)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("run failed: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("error %v, want %v", err, tt.want)
			}
			r.refs(0)
		})
	}
}
