package ctx

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// iterSpec builds the BTF of struct bpf_iter_meta, struct seq_file and the
// context structs of the task and tcp targets, declared the way the kernel
// does: every member in an anonymous union aligned to 8 bytes.
func iterSpec(t *testing.T) *btf.Spec {
	b := newSpecBuilder()
	u32 := b.int("unsigned int", 4)
	u64 := b.int("unsigned long long", 8)
	seqFile := b.strct("seq_file", 16, member{"size", u64, 0, 0})
	seqPtr := b.ptr(seqFile)
	meta := b.strct("bpf_iter_meta", 24,
		member{"seq", seqPtr, 0, 0}, member{"session_id", u64, 64, 0}, member{"seq_num", u64, 128, 0})
	metaPtr := b.ptr(meta)
	task := b.strct("task_struct", 16, member{"pid", u32, 0, 0})
	taskPtr := b.ptr(task)
	sock := b.strct("sock_common", 16, member{"family", u32, 0, 0})
	sockPtr := b.ptr(sock)

	union := func(name string, typ uint32, size uint32) uint32 {
		return b.compound(btf.KindUnion, "", size, member{name, typ, 0, 0})
	}
	uMeta := union("meta", metaPtr, 8)
	uTask := union("task", taskPtr, 8)
	uSock := union("sk_common", sockPtr, 8)
	uUID := union("uid", u32, 8)
	b.strct("bpf_iter__task", 16, member{"", uMeta, 0, 0}, member{"", uTask, 64, 0})
	b.strct("bpf_iter__tcp", 32,
		member{"", uMeta, 0, 0}, member{"", uSock, 64, 0}, member{"", uUID, 128, 0})
	b.strct("bpf_iter__bad", 8, member{"", uTask, 0, 0})
	return b.spec(t)
}

func TestNewIter(t *testing.T) {
	spec := iterSpec(t)
	k := NewKernel(spec)

	it, err := NewIter(k, spec, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if got := it.Members(); len(got) != 2 || got[0] != "sk_common" || got[1] != "uid" {
		t.Fatalf("Members() = %v, want [sk_common uid]", got)
	}
	if l := it.Layout(); l.Size != 32 || l.Struct != "bpf_iter__tcp" || l.Type != progs.TypeTracing {
		t.Fatalf("layout = %+v", l)
	}

	// meta points at an object whose seq pointer and session_id are set.
	metaAddr, err := it.Load(0, 8)
	if err != nil || metaAddr.V != it.Meta().Addr() {
		t.Fatalf("Load(0) = %v, %v; want meta at %#x", metaAddr, err, it.Meta().Addr())
	}
	if seq, _ := it.Meta().Get("seq"); seq != it.SeqFile().Addr() {
		t.Errorf("meta->seq = %#x, want %#x", seq, it.SeqFile().Addr())
	}
	if id, _ := it.Meta().Get("session_id"); id == 0 {
		t.Error("meta->session_id = 0")
	}

	if err := it.Set("sk_common", 0xffff888000001000); err != nil {
		t.Fatal(err)
	}
	if err := it.Set("uid", 1000); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{8, 8, 0xffff888000001000},
		{16, 4, 1000},
		{16, 2, 1000},
		{16, 1, 1000 & 0xff},
	} {
		_, err := it.Layout().Access(tc.off, tc.size, false, bpf.KernelVersion{})
		if err != nil {
			t.Errorf("Access(%d, %d): %v", tc.off, tc.size, err)
			continue
		}
		got, err := it.Load(tc.off, tc.size)
		if err != nil || got.V != tc.want || got.Kind != KindScalar {
			t.Errorf("Load(%d, %d) = %v, %v; want %#x", tc.off, tc.size, got, err, tc.want)
		}
	}

	refused := []struct {
		name      string
		off, size uint32
		write     bool
	}{
		{"pointer narrow", 8, 4, false},
		{"uid padding", 20, 4, false},
		{"uid widened", 16, 8, false},
		{"past the struct", 32, 8, false},
		{"store to a pointer", 8, 8, true},
		{"store to meta", 0, 8, true},
	}
	for _, tc := range refused {
		if _, err := it.Layout().Access(tc.off, tc.size, tc.write, bpf.KernelVersion{}); !errors.Is(err, ErrAccess) {
			t.Errorf("%s: Access(%d, %d, write=%v) = %v, want ErrAccess", tc.name, tc.off, tc.size, tc.write, err)
		}
	}
	if err := it.Store(8, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v, want ErrAccess", err)
	}
}

func TestIterSeqNum(t *testing.T) {
	spec := iterSpec(t)
	it, err := NewIter(NewKernel(spec), spec, "task")
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 3; i++ {
		if err := it.Next(); err != nil {
			t.Fatal(err)
		}
		if got, _ := it.Meta().Get("seq_num"); got != i || it.SeqNum() != i {
			t.Fatalf("after %d Next calls meta->seq_num = %d, SeqNum = %d", i, got, it.SeqNum())
		}
	}
	if err := it.Set("task", 0x1234); err != nil {
		t.Fatal(err)
	}
	if err := it.Reset(); err != nil {
		t.Fatal(err)
	}
	if got, _ := it.Meta().Get("seq_num"); got != 0 {
		t.Errorf("seq_num after Reset = %d", got)
	}
	if got, _ := it.Get("task"); got != 0 {
		t.Errorf("task after Reset = %#x", got)
	}
}

func TestIterSet(t *testing.T) {
	spec := iterSpec(t)
	it, err := NewIter(NewKernel(spec), spec, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		member string
		v      uint64
		want   error
	}{
		{"fits", "uid", 0xffffffff, nil},
		{"negative", "uid", ^uint64(0), nil},
		{"too wide", "uid", 1 << 32, ErrBadSize},
		{"unknown", "bucket", 0, ErrNoMember},
		{"meta", "meta", 0, ErrNoMember},
	}
	for _, tc := range tests {
		if err := it.Set(tc.member, tc.v); !errors.Is(err, tc.want) {
			t.Errorf("%s: Set(%q, %#x) = %v, want %v", tc.name, tc.member, tc.v, err, tc.want)
		}
	}
}

func TestNewIterErrors(t *testing.T) {
	spec := iterSpec(t)
	tests := []struct {
		target string
		want   error
	}{
		{"nosuch", ErrNoType},
		{"bad", ErrBadType},
	}
	for _, tc := range tests {
		if _, err := NewIter(NewKernel(spec), spec, tc.target); !errors.Is(err, tc.want) {
			t.Errorf("NewIter(%q) = %v, want %v", tc.target, err, tc.want)
		}
	}
}

func TestLookupIterHasNoLayout(t *testing.T) {
	if l, ok := Lookup(progs.TypeTracing, progs.AttachTraceIter); ok {
		t.Errorf("Lookup(tracing, iter) = %+v, want none", l)
	}
}
