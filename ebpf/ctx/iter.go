package ctx

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// iterSlot is one member of a struct bpf_iter__<target> after the
// anonymous unions around it are looked through.
type iterSlot struct {
	name string
	off  uint32
	size uint32
	ptr  bool
}

// Iter is the context of a BPF iterator program: BPF_PROG_TYPE_TRACING with
// attach type BPF_TRACE_ITER, SEC("iter/<target>"). The context is the
// struct bpf_iter__<target> of the kernel's BTF. Its first member is
// struct bpf_iter_meta *meta, and the target's own members follow: for
// "task" a struct task_struct *task, for "tcp" a struct sock_common
// *sk_common and a uid_t uid, for "udp" a struct udp_sock *udp_sk, a uid_t
// uid and an int bucket. The shape depends on the target, so [Lookup]
// returns no layout for the attach type; use [NewIter].
//
// The kernel runs the program once for each object of the target, and once
// more with the object member NULL after the last one, the stop call, when
// the previous run returned 0. [Iter.Set] puts the object in place and
// [Iter.Next] advances meta->seq_num, which counts the objects shown so far
// from 0; package ebpf's VM.RunIter does both for a list of objects.
//
// Loads are read-only. A pointer member takes 8-byte loads; an integer
// member takes loads of its own size or smaller, as the kernel's BTF context
// check lets a program read a uid_t with a 4-byte load. A load of the padding
// after a member, past the struct, or a store is refused with [ErrAccess].
//
// The meta struct and the seq_file it points to are objects of the [Kernel],
// so a program's BTF pointer loads of meta->seq_num and meta->session_id read
// real values. Set [Env.Kernel] to the memory of the Kernel when running.
// bpf_seq_write and bpf_seq_printf write to [Env.Seq], not to the modelled
// seq_file.
type Iter struct {
	k      *Kernel
	target string
	layout *Layout
	slots  []iterSlot
	img    []byte
	meta   *Object
	seq    *Object
	num    uint64
	ver    bpf.KernelVersion
}

var (
	_ Context   = (*Iter)(nil)
	_ Versioned = (*Iter)(nil)
)

// NewIter returns the context of an iterator program for target, such as
// "task", "tcp", "udp" or "bpf_prog": the struct bpf_iter__<target> of spec,
// the BTF of the running kernel and the one that k was built from. It
// allocates the struct bpf_iter_meta and the struct seq_file in k. Every
// member starts at 0 apart from meta; session_id is 1 and seq_num 0.
//
// It fails when the BTF has no struct bpf_iter__<target> or the struct does
// not start with a pointer member named meta (both [ErrNoType] or
// [ErrBadType]).
func NewIter(k *Kernel, spec *btf.Spec, target string) (*Iter, error) {
	name := "bpf_iter__" + target
	var t *btf.Type
	for _, c := range spec.TypesByName(name, btf.KindStruct) {
		if c.Size > 0 {
			t = c
			break
		}
	}
	if t == nil {
		return nil, fmt.Errorf("%w: struct %s", ErrNoType, name)
	}
	it := &Iter{k: k, target: target, img: make([]byte, t.Size)}
	it.slots = flattenIter(spec, t, 0, nil)
	if len(it.slots) == 0 || it.slots[0].name != "meta" || !it.slots[0].ptr || it.slots[0].off != 0 {
		return nil, fmt.Errorf("%w: struct %s does not start with a meta pointer", ErrBadType, name)
	}

	l := &Layout{Type: progs.TypeTracing, Struct: name, Size: t.Size}
	for _, s := range it.slots {
		f := Field{Name: s.name, Off: s.off, Size: s.size, Kind: KindScalar, Read: true}
		if !s.ptr {
			for n := uint32(1); n < s.size && n < 8; n *= 2 {
				f.Narrow |= 1 << n
			}
		}
		l.Fields = append(l.Fields, f)
	}
	it.layout = l

	var err error
	if it.meta, err = k.Alloc("bpf_iter_meta"); err != nil {
		return nil, err
	}
	if it.seq, err = k.Alloc("seq_file"); err != nil {
		return nil, err
	}
	if err := it.meta.SetPtr("seq", it.seq); err != nil {
		return nil, err
	}
	if err := it.meta.Set("session_id", 1); err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint64(it.img, it.meta.Addr())
	return it, nil
}

// flattenIter lists the members of a struct, descending into anonymous
// unions and structs: the kernel declares each member of a bpf_iter__ struct
// as "union { T name; } __aligned(8)".
func flattenIter(spec *btf.Spec, t *btf.Type, base uint32, out []iterSlot) []iterSlot {
	for _, m := range t.Members {
		off := base + m.Offset/8
		mt := spec.Strip(m.Type)
		if m.Name == "" && mt != nil && (mt.Kind == btf.KindUnion || mt.Kind == btf.KindStruct) {
			out = flattenIter(spec, mt, off, out)
			continue
		}
		size, err := spec.Sizeof(m.Type)
		if err != nil || mt == nil {
			continue
		}
		out = append(out, iterSlot{name: m.Name, off: off, size: size, ptr: mt.Kind == btf.KindPtr})
	}
	return out
}

// SetKernelVersion makes the helpers that changed between releases follow
// release v, such as bpf_seq_printf's limit on its data length. The zero
// value, the default, is the newest behaviour.
func (it *Iter) SetKernelVersion(v bpf.KernelVersion) { it.ver = v }

// KernelVersion returns the release set by [Iter.SetKernelVersion].
func (it *Iter) KernelVersion() bpf.KernelVersion { return it.ver }

// Target returns the iterator target the context was built for.
func (it *Iter) Target() string { return it.target }

// Kernel returns the Kernel that holds the meta and seq_file objects. Its
// Memory is what a run needs as [Env.Kernel].
func (it *Iter) Kernel() *Kernel { return it.k }

// Meta returns the struct bpf_iter_meta object that the context points to.
func (it *Iter) Meta() *Object { return it.meta }

// SeqFile returns the struct seq_file object that meta->seq points to.
func (it *Iter) SeqFile() *Object { return it.seq }

// SeqNum returns the current meta->seq_num.
func (it *Iter) SeqNum() uint64 { return it.num }

// Members returns the names of the context's members after meta, in
// order, such as ["task"] or ["sk_common", "uid"].
func (it *Iter) Members() []string {
	names := make([]string, 0, len(it.slots)-1)
	for _, s := range it.slots[1:] {
		names = append(names, s.name)
	}
	return names
}

func (it *Iter) slot(member string) (iterSlot, error) {
	for _, s := range it.slots[1:] {
		if s.name == member {
			return s, nil
		}
	}
	return iterSlot{}, fmt.Errorf("%w: %q in struct bpf_iter__%s", ErrNoMember, member, it.target)
}

// Set stores v in the member of the context called member, such as "task"
// or "uid". A pointer member takes the address of an object of the Kernel
// or 0 for NULL, which is what the stop call has. A member of fewer than 8
// bytes takes a value that fits it, unsigned or sign-extended. meta cannot
// be set.
func (it *Iter) Set(member string, v uint64) error {
	s, err := it.slot(member)
	if err != nil {
		return err
	}
	if s.size < 8 {
		bits := s.size * 8
		if hi := int64(v) >> (bits - 1); v>>bits != 0 && hi != -1 {
			return fmt.Errorf("%w: %#x in %d bits at %q", ErrBadSize, v, bits, member)
		}
	}
	for i := range s.size {
		it.img[s.off+i] = byte(v >> (8 * i))
	}
	return nil
}

// Get returns the value of the member called member, zero extended.
func (it *Iter) Get(member string) (uint64, error) {
	s, err := it.slot(member)
	if err != nil {
		return 0, err
	}
	var v uint64
	for i := range s.size {
		v |= uint64(it.img[s.off+i]) << (8 * i)
	}
	return v, nil
}

// Next advances meta->seq_num by one, as the kernel does after an object
// has been shown.
func (it *Iter) Next() error {
	it.num++
	return it.meta.Set("seq_num", it.num)
}

// Reset sets meta->seq_num back to 0 and clears the target members, as at
// the start of a new walk.
func (it *Iter) Reset() error {
	it.num = 0
	clear(it.img[8:])
	return it.meta.Set("seq_num", 0)
}

// Layout returns the layout of the struct bpf_iter__<target>.
func (it *Iter) Layout() *Layout { return it.layout }

// Load returns the size bytes at off of the context. The interpreter has
// checked the access with the layout first.
func (it *Iter) Load(off, size uint32) (Value, error) {
	if size == 0 || size > 8 || uint64(off)+uint64(size) > uint64(len(it.img)) {
		return Value{}, fmt.Errorf("%w: load of %d bytes at offset %d of %s", ErrAccess, size, off, it.layout.Struct)
	}
	var v uint64
	for i := range size {
		v |= uint64(it.img[off+i]) << (8 * i)
	}
	return Value{Kind: KindScalar, V: v}, nil
}

// Store refuses every write: iterator programs cannot store to their
// context. The error wraps [ErrAccess].
func (it *Iter) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: iterator context is read-only (%d bytes at %d)", ErrAccess, size, off)
}

// Packet returns nil, false: an iterator program has no packet.
func (it *Iter) Packet() ([]byte, bool) { return nil, false }
