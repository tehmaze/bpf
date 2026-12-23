package verifier

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSockFieldRange uses a number loaded from a socket context field as an
// offset into a map value. A load of one or two bytes bounds the number by
// its width, and one of four bytes does not bound it enough for any map. A
// release before the field refuses the load itself.
func TestSockFieldRange(t *testing.T) {
	load := map[int]func(dst, src ebpf.Register, off int16) ebpf.Instruction{1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW}
	for _, f := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		off    int16
		since  bpf.KernelVersion
		before bpf.KernelVersion // zero when every release has the field
	}{
		{"sk_lookup ingress_ifindex", progs.TypeSKLookup, progs.AttachSKLookup, 64, kv(6, 1), kv(5, 15)},
		{"sk_lookup remote_port", progs.TypeSKLookup, progs.AttachSKLookup, 36, kv(5, 10), bpf.KernelVersion{}},
		{"sock_ops skb_tcp_flags", progs.TypeSockOps, 0, 212, kv(5, 10), kv(5, 4)},
		{"sk_skb remote_port", progs.TypeSKSKB, 0, 132, kv(4, 19), bpf.KernelVersion{}},
	} {
		verify := func(v bpf.KernelVersion, size int, value uint32) error {
			insns := build(t, func(a *ebpf.Assembler) {
				a.Emit(load[size](r7, r1, f.off))
				lookup(a, 0)
				a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
				a.Emit(ebpf.Add64Reg(r0, r7), ebpf.LdxB(r1, r0, 0))
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
			})
			m := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: value, MaxEntries: 1}
			_, err := Verify(&Program{Instructions: insns, Type: f.typ, AttachType: f.attach, GPL: true, Maps: []MapSpec{m}}, WithKernel(v))
			return err
		}
		for _, v := range []bpf.KernelVersion{f.since, kv(7, 3)} {
			for _, tc := range []struct {
				size  int
				value uint32
				want  verdictWant
			}{
				{1, 1 << 8, accept}, {1, 1<<8 - 1, refuse},
				{2, 1 << 16, accept}, {2, 1<<16 - 1, refuse},
				{4, 1 << 16, refuse},
			} {
				t.Run(fmt.Sprintf("%s/%v/%d bytes into %d", f.name, v, tc.size, tc.value), func(t *testing.T) {
					err := verify(v, tc.size, tc.value)
					if verdictOf(err) != tc.want {
						t.Fatalf("got %v, want %v", err, tc.want)
					}
					if err != nil && strings.Contains(err.Error(), "bpf_context") {
						t.Errorf("refused at the load of the field: %v", err)
					}
				})
			}
		}
		if f.before.IsZero() {
			continue
		}
		t.Run(f.name+"/before", func(t *testing.T) {
			want := fmt.Sprintf("invalid bpf_context access off=%d size=1", f.off)
			if err := verify(f.before, 1, 1<<8); verdictOf(err) != refuse || !strings.Contains(err.Error(), want) {
				t.Errorf("Linux %v: got %v, want %q", f.before, err, want)
			}
		})
	}
}
