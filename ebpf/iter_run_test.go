package ebpf_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// eachIterKernel runs f for each cached kernel BTF that has the iterator
// context of target, and skips the test when there is none.
func eachIterKernel(t *testing.T, target string, f func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter)) {
	t.Helper()
	n := 0
	for name, s := range cachedKernelSpecs(t) {
		k := ctx.NewKernel(s)
		it, err := ctx.NewIter(k, s, target)
		if errors.Is(err, ctx.ErrNoType) {
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n++
		t.Run(name, func(t *testing.T) { f(t, s, k, it) })
	}
	if n == 0 {
		t.Skipf("no cached kernel BTF has struct bpf_iter__%s", target)
	}
}

// recordBuffer is an Env.Seq that keeps what was written.
type recordBuffer struct{ b []byte }

func (r *recordBuffer) Write(p []byte) (int, error) { r.b = append(r.b, p...); return len(p), nil }

// taskIterProgram writes, for each task, its pid and meta->seq_num as two
// u64 with bpf_seq_write, and on the stop call 0xdead and seq_num.
func taskIterProgram(t *testing.T, s *btf.Spec) []ebpf.Instruction {
	seqNum := memberOffset(t, s, "bpf_iter_meta", "seq_num")
	pid := memberOffset(t, s, "task_struct", "pid")
	write := []ebpf.Instruction{
		ebpf.StxDW(ebpf.R10, ebpf.R4, -8),
		ebpf.Mov64Imm(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -16),
		ebpf.Mov64Imm(ebpf.R3, 16),
		ebpf.CallImm(ebpf.HelperSeqWrite),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	stop := append([]ebpf.Instruction{
		ebpf.StDW(ebpf.R10, -16, 0xdead),
		ebpf.LdxDW(ebpf.R3, ebpf.R6, 0),
		ebpf.LdxDW(ebpf.R4, ebpf.R3, seqNum),
	}, write...)
	obj := append([]ebpf.Instruction{
		ebpf.LdxW(ebpf.R5, ebpf.R2, pid),
		ebpf.StxDW(ebpf.R10, ebpf.R5, -16),
		ebpf.LdxDW(ebpf.R3, ebpf.R6, 0),
		ebpf.LdxDW(ebpf.R4, ebpf.R3, seqNum),
	}, write...)
	p := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.LdxDW(ebpf.R2, ebpf.R6, 8),
		ebpf.JeqImm(ebpf.R2, 0, int16(len(obj))),
	}
	p = append(p, obj...)
	return append(p, stop...)
}

func TestRunIterTask(t *testing.T) {
	eachIterKernel(t, "task", func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter) {
		var objs []uint64
		for _, pid := range []uint32{10, 20, 30} {
			o, err := k.Task(&ctx.Task{PID: pid, TGID: pid, Comm: "t"})
			if err != nil {
				t.Fatal(err)
			}
			objs = append(objs, o.Addr())
		}
		vm, err := ebpf.New(taskIterProgram(t, s))
		if err != nil {
			t.Fatal(err)
		}
		seq := &recordBuffer{}
		env := &ctx.Env{Kernel: k.Memory(), Seq: seq}
		if err := vm.RunIter(it, env, "task", objs); err != nil {
			t.Fatal(err)
		}
		var got [][2]uint64
		for i := 0; i+16 <= len(seq.b); i += 16 {
			got = append(got, [2]uint64{binary.LittleEndian.Uint64(seq.b[i:]), binary.LittleEndian.Uint64(seq.b[i+8:])})
		}
		want := [][2]uint64{{10, 0}, {20, 1}, {30, 2}, {0xdead, 3}}
		if len(got) != len(want) {
			t.Fatalf("records = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("record %d = %v, want %v", i, got[i], want[i])
			}
		}

		// A second walk starts again from seq_num 0.
		seq.b = nil
		if err := vm.RunIter(it, env, "task", objs[:1]); err != nil {
			t.Fatal(err)
		}
		if len(seq.b) != 32 || binary.LittleEndian.Uint64(seq.b[24:]) != 1 {
			t.Errorf("second walk wrote %x", seq.b)
		}
	})
}

func TestRunIterReturnValues(t *testing.T) {
	ret := func(v int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, v), ebpf.Exit()}
	}
	tests := []struct {
		name string
		prog []ebpf.Instruction
		objs []uint64
		want error
	}{
		{"zero", ret(0), []uint64{1, 2}, nil},
		{"empty list", ret(0), nil, nil},
		{"retry forever", ret(1), []uint64{1}, ebpf.ErrIterRetry},
		{"other value", ret(2), []uint64{1}, ebpf.ErrIterReturn},
		{"negative", ret(-1), []uint64{1}, ebpf.ErrIterReturn},
	}
	eachIterKernel(t, "task", func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter) {
		for _, tc := range tests {
			vm, err := ebpf.New(tc.prog)
			if err != nil {
				t.Fatal(err)
			}
			err = vm.RunIter(it, &ctx.Env{Kernel: k.Memory()}, "task", tc.objs)
			if !errors.Is(err, tc.want) {
				t.Errorf("%s: RunIter = %v, want %v", tc.name, err, tc.want)
			}
		}
		vm, _ := ebpf.New(tests[0].prog)
		if err := vm.RunIter(it, nil, "nosuch", nil); !errors.Is(err, ctx.ErrNoMember) {
			t.Errorf("unknown member: %v", err)
		}
	})
}

// TestRunIterFaultEndsWalk checks that a program that faults on the second
// object stops the walk before the stop call.
func TestRunIterFaultEndsWalk(t *testing.T) {
	eachIterKernel(t, "task", func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter) {
		// Writes one byte per run; reads through the task when its address
		// is not 0xbad, which faults for the unmapped address.
		prog := []ebpf.Instruction{
			ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
			ebpf.LdxDW(ebpf.R2, ebpf.R6, 8),
			ebpf.StDW(ebpf.R10, -8, 7),
			ebpf.JeqImm(ebpf.R2, 0, 1),
			ebpf.LdxW(ebpf.R3, ebpf.R2, 0),
			ebpf.Mov64Imm(ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -8),
			ebpf.Mov64Imm(ebpf.R3, 1),
			ebpf.CallImm(ebpf.HelperSeqWrite),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		}
		vm, err := ebpf.New(prog)
		if err != nil {
			t.Fatal(err)
		}
		o, err := k.Task(&ctx.Task{PID: 1, TGID: 1})
		if err != nil {
			t.Fatal(err)
		}
		seq := &recordBuffer{}
		err = vm.RunIter(it, &ctx.Env{Kernel: k.Memory(), Seq: seq}, "task", []uint64{o.Addr(), 0xbad, o.Addr()})
		if err == nil {
			t.Fatal("RunIter succeeded, want the fault")
		}
		if len(seq.b) != 1 {
			t.Errorf("wrote %d bytes, want the first object's only", len(seq.b))
		}
	})
}

// TestRunIterSockDestroy runs an iter/tcp program that destroys the sockets
// of one local port, over a list of sockets.
func TestRunIterSockDestroy(t *testing.T) {
	eachIterKernel(t, "tcp", func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter) {
		probe, err := k.Alloc("sock_common")
		if err != nil {
			t.Fatal(err)
		}
		portOff, err := probe.Offset("skc_num")
		if err != nil {
			t.Fatal(err)
		}
		port := int16(portOff)
		prog := []ebpf.Instruction{
			ebpf.LdxDW(ebpf.R1, ebpf.R1, 8),
			ebpf.JeqImm(ebpf.R1, 0, 5),
			ebpf.LdxH(ebpf.R2, ebpf.R1, port),
			ebpf.JneImm(ebpf.R2, 8080, 3),
			{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 0},
			ebpf.Mov64Reg(ebpf.R0, ebpf.R0),
			ebpf.Exit(),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		}
		vm, err := ebpf.New(prog, ebpf.WithExterns([]ebpf.Extern{{Name: "bpf_sock_destroy", Kind: ebpf.ExternKfunc}}))
		if err != nil {
			t.Fatal(err)
		}
		var socks []*ctx.Socket
		var objs []uint64
		for _, p := range []uint16{80, 8080, 9090} {
			o, err := k.Alloc("sock_common")
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Set("skc_num", uint64(p)); err != nil {
				t.Fatal(err)
			}
			socks = append(socks, &ctx.Socket{Protocol: ctx.ProtoTCP, LocalPort: p, Addr: o.Addr()})
			objs = append(objs, o.Addr())
		}
		env := &ctx.Env{Kernel: k.Memory(), Sockets: socks}
		if err := vm.RunIter(it, env, "sk_common", objs); err != nil {
			t.Fatal(err)
		}
		for i, want := range []bool{false, true, false} {
			if got := socks[i].Destroyed(); got != want {
				t.Errorf("socket on port %d: Destroyed = %v, want %v", socks[i].LocalPort, got, want)
			}
		}
	})
}

// TestIterSocketCookie runs an iter/tcp program that writes the result of
// bpf_get_socket_cookie of each socket: the Cookie of the Socket with that
// address, 0 for an unknown one.
func TestIterSocketCookie(t *testing.T) {
	eachIterKernel(t, "tcp", func(t *testing.T, s *btf.Spec, k *ctx.Kernel, it *ctx.Iter) {
		prog := []ebpf.Instruction{
			ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
			ebpf.LdxDW(ebpf.R1, ebpf.R6, 8),
			ebpf.JeqImm(ebpf.R1, 0, 7),
			ebpf.CallImm(ebpf.HelperGetSocketCookie),
			ebpf.StxDW(ebpf.R10, ebpf.R0, -8),
			ebpf.Mov64Imm(ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -8),
			ebpf.Mov64Imm(ebpf.R3, 8),
			ebpf.CallImm(ebpf.HelperSeqWrite),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		}
		vm, err := ebpf.New(prog)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := k.Alloc("sock_common")
		b, _ := k.Alloc("sock_common")
		seq := &recordBuffer{}
		env := &ctx.Env{Kernel: k.Memory(), Seq: seq, Sockets: []*ctx.Socket{{Protocol: ctx.ProtoTCP, Addr: a.Addr(), Cookie: 0x1234}}}
		if err := vm.RunIter(it, env, "sk_common", []uint64{a.Addr(), b.Addr()}); err != nil {
			t.Fatal(err)
		}
		if len(seq.b) != 16 || binary.LittleEndian.Uint64(seq.b) != 0x1234 || binary.LittleEndian.Uint64(seq.b[8:]) != 0 {
			t.Errorf("cookies = %x, want 0x1234 and 0", seq.b)
		}
	})
}
