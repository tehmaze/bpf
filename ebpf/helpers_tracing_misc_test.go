package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestTracingContextRun(t *testing.T) {
	// r0 = arg1 + (get_func_arg(ctx, 0) + get_func_arg_cnt()) * 1000,
	// where the helper gets the value into fp-8.
	insns := prog(
		movX(R6, R1),
		ldx(SizeDW, R7, R6, 8),
		movX(R1, R6),
		movK(R2, 0),
		movX(R3, R10),
		alu64K(ALUAdd, R3, -8),
		callH(HelperGetFuncArg),
		ldx(SizeDW, R8, R10, -8),
		movX(R1, R6),
		callH(HelperGetFuncArgCnt),
		alu64X(ALUAdd, R0, R8),
		alu64K(ALUMul, R0, 1000),
		alu64X(ALUAdd, R0, R7),
		exit(),
	)
	got := runWith(t, insns, ctx.NewTracing([]uint64{5, 7}, 0, false), nil)
	if want := uint64((5+2)*1000 + 7); got != want {
		t.Errorf("= %d, want %d", got, want)
	}
}

func TestTracingContextRefusesBadLoads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		insns []Instruction
	}{
		{"past the arguments", prog(ldx(SizeDW, R0, R1, 16), exit())},
		{"return value of fentry", prog(ldx(SizeDW, R0, R1, 8), exit())},
		{"narrow load", prog(ldx(SizeW, R0, R1, 0), exit())},
		{"store", prog(st(SizeDW, R1, 0, 1), movK(R0, 0), exit())},
	} {
		vm, err := New(tc.insns)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(ctx.NewTracing([]uint64{1}, 9, false), nil); err == nil {
			t.Errorf("%s: ran", tc.name)
		}
	}
	// The same load of the return value works for fexit.
	vm, _ := New(prog(ldx(SizeDW, R0, R1, 8), exit()))
	got, err := vm.RunContext(ctx.NewTracing([]uint64{1}, 9, true), nil)
	if err != nil || got != 9 {
		t.Errorf("fexit return load = %d, %v; want 9", got, err)
	}
}

func TestGetFuncHelpers(t *testing.T) {
	fentry := ctx.NewTracing([]uint64{10, 20, 30}, 0, false)
	fexit := ctx.NewTracing([]uint64{10, 20, 30}, 0xdead, true)
	for _, tc := range []struct {
		name string
		c    ctx.Context
		id   int32
		args []uint64 // R2, R3; R3 is replaced by the buffer
		want uint64
		out  uint64
	}{
		{"arg_cnt", fentry, HelperGetFuncArgCnt, nil, 3, 0},
		{"arg_cnt without tracing context", nil, HelperGetFuncArgCnt, nil, 0, 0},
		{"arg 0", fentry, HelperGetFuncArg, []uint64{0}, 0, 10},
		{"arg 2", fexit, HelperGetFuncArg, []uint64{2}, 0, 30},
		{"arg at count", fexit, HelperGetFuncArg, []uint64{3}, negE(eINVAL), 0},
		{"arg far out", fentry, HelperGetFuncArg, []uint64{1 << 40}, negE(eINVAL), 0},
		{"arg without tracing context", nil, HelperGetFuncArg, []uint64{0}, negE(eINVAL), 0},
		{"ret of fexit", fexit, HelperGetFuncRet, nil, 0, 0xdead},
		{"ret of fentry", fentry, HelperGetFuncRet, nil, negE(eNOTSUP), 0},
		{"ret without tracing context", nil, HelperGetFuncRet, nil, negE(eNOTSUP), 0},
	} {
		r := newTraceRun(t, nil, tc.c, 8)
		var got uint64
		switch tc.id {
		case HelperGetFuncArg:
			got = r.call(tc.id, 0, tc.args[0], r.ptr)
		case HelperGetFuncRet:
			got = r.call(tc.id, 0, r.ptr)
		default:
			got = r.call(tc.id, 0)
		}
		out := uint64(0)
		for i := 7; i >= 0; i-- {
			out = out<<8 | uint64(r.buf[i])
		}
		if got != tc.want || out != tc.out {
			t.Errorf("%s: = %#x, value %#x; want %#x, %#x", tc.name, got, out, tc.want, tc.out)
		}
	}
}

func TestProbeWriteUser(t *testing.T) {
	user := &ctx.Memory{}
	page := make([]byte, 8)
	if err := user.Map(0x7000, page); err != nil {
		t.Fatal(err)
	}
	env := &ctx.Env{User: user}
	r := newTraceRun(t, env, nil, 4)
	copy(r.buf, "abcd")
	for _, tc := range []struct {
		name string
		env  *ctx.Env
		dst  uint64
		n    uint64
		want uint64
		page string
	}{
		{"inside", env, 0x7002, 4, 0, "\x00\x00abcd\x00\x00"},
		{"runs off the page", env, 0x7006, 4, negE(eFAULT), "\x00\x00abcd\x00\x00"},
		{"unmapped", env, 0x9000, 4, negE(eFAULT), "\x00\x00abcd\x00\x00"},
		{"null", env, 0, 4, negE(eFAULT), "\x00\x00abcd\x00\x00"},
		{"zero length", env, 0x9000, 0, 0, "\x00\x00abcd\x00\x00"},
	} {
		if got := r.call(HelperProbeWriteUser, tc.dst, r.ptr, tc.n); got != tc.want {
			t.Errorf("%s: = %#x, want %#x", tc.name, got, tc.want)
		}
		if string(page) != tc.page {
			t.Errorf("%s: page = %q, want %q", tc.name, page, tc.page)
		}
	}
	noUser := newTraceRun(t, nil, nil, 4)
	if got := noUser.call(HelperProbeWriteUser, 0x7000, noUser.ptr, 4); got != negE(eFAULT) {
		t.Errorf("no user memory: %#x", got)
	}
}

func TestImaHash(t *testing.T) {
	digest := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	var asked uint64
	env := &ctx.Env{IMAHash: func(file uint64) (int, []byte, error) {
		asked = file
		switch file {
		case 1:
			return 4, digest, nil
		case 2:
			return 0, nil, errors.New("not measured")
		}
		return 0, nil, syscall.EINVAL
	}}
	for _, id := range []int32{HelperImaFileHash, HelperImaInodeHash} {
		for _, tc := range []struct {
			name string
			env  *ctx.Env
			file uint64
			size uint64
			want uint64
			out  []byte
		}{
			{"full", env, 1, 8, 4, digest},
			{"roomy buffer", env, 1, 12, 4, append(append([]byte(nil), digest...), 0, 0, 0, 0)},
			{"short buffer", env, 1, 3, 4, digest[:3]},
			{"not measured", env, 2, 8, negE(eNOTSUP), make([]byte, 8)},
			{"errno from the callback", env, 3, 8, negE(eINVAL), make([]byte, 8)},
			{"no IMA", &ctx.Env{}, 1, 8, negE(eNOTSUP), make([]byte, 8)},
		} {
			r := newTraceRun(t, tc.env, nil, int(tc.size))
			for i := range r.buf {
				r.buf[i] = 0xff
			}
			got := r.call(id, tc.file, r.ptr, tc.size)
			if got != tc.want || !bytes.Equal(r.buf, tc.out) {
				t.Errorf("helper %d %s: = %#x, %v; want %#x, %v", id, tc.name, got, r.buf, tc.want, tc.out)
			}
			if tc.env == env && asked != tc.file {
				t.Errorf("helper %d %s: callback asked for %d", id, tc.name, asked)
			}
		}
	}
}

// TestImaPrototypes guards the size argument of the IMA hash helpers. Every
// kernel that has them refuses a zero-length buffer, so the size must be a
// known value above zero (ArgConstSize), not a size that may be zero.
func TestImaPrototypes(t *testing.T) {
	for _, id := range []int32{HelperImaInodeHash, HelperImaFileHash} {
		p, ok := HelperPrototype(id)
		if !ok {
			t.Errorf("no prototype for helper %d", id)
			continue
		}
		if p.Args[2] != ArgConstSize {
			t.Errorf("helper %d size argument = %v, want ArgConstSize", id, p.Args[2])
		}
	}
}

type overflowWriter struct {
	buf   bytes.Buffer
	limit int
	err   error
}

func (w *overflowWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, w.err
	}
	return w.buf.Write(p)
}

func TestSeqWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		seq  func() *overflowWriter
		want []uint64
		out  string
	}{
		{"fits", func() *overflowWriter { return &overflowWriter{limit: 16} }, []uint64{0, 0}, "abcdabcd"},
		{"second write overflows", func() *overflowWriter { return &overflowWriter{limit: 6, err: ctx.ErrSeqOverflow} }, []uint64{0, negE(errnoOverflow)}, "abcd"},
		{"other error", func() *overflowWriter { return &overflowWriter{limit: 0, err: errors.New("disk")} }, []uint64{negE(errnoIO), negE(errnoIO)}, ""},
	} {
		w := tc.seq()
		r := newTraceRun(t, &ctx.Env{Seq: w}, nil, 4)
		copy(r.buf, "abcd")
		for i, want := range tc.want {
			if got := r.call(HelperSeqWrite, 0, r.ptr, 4); got != want {
				t.Errorf("%s: write %d = %#x, want %#x", tc.name, i, got, want)
			}
		}
		if w.buf.String() != tc.out {
			t.Errorf("%s: seq = %q, want %q", tc.name, w.buf.String(), tc.out)
		}
	}
	r := newTraceRun(t, nil, nil, 4)
	if got := r.call(HelperSeqWrite, 0, r.ptr, 4); got != negE(eNOTSUP) {
		t.Errorf("no Seq: %#x", got)
	}
}

func TestSeqPrintf(t *testing.T) {
	const (
		dataOff = 32
		strOff  = 192
	)
	tests := []struct {
		name    string
		fmt     string
		args    []uint64 // a value of 1<<62 stands for the pointer to the string
		fmtSize int      // 0: len(fmt)+1
		dataLen int      // 0: 8*len(args)
		seq     *overflowWriter
		want    int64
		out     string
	}{
		{name: "integers", fmt: "%d %u %x %%", args: []uint64{^uint64(41), 7, 255}, want: 0, out: "-42 7 ff %"},
		{name: "string", fmt: "pid=%s;", args: []uint64{1 << 62}, want: 0, out: "pid=init;"},
		{name: "long modifier", fmt: "%llu", args: []uint64{1 << 40}, want: 0, out: "1099511627776"},
		{name: "plain text", fmt: "no args\n", want: 0, out: "no args\n"},
		{name: "empty", fmt: "", want: 0, out: ""},
		{name: "unknown conversion", fmt: "%q", args: []uint64{1}, want: -22},
		{name: "too few arguments", fmt: "%d %d", args: []uint64{1}, want: -22},
		{name: "data length not a multiple of 8", fmt: "%d", args: []uint64{1}, dataLen: 12, want: -22},
		{name: "data length above 96", fmt: "x", args: make([]uint64, 13), want: -22},
		{name: "format without NUL", fmt: "ab", fmtSize: 2, want: -22},
		{name: "overflow", fmt: "abcdefgh", seq: &overflowWriter{limit: 4, err: ctx.ErrSeqOverflow}, want: -errnoOverflow},
		{name: "other write error", fmt: "abc", seq: &overflowWriter{err: errors.New("disk")}, want: -errnoIO},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.seq
			if w == nil {
				w = &overflowWriter{limit: 1 << 10}
			}
			r := newTraceRun(t, &ctx.Env{Seq: w}, nil, 256)
			copy(r.buf, tc.fmt)
			copy(r.buf[strOff:], "init")
			for i, a := range tc.args {
				if a == 1<<62 {
					a = r.ptr + strOff
				}
				binary.NativeEndian.PutUint64(r.buf[dataOff+8*i:], a)
			}
			fmtSize := uint64(len(tc.fmt) + 1)
			if tc.fmtSize != 0 {
				fmtSize = uint64(tc.fmtSize)
			}
			dataLen := uint64(8 * len(tc.args))
			if tc.dataLen != 0 {
				dataLen = uint64(tc.dataLen)
			}
			data := r.ptr + dataOff
			if dataLen == 0 {
				data = 0
			}
			got := int64(r.call(HelperSeqPrintf, 0, r.ptr, fmtSize, data, dataLen))
			if got != tc.want {
				t.Errorf("result = %d, want %d", got, tc.want)
			}
			if tc.want == 0 && w.buf.String() != tc.out {
				t.Errorf("seq = %q, want %q", w.buf.String(), tc.out)
			}
		})
	}

	r := newTraceRun(t, nil, nil, 16)
	copy(r.buf, "x")
	if got := int64(r.call(HelperSeqPrintf, 0, r.ptr, 2, 0, 0)); got != -eNOTSUP {
		t.Errorf("without Seq: %d, want -EOPNOTSUPP", got)
	}
}

// versionedTracing is a tracing context that models a kernel release.
type versionedTracing struct {
	*ctx.Tracing
	v bpf.KernelVersion
}

func (c versionedTracing) KernelVersion() bpf.KernelVersion { return c.v }

// TestSeqPrintfDataLenLimit checks that releases before 5.15 take a data_len
// above 96 bytes, which Linux 5.10 does and later kernels refuse.
func TestSeqPrintfDataLenLimit(t *testing.T) {
	for _, tc := range []struct {
		v    bpf.KernelVersion
		want int64
	}{
		{bpf.KernelVersion{Major: 5, Minor: 10}, 0},
		{bpf.KernelVersion{Major: 5, Minor: 15}, -eINVAL},
		{bpf.KernelVersion{}, -eINVAL},
	} {
		c := versionedTracing{ctx.NewTracing(nil, 0, false), tc.v}
		r := newTraceRun(t, &ctx.Env{Seq: &overflowWriter{limit: 8}}, c, 256)
		copy(r.buf, "x")
		if got := int64(r.call(HelperSeqPrintf, 0, r.ptr, 2, r.ptr+32, 104)); got != tc.want {
			t.Errorf("kernel %v: data_len 104 = %d, want %d", tc.v, got, tc.want)
		}
	}
}
