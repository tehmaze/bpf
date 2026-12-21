package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"syscall"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the helpers in helpers_tracing_misc.go.
const (
	// HelperProbeWriteUser is bpf_probe_write_user(dst, src, len).
	HelperProbeWriteUser int32 = 36

	// HelperSeqPrintf is bpf_seq_printf(m, fmt, fmt_size, data, data_len).
	HelperSeqPrintf int32 = 126

	// HelperSeqWrite is bpf_seq_write(m, data, len).
	HelperSeqWrite int32 = 127

	// HelperImaInodeHash is bpf_ima_inode_hash(inode, dst, size).
	HelperImaInodeHash int32 = 161

	// HelperGetFuncArg is bpf_get_func_arg(ctx, n, value).
	HelperGetFuncArg int32 = 183

	// HelperGetFuncRet is bpf_get_func_ret(ctx, value).
	HelperGetFuncRet int32 = 184

	// HelperGetFuncArgCnt is bpf_get_func_arg_cnt(ctx).
	HelperGetFuncArgCnt int32 = 185

	// HelperImaFileHash is bpf_ima_file_hash(file, dst, size).
	HelperImaFileHash int32 = 193
)

// Linux errno values of the helpers in this file, negated on return.
const (
	errnoIO       = 5
	errnoOverflow = 75
)

func init() {
	registrars = append(registrars, registerTracingMiscHelpers)
	addProtos(
		HelperProto{ID: HelperProbeWriteUser, Name: "probe_write_user", GPLOnly: true, Args: [5]ArgKind{ArgAnything, ArgPtrToMem, ArgConstSize}},
		HelperProto{ID: HelperSeqPrintf, Name: "seq_printf", Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToMem, ArgConstSize, ArgPtrToMemOrNull, ArgConstSizeOrZero}},
		HelperProto{ID: HelperSeqWrite, Name: "seq_write", Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToMem, ArgConstSizeOrZero}},
		HelperProto{ID: HelperImaInodeHash, Name: "ima_inode_hash", GPLOnly: true, Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToUninitMem, ArgConstSizeOrZero}},
		HelperProto{ID: HelperImaFileHash, Name: "ima_file_hash", GPLOnly: true, Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToUninitMem, ArgConstSizeOrZero}},
		HelperProto{ID: HelperGetFuncArg, Name: "get_func_arg", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToLong}},
		HelperProto{ID: HelperGetFuncRet, Name: "get_func_ret", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToLong}},
		HelperProto{ID: HelperGetFuncArgCnt, Name: "get_func_arg_cnt", Args: [5]ArgKind{ArgPtrToCtx}},
	)
}

// registerTracingMiscHelpers installs the helpers of tracing programs that
// the other helper files leave out.
//
//	183 bpf_get_func_arg       value of argument n of a [ctx.Tracing]
//	                           context: 0, or -EINVAL for n at or above the
//	                           argument count (5.17)
//	184 bpf_get_func_ret       the return value of an fexit or fmod_ret
//	                           [ctx.Tracing] context: 0, or -EOPNOTSUPP for
//	                           a context without one (5.17)
//	185 bpf_get_func_arg_cnt   the number of arguments (5.17)
//
// Without a Tracing context the count is 0, bpf_get_func_arg fails with
// -EINVAL and bpf_get_func_ret with -EOPNOTSUPP. The kernel keeps the count
// at ctx-8; here the helpers ask the context, see [ctx.Tracing].
//
//	36 bpf_probe_write_user    copies len bytes to Env.User: 0, or -EFAULT
//	                           with nothing written when a byte is unmapped
//	                           or Env.User is nil (4.19)
//	193 bpf_ima_file_hash      Env.IMAHash(file): copies min(size, digest
//	                           length) bytes of the digest to dst and returns
//	                           the hash algorithm; -EOPNOTSUPP without
//	                           IMAHash or when it fails (an error holding a
//	                           syscall.Errno gives that errno instead); dst
//	                           is zeroed on failure (5.18)
//	161 bpf_ima_inode_hash     as 193, for an inode (5.11)
//	126 bpf_seq_printf         formats like bpf_snprintf (same conversions,
//	                           same limits) and writes the text to Env.Seq:
//	                           0, -EINVAL for a data_len that is not a
//	                           multiple of 8, above 96 (from 5.15; 5.10
//	                           takes more) for a format whose
//	                           last byte, fmt_size-1, is not a NUL, and for
//	                           the format errors of bpf_snprintf, -E2BIG for
//	                           a thirteenth conversion, -EOVERFLOW when
//	                           the write fails with [ctx.ErrSeqOverflow],
//	                           -EIO for another error, -EOPNOTSUPP without
//	                           Seq (5.8)
//	127 bpf_seq_write          writes the bytes to Env.Seq: 0, -EOVERFLOW
//	                           when it fails with [ctx.ErrSeqOverflow], -EIO
//	                           for another error, -EOPNOTSUPP without Seq
//	                           (5.8)
//
// The kernel refuses bpf_probe_write_user with -EPERM from interrupt
// context, in a kernel thread and in an exiting task; the interpreter has
// no such state and always writes. The ima helpers also depend on the IMA
// policy of the machine, which IMAHash stands in for. bpf_seq_write's first
// argument, the seq_file, is not looked at.
func registerTracingMiscHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperGetFuncArgCnt, func(c *Call) (uint64, error) {
		if t, ok := c.Context().(*ctx.Tracing); ok {
			return uint64(t.NumArgs()), nil
		}
		return 0, nil
	})
	h.Register(HelperGetFuncArg, func(c *Call) (uint64, error) {
		t, ok := c.Context().(*ctx.Tracing)
		if !ok || c.R2 >= uint64(t.NumArgs()) {
			return negErrno(eINVAL), nil
		}
		out, err := c.WritableBytes(c.R3, 8)
		if err != nil {
			return 0, err
		}
		putU64(out, t.Arg(int(c.R2)))
		return 0, nil
	})
	h.Register(HelperGetFuncRet, func(c *Call) (uint64, error) {
		t, ok := c.Context().(*ctx.Tracing)
		if !ok {
			return negErrno(eNOTSUP), nil
		}
		ret, has := t.Ret()
		if !has {
			return negErrno(eNOTSUP), nil
		}
		out, err := c.WritableBytes(c.R2, 8)
		if err != nil {
			return 0, err
		}
		putU64(out, ret)
		return 0, nil
	})
	h.Register(HelperProbeWriteUser, helperProbeWriteUser)
	h.Register(HelperImaFileHash, helperImaHash)
	h.Register(HelperImaInodeHash, helperImaHash)
	h.Register(HelperSeqWrite, helperSeqWrite)
	h.Register(HelperSeqPrintf, helperSeqPrintf)
}

func putU64(b []byte, v uint64) {
	putU32(b, uint32(v))
	putU32(b[4:], uint32(v>>32))
}

// helperProbeWriteUser implements bpf_probe_write_user(dst, src, len).
func helperProbeWriteUser(c *Call) (uint64, error) {
	size := uint64(uint32(c.R3))
	src, err := c.Bytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	if size == 0 {
		return 0, nil
	}
	if c.Env().User.Write(c.R1, src) != nil {
		return negErrno(eFAULT), nil
	}
	return 0, nil
}

// helperImaHash implements bpf_ima_file_hash and bpf_ima_inode_hash
// (file or inode, dst, size).
func helperImaHash(c *Call) (uint64, error) {
	size := uint64(uint32(c.R3))
	dst, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	f := c.Env().IMAHash
	if f == nil {
		clear(dst)
		return negErrno(eNOTSUP), nil
	}
	algo, digest, err := f(c.R1)
	if err != nil {
		clear(dst)
		var en syscall.Errno
		if errors.As(err, &en) && en != 0 {
			return negErrno(int(en)), nil
		}
		return negErrno(eNOTSUP), nil
	}
	clear(dst)
	copy(dst, digest)
	return uint64(algo), nil
}

// helperSeqWrite implements bpf_seq_write(m, data, len).
func helperSeqWrite(c *Call) (uint64, error) {
	data, err := c.Bytes(c.R2, uint64(uint32(c.R3)))
	if err != nil {
		return 0, err
	}
	w := c.Env().Seq
	if w == nil {
		return negErrno(eNOTSUP), nil
	}
	if len(data) == 0 {
		return 0, nil
	}
	return seqResult(w, data), nil
}

// seqPrintfMax bounds the text of one bpf_seq_printf call, as the kernel's
// seq_file buffer bounds it.
const seqPrintfMax = 1 << 20

// seqPrintfLimited reports whether the modelled kernel refuses a data_len
// above 96: Linux 5.15 and later, or an unversioned context.
func seqPrintfLimited(c *Call) bool {
	v := kernelOf(c)
	return v.IsZero() || v.Compare(bpf.KernelVersion{Major: 5, Minor: 15}) >= 0
}

// helperSeqPrintf implements bpf_seq_printf(m, fmt, fmt_size, data, data_len).
// The seq_file m is not looked at; the text goes to Env.Seq.
func helperSeqPrintf(c *Call) (uint64, error) {
	dataLen := uint64(uint32(c.R5))
	// Kernels before 5.15 accept a data_len above 96 (observed with 104 on
	// 5.10; the releases between are untested).
	tooLong := dataLen > maxPrintfArgs*8 && seqPrintfLimited(c)
	if dataLen%8 != 0 || tooLong || (dataLen != 0 && c.R4 == 0) {
		return negErrno(eINVAL), nil
	}
	f, err := c.Bytes(c.R2, uint64(uint32(c.R3)))
	if err != nil {
		return 0, err
	}
	if len(f) == 0 || f[len(f)-1] != 0 {
		return negErrno(eINVAL), nil
	}
	f = f[:bytes.IndexByte(f, 0)]
	data, err := c.Bytes(c.R4, dataLen)
	if err != nil {
		return 0, err
	}
	args := make([]uint64, dataLen/8)
	for i := range args {
		args[i] = binary.NativeEndian.Uint64(data[8*i:])
	}
	out := printfOut{limit: seqPrintfMax}
	if errno := formatPrintf(&out, c, f, args); errno != 0 {
		return negErrno(errno), nil
	}
	w := c.Env().Seq
	if w == nil {
		return negErrno(eNOTSUP), nil
	}
	if len(out.buf) == 0 {
		return 0, nil
	}
	return seqResult(w, out.buf), nil
}

func seqResult(w io.Writer, data []byte) uint64 {
	switch _, err := w.Write(data); {
	case err == nil:
		return 0
	case errors.Is(err, ctx.ErrSeqOverflow):
		return negErrno(errnoOverflow)
	default:
		return negErrno(errnoIO)
	}
}
