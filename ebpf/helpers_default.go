package ebpf

import (
	"io"
	"math/rand/v2"
	"strconv"
	"sync"
	"time"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// MaxTailCalls is the maximum number of tail calls in one run
// (MAX_TAIL_CALL_CNT in the kernel).
const MaxTailCalls = 33

// Linux errno values returned by helpers (negated).
const (
	eNOENT  = 2
	eFAULT  = 14
	eINVAL  = 22
	e2BIG   = 7
	eNOTSUP = 95
)

func negErrno(e int) uint64 { return uint64(-int64(e)) }

type helperConfig struct {
	clock func() uint64
	trace io.Writer
	rand  func() uint32
}

// HelperOption configures [DefaultHelpers].
type HelperOption func(*helperConfig)

// WithClock sets the time source of bpf_ktime_get_ns, in nanoseconds. The
// default is a monotonic clock starting near zero when the package is
// initialised.
func WithClock(f func() uint64) HelperOption {
	return func(c *helperConfig) { c.clock = f }
}

// WithTraceWriter sets where bpf_trace_printk output goes. The default
// discards it. Writes from concurrent runs are not serialised by the
// library; use a writer that is safe for concurrent use.
func WithTraceWriter(w io.Writer) HelperOption {
	return func(c *helperConfig) { c.trace = w }
}

// WithRand sets the source of bpf_get_prandom_u32. The default is
// [math/rand/v2.Uint32].
func WithRand(f func() uint32) HelperOption {
	return func(c *helperConfig) { c.rand = f }
}

var epoch = time.Now()

// defaultHelpers is used by VMs created without [WithHelpers].
var defaultHelpers = DefaultHelpers()

// DefaultHelpers returns a new set with the helpers of the Linux numbering
// that make sense for a userspace interpreter:
//
//	 1 bpf_map_lookup_elem   pointer to a map-value region, or 0
//	 2 bpf_map_update_elem   0 or -errno (kernel/bpf/hashtab.c, arraymap.c)
//	 3 bpf_map_delete_elem   0 or -errno
//	 5 bpf_ktime_get_ns      monotonic nanoseconds
//	 6 bpf_trace_printk      printf subset, at most 3 arguments
//	 7 bpf_get_prandom_u32
//	 8 bpf_get_smp_processor_id  always 0
//	12 bpf_tail_call         see below
//	14 bpf_get_current_pid_tgid  always 0
//
// The map helpers take a map handle (LD_IMM64 with [PseudoMapFD], see
// [WithMaps]) and pointers to key and value memory of the sizes the map
// declares; a pointer that cannot be read fails the run with
// [bpf.ErrOutOfBounds]. map_lookup_elem maps the value into the guest, so
// stores and atomics through the returned pointer modify the map. A run can
// map at most 256 distinct values ([ErrRegionLimit]).
//
// bpf_tail_call(ctx, prog_array, index) follows kernel/bpf/core.c
// (___bpf_prog_run, JMP_TAIL_CALL): if index is in range, the entry holds an
// *[VM] and fewer than [MaxTailCalls] tail calls have happened, the current
// program is replaced by that program, which starts at instruction 0 with r1
// equal to ctx and zeroed other registers, the same stack frame 0 (its
// contents are kept) and the same instruction budget. Any bpf-to-bpf frames
// of the caller are discarded. Otherwise the helper fails and execution
// continues with the next instruction, r0 holding -ENOENT (empty slot or
// index out of range), -E2BIG (limit reached) or -EINVAL (entry is not a
// *[VM]).
func DefaultHelpers(opts ...HelperOption) *HelperSet {
	cfg := helperConfig{
		clock: func() uint64 { return uint64(time.Since(epoch)) },
		trace: io.Discard,
		rand:  rand.Uint32,
	}
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	h := NewHelperSet()
	h.Register(HelperMapLookupElem, helperMapLookup)
	h.Register(HelperMapUpdateElem, helperMapUpdate)
	h.Register(HelperMapDeleteElem, helperMapDelete)
	h.Register(HelperKtimeGetNS, func(*Call) (uint64, error) { return cfg.clock(), nil })
	h.Register(HelperTracePrintk, func(c *Call) (uint64, error) { return helperTracePrintk(c, cfg.trace) })
	h.Register(HelperGetPrandomU32, func(*Call) (uint64, error) { return uint64(cfg.rand()), nil })
	h.Register(HelperGetSMPProcessorID, func(*Call) (uint64, error) { return 0, nil })
	h.Register(HelperTailCall, helperTailCall)
	h.Register(HelperGetCurrentPidTgid, func(*Call) (uint64, error) { return 0, nil })
	return h
}

func helperMapLookup(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	key, err := c.Bytes(c.R2, uint64(mp.KeySize()))
	if err != nil {
		return 0, err
	}
	v := mp.Lookup(key)
	if v == nil {
		return 0, nil
	}
	return c.MapValue(v)
}

func helperMapUpdate(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	key, err := c.Bytes(c.R2, uint64(mp.KeySize()))
	if err != nil {
		return 0, err
	}
	val, err := c.Bytes(c.R3, uint64(mp.ValueSize()))
	if err != nil {
		return 0, err
	}
	return negErrno(maps.Errno(mp.Update(key, val, c.R4))), nil
}

func helperMapDelete(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	key, err := c.Bytes(c.R2, uint64(mp.KeySize()))
	if err != nil {
		return 0, err
	}
	return negErrno(maps.Errno(mp.Delete(key))), nil
}

func helperTailCall(c *Call) (uint64, error) {
	mp, err := c.Map(c.R2)
	if err != nil {
		return 0, err
	}
	pa, ok := mp.(*maps.ProgArray)
	if !ok {
		return negErrno(eINVAL), nil
	}
	if c.m.tailCalls >= MaxTailCalls {
		return negErrno(e2BIG), nil
	}
	e := pa.Get(uint32(c.R3))
	if e == nil {
		return negErrno(eNOENT), nil
	}
	target, ok := e.(*VM)
	if !ok || target == nil {
		return negErrno(eINVAL), nil
	}
	c.m.tailCalls++
	c.act = actTail
	c.tail = target
	return 0, nil
}

// traceBufs recycles the output buffers of bpf_trace_printk.
var traceBufs = sync.Pool{New: func() any { b := make([]byte, 0, 256); return &b }}

// helperTracePrintk implements bpf_trace_printk: r1 format, r2 its size
// including the NUL, r3 to r5 arguments. It returns the number of bytes
// written or -errno.
func helperTracePrintk(c *Call, w io.Writer) (uint64, error) {
	if c.R2 == 0 || c.R2 > 1024 {
		return negErrno(eINVAL), nil
	}
	f, err := c.Bytes(c.R1, c.R2)
	if err != nil {
		return 0, err
	}
	if f[len(f)-1] != 0 {
		return negErrno(eINVAL), nil
	}
	bp := traceBufs.Get().(*[]byte)
	out, errno, err := formatTrace((*bp)[:0], c, f[:len(f)-1], [3]uint64{c.R3, c.R4, c.R5})
	var ret uint64
	switch {
	case err != nil:
	case errno != 0:
		ret = negErrno(errno)
	default:
		_, err = w.Write(out)
		ret = uint64(len(out))
	}
	if cap(out) <= 4096 {
		*bp = out[:0]
		traceBufs.Put(bp)
	}
	if err != nil {
		return 0, err
	}
	return ret, nil
}

// formatTrace appends the expansion of a bpf_trace_printk format to out.
// Supported conversions are %d %i %u %x %X %p %s %c and %% with the length
// modifiers l, ll, z and optional '-' and '0' flags and a width; with no
// modifier an integer is 32 bits wide. More than three conversions, or an
// unknown one, yield -EINVAL. On a non-zero errno the output is meaningless.
func formatTrace(out []byte, c *Call, f []byte, args [3]uint64) ([]byte, int, error) {
	var num [24]byte // fits any 64-bit integer, "0x" and 16 hex digits
	next := 0
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			out = append(out, f[i])
			continue
		}
		i++
		var left, zero bool
	flags:
		for ; i < len(f); i++ {
			switch f[i] {
			case '-':
				left = true
			case '0':
				zero = true
			default:
				break flags
			}
		}
		width := 0
		for ; i < len(f) && f[i] >= '0' && f[i] <= '9'; i++ {
			width = width*10 + int(f[i]-'0')
			if width > 64 {
				return out, eINVAL, nil
			}
		}
		long := 0
		for ; i < len(f) && (f[i] == 'l' || f[i] == 'z'); i++ {
			long++
		}
		if i >= len(f) {
			return out, eINVAL, nil
		}
		verb := f[i]
		if verb == '%' && long == 0 {
			out = append(out, '%')
			continue
		}
		if next >= len(args) {
			return out, eINVAL, nil
		}
		a := args[next]
		next++
		wide := long > 0
		var s []byte
		switch verb {
		case 'd', 'i':
			if wide {
				s = strconv.AppendInt(num[:0], int64(a), 10)
			} else {
				s = strconv.AppendInt(num[:0], int64(int32(a)), 10)
			}
		case 'u', 'x', 'X':
			if !wide {
				a = uint64(uint32(a))
			}
			base := 10
			if verb != 'u' {
				base = 16
			}
			s = strconv.AppendUint(num[:0], a, base)
			if verb == 'X' {
				for j, ch := range s {
					if ch >= 'a' && ch <= 'f' {
						s[j] = ch - 32
					}
				}
			}
		case 'p':
			s = strconv.AppendUint(append(num[:0], '0', 'x'), a, 16)
		case 'c':
			s = append(num[:0], byte(a))
		case 's':
			str, err := c.CString(a, 4096)
			if err != nil {
				return out, eFAULT, nil
			}
			s = str
		default:
			return out, eINVAL, nil
		}
		pad := max(width-len(s), 0)
		switch {
		case pad == 0:
			out = append(out, s...)
		case left:
			out = appendRepeat(append(out, s...), ' ', pad)
		case zero && verb != 's':
			if len(s) > 0 && s[0] == '-' {
				out = append(out, '-')
				s = s[1:]
			}
			out = append(appendRepeat(out, '0', pad), s...)
		default:
			out = append(appendRepeat(out, ' ', pad), s...)
		}
	}
	return out, 0, nil
}

func appendRepeat(b []byte, c byte, n int) []byte {
	for ; n > 0; n-- {
		b = append(b, c)
	}
	return b
}
