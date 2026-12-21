package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the string helpers in helpers_str.go, matching enum
// bpf_func_id in the Linux UAPI.
const (
	// HelperStrtol is bpf_strtol(buf, buf_len, flags, res).
	HelperStrtol int32 = 105

	// HelperStrtoul is bpf_strtoul(buf, buf_len, flags, res).
	HelperStrtoul int32 = 106

	// HelperSnprintf is bpf_snprintf(str, str_size, fmt, data, data_len).
	HelperSnprintf int32 = 165

	// HelperStrncmp is bpf_strncmp(s1, s1_sz, s2).
	HelperStrncmp int32 = 182
)

const (
	// strtoxBaseMask is BPF_STRTOX_BASE_MASK, the bits of the flags of
	// bpf_strtol and bpf_strtoul that hold the base.
	strtoxBaseMask = 0x1f

	// maxPrintfArgs is MAX_BPRINTF_VARARGS, the most conversions of a
	// bpf_snprintf format.
	maxPrintfArgs = 12

	// printfStrMax is how many bytes of a string argument of bpf_snprintf
	// are used, the terminator included.
	printfStrMax = 512
)

// strtoxAnyCgroup is the first release in which every cgroup program type
// can call bpf_strtol and bpf_strtoul, and in which they store 0 in *res
// after an error.
var strtoxAnyCgroup = bpf.KernelVersion{Major: 6, Minor: 1}

func init() {
	registrars = append(registrars, registerStrHelpers)
}

// registerStrHelpers installs the string helpers into a default set.
//
// Kernel behaviour that the helpers follow:
//
//	182 bpf_strncmp(s1, s1_sz, s2)  Linux 5.17, every program type. s2 is a
//	    NUL-terminated string in a read-only map value. It compares at most
//	    s1_sz bytes as unsigned characters and stops at the first NUL, like
//	    the kernel's generic strncmp: 0 when equal, -1 when s1 sorts before
//	    s2 and 1 when it sorts after. The result is a signed 32-bit value
//	    sign-extended into r0. Architectures with an assembly strncmp
//	    return the byte difference instead.
//	105, 106 bpf_strtol, bpf_strtoul(buf, buf_len, flags, res)  Linux 5.2.
//	    Releases before 6.1 offer them to cgroup_sysctl programs only (the
//	    others fail to load with EINVAL); from 6.1 every cgroup program
//	    type can call them. They return the number of bytes consumed and
//	    store the number in *res (8 bytes). After an error from 6.1 *res
//	    is 0; before 6.1 it is left as it was. The oracle measured both
//	    on 5.4 to 7.3.
//	    The low five bits of flags are the base: 0, 8, 10 or 16; other
//	    bits or bases give -EINVAL, as does buf_len 0. Leading white space
//	    is consumed. bpf_strtol takes a minus sign; bpf_strtoul gives
//	    -EINVAL for one. A base of 0 reads "0x" followed by a hex digit as
//	    16, a leading 0 as 8 and anything else as 10; base 16 skips an
//	    optional "0x", so "0x" with no hex digit after it gives -EINVAL. No
//	    digits give
//	    -EINVAL, a value that does not fit 64 bits (strtoul) or a signed
//	    64-bit integer (strtol) gives -ERANGE. Parsing stops at the first
//	    byte that is no digit, a NUL included, or at buf_len.
//	165 bpf_snprintf(str, str_size, fmt, data, data_len)  Linux 5.13, every
//	    program type; see helperSnprintf.
//
// With [WithKernel] set to a release before 6.1, strtol and strtoul refuse
// every context but [ctx.Sysctl]. Otherwise the interpreter does not check
// the program type; the verifier does.
func registerStrHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperStrncmp, helperStrncmp)
	h.Register(HelperStrtol, func(c *Call) (uint64, error) { return helperStrtox(c, true) })
	h.Register(HelperStrtoul, func(c *Call) (uint64, error) { return helperStrtox(c, false) })
	h.Register(HelperSnprintf, helperSnprintf)
}

// helperStrncmp implements bpf_strncmp: r1 s1, r2 its size, r3 s2.
func helperStrncmp(c *Call) (uint64, error) {
	n := uint64(uint32(c.R2))
	if n == 0 {
		return 0, nil
	}
	s1, err := c.Bytes(c.R1, n)
	if err != nil {
		return 0, err
	}
	// Only the bytes up to the first NUL of s2 matter, so a string that is
	// longer than n bytes does not need its terminator in reach.
	s2, err := c.CString(c.R3, n+1)
	if err != nil {
		if s2, err = c.Bytes(c.R3, n); err != nil {
			return 0, err
		}
	}
	for i := range s1 {
		var b byte
		if i < len(s2) {
			b = s2[i]
		}
		if s1[i] != b {
			if s1[i] < b {
				return negErrno(1), nil
			}
			return 1, nil
		}
		if b == 0 {
			break
		}
	}
	return 0, nil
}

// helperStrtox implements bpf_strtol (signed) and bpf_strtoul: r1 buffer, r2
// its length, r3 flags, r4 the result.
func helperStrtox(c *Call, signed bool) (uint64, error) {
	k := c.m.vm.kver
	if _, ok := c.Context().(*ctx.Sysctl); !ok && !k.IsZero() && k.Compare(strtoxAnyCgroup) < 0 {
		return 0, fmt.Errorf("%w: bpf_strtol and bpf_strtoul are only for cgroup_sysctl programs before Linux %v", bpf.ErrInvalidProgram, strtoxAnyCgroup)
	}
	res, err := c.WritableBytes(c.R4, 8)
	if err != nil {
		return 0, err
	}
	n := uint64(uint32(c.R2))
	var buf []byte
	if n > 0 {
		if buf, err = c.Bytes(c.R1, n); err != nil {
			return 0, err
		}
	}
	used, val, errno := parseInteger(buf, c.R3, signed)
	if errno != 0 {
		// Before 6.1 the kernel leaves *res alone on an error.
		if k.IsZero() || k.Compare(strtoxAnyCgroup) >= 0 {
			clear(res)
		}
		return negErrno(errno), nil
	}
	binary.NativeEndian.PutUint64(res, val)
	return uint64(used), nil
}

// parseInteger parses the number at the start of buf as bpf_strtol (signed)
// or bpf_strtoul do. It returns the bytes used and the value, which for a
// signed parse is the two's complement of the integer, or an errno.
func parseInteger(buf []byte, flags uint64, signed bool) (used int, val uint64, errno int) {
	if len(buf) == 0 || flags&^strtoxBaseMask != 0 {
		return 0, 0, eINVAL
	}
	base := int(flags & strtoxBaseMask)
	if base != 0 && base != 8 && base != 10 && base != 16 {
		return 0, 0, eINVAL
	}
	i := 0
	for i < len(buf) && isSpace(buf[i]) {
		i++
	}
	neg := false
	if i < len(buf) && buf[i] == '-' {
		neg = true
		i++
	}
	if neg && !signed {
		return 0, 0, eINVAL
	}
	rest := buf[i:]
	hexPrefix := len(rest) >= 2 && rest[0] == '0' && (rest[1]|0x20) == 'x'
	switch {
	case base == 0 && hexPrefix && len(rest) >= 3 && isXDigit(rest[2]):
		base = 16
	case base == 0 && len(rest) > 0 && rest[0] == '0':
		base = 8
	case base == 0:
		base = 10
	}
	// A base 16 number skips "0x" even when no hex digit follows, which
	// then leaves no digits.
	if base == 16 && hexPrefix {
		i += 2
	}
	var v uint64
	digits := 0
	overflow := false
	for ; i < len(buf); i++ {
		d, ok := digitValue(buf[i])
		if !ok || d >= base {
			break
		}
		hi, lo := bits.Mul64(v, uint64(base))
		sum, carry := bits.Add64(lo, uint64(d), 0)
		if hi != 0 || carry != 0 {
			overflow = true
		}
		v = sum
		digits++
	}
	switch {
	case digits == 0:
		return 0, 0, eINVAL
	case overflow:
		return 0, 0, eRANGE
	case !signed:
		return i, v, 0
	case neg && v > 1<<63, !neg && v > math.MaxInt64:
		return 0, 0, eRANGE
	case neg:
		return i, -v, 0
	}
	return i, v, 0
}

func isSpace(b byte) bool { return b == ' ' || (b >= '\t' && b <= '\r') }

func isXDigit(b byte) bool {
	_, ok := digitValue(b)
	return ok && (b <= '9' || b|0x20 <= 'f')
}

func digitValue(b byte) (int, bool) {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0'), true
	case b|0x20 >= 'a' && b|0x20 <= 'z':
		return int(b|0x20-'a') + 10, true
	}
	return 0, false
}

// printfOut collects the output of a format. It keeps only the first limit
// bytes and counts the others, as vsnprintf does.
type printfOut struct {
	buf   []byte
	limit int
	total int
}

func (o *printfOut) write(b ...byte) { o.writeBytes(b) }

func (o *printfOut) writeBytes(b []byte) {
	o.total += len(b)
	if room := o.limit - len(o.buf); room > 0 {
		o.buf = append(o.buf, b[:min(room, len(b))]...)
	}
}

func (o *printfOut) repeat(ch byte, n int) {
	if n <= 0 {
		return
	}
	o.total += n
	if room := o.limit - len(o.buf); room > 0 {
		for range min(room, n) {
			o.buf = append(o.buf, ch)
		}
	}
}

var printfBufs = sync.Pool{New: func() any { b := make([]byte, 0, 256); return &b }}

// helperSnprintf implements bpf_snprintf: r1 output, r2 its size, r3 the
// format, r4 an array of u64 arguments, r5 its size in bytes.
//
// The format is a NUL-terminated string in a read-only map value. str may be
// NULL with a str_size of 0, and data NULL with a data_len of 0. data_len
// must be a multiple of 8 and at most 96, and data must not be NULL unless
// data_len is 0; otherwise the result is -EINVAL. Each conversion consumes
// one u64 of data. Fewer u64s than conversions give -EINVAL (the kernel's
// verifier refuses such a call at load time when it can see it); extra data is
// ignored, and a thirteenth conversion gives -E2BIG. The result is the length
// of the whole string plus one for the NUL. At most str_size bytes are
// written, the last of them a NUL, so a result above str_size means the
// output was cut; with a str_size of 0 nothing is written.
//
// Conversions, after "%" and optional flags from "0+- " and a width:
//
//	d i        signed decimal; "+" and " " put a sign before a positive number
//	u x X      unsigned decimal, lower and upper case hex, without prefix
//	c          one byte
//	s          the string the argument points to, read as kernel memory
//	pks, pus   as s, from kernel and user memory
//	p, px, pK  the pointer as 16 hex digits, without "0x"; with a width
//	           it is not zero-padded but padded with spaces
//	pS, ps, pB "0x" and the address in hex, as the kernel prints an address
//	           that kallsyms does not know
//	pi4, pI4   an IPv4 address that the argument points to: 4 bytes, as
//	           "1.2.3.4" for I and "001.002.003.004" for i
//	pi6, pI6   an IPv6 address, 16 bytes, as eight groups of four hex
//	           digits, separated by colons for I; pI6c prints the same
//	           uncompressed form
//	%          a percent sign, which takes no argument
//
// The integer conversions take the modifiers l and ll (64 bits); with none
// the argument is 32 bits. The modifiers h, hh and z are refused. A width
// pads with spaces, with zeros for the integers when the "0" flag is given
// and "-" does not left-align. Precision, "*", "#" and every other
// conversion give -EINVAL, as does a control byte in the format; bytes above
// 0x7f are copied, as Linux 6.1 to 6.18 and 7.0 to 7.3 do (5.15 and 6.19
// refuse such a format when the program is loaded). A string or address argument that cannot be read prints
// as an empty string, or zeros for the addresses; a string is cut after 511
// bytes. The kernel prints plain %p and %pK as a hash of the pointer that
// changes with every boot, which is not reproduced: here they print the
// pointer like %px does.
func helperSnprintf(c *Call) (uint64, error) {
	size := uint64(uint32(c.R2))
	dataLen := uint64(uint32(c.R5))
	if dataLen%8 != 0 || dataLen > maxPrintfArgs*8 || (dataLen != 0 && c.R4 == 0) {
		return negErrno(eINVAL), nil
	}
	var dst []byte
	if size > 0 {
		var err error
		if dst, err = c.WritableBytes(c.R1, size); err != nil {
			return 0, err
		}
	}
	f, err := c.CString(c.R3, 1<<20)
	if err != nil {
		return 0, err
	}
	data, err := c.Bytes(c.R4, dataLen)
	if err != nil {
		return 0, err
	}
	args := make([]uint64, dataLen/8)
	for i := range args {
		args[i] = binary.NativeEndian.Uint64(data[8*i:])
	}

	bp := printfBufs.Get().(*[]byte)
	out := printfOut{buf: (*bp)[:0], limit: max(int(min(size, 1<<30))-1, 0)}
	errno := formatPrintf(&out, c, f, args)
	var ret uint64
	if errno != 0 {
		ret = negErrno(errno)
	} else {
		if size > 0 {
			n := copy(dst, out.buf)
			dst[n] = 0
		}
		ret = uint64(out.total) + 1
	}
	if cap(out.buf) <= 4096 {
		*bp = out.buf[:0]
		printfBufs.Put(bp)
	}
	return ret, nil
}

// formatPrintf expands f into out and returns 0, or the errno of a bad
// format or argument count.
func formatPrintf(out *printfOut, c *Call, f []byte, args []uint64) int {
	next := 0
	for i := 0; i < len(f); i++ {
		ch := f[i]
		if ch != '%' {
			if (ch < 0x20 || ch == 0x7f) && !isSpace(ch) {
				return eINVAL
			}
			out.write(ch)
			continue
		}
		if i+1 < len(f) && f[i+1] == '%' {
			out.write('%')
			i++
			continue
		}
		if next >= maxPrintfArgs {
			return e2BIG
		}
		if next >= len(args) {
			return eINVAL
		}
		i++
		var left, zero, plus, space bool
	flags:
		for ; i < len(f); i++ {
			switch f[i] {
			case '0':
				zero = true
			case '+':
				plus = true
			case '-':
				left = true
			case ' ':
				space = true
			default:
				break flags
			}
		}
		width := 0
		if i < len(f) && f[i] >= '1' && f[i] <= '9' {
			for ; i < len(f) && f[i] >= '0' && f[i] <= '9'; i++ {
				width = min(width*10+int(f[i]-'0'), 1<<30)
			}
		}
		if i >= len(f) {
			return eINVAL
		}
		a := args[next]
		next++
		pad := func(s []byte, fill byte) {
			if left {
				out.writeBytes(s)
				out.repeat(' ', width-len(s))
				return
			}
			out.repeat(fill, width-len(s))
			out.writeBytes(s)
		}

		switch f[i] {
		case 'p':
			n, errno := formatPointer(out, c, f[i+1:], a, width, pad)
			if errno != 0 {
				return errno
			}
			i += n
			continue
		case 's':
			pad(readPrintfString(c, a, probeKernel), ' ')
			continue
		case 'c':
			pad([]byte{byte(a)}, ' ')
			continue
		}

		// Integers: modifiers, then the conversion.
		bitsWide := 32
		switch {
		case f[i] == 'l' && i+1 < len(f) && f[i+1] == 'l':
			bitsWide = 64
			i += 2
		case f[i] == 'l':
			bitsWide = 64
			i++
		}
		if i >= len(f) {
			return eINVAL
		}
		var num [24]byte
		var s []byte
		neg := false
		signedConv := false
		switch verb := f[i]; verb {
		case 'd', 'i':
			signedConv = true
			v := int64(a)
			if bitsWide == 32 {
				v = int64(int32(a))
			}
			neg = v < 0
			s = strconv.AppendUint(num[:0], uint64(v), 10)
			if neg {
				s = strconv.AppendUint(num[:0], uint64(-v), 10)
			}
		case 'u', 'x', 'X':
			if bitsWide < 64 {
				a &= 1<<bitsWide - 1
			}
			base := 10
			if verb != 'u' {
				base = 16
			}
			s = strconv.AppendUint(num[:0], a, base)
			if verb == 'X' {
				for j, d := range s {
					if d >= 'a' && d <= 'f' {
						s[j] = d - 32
					}
				}
			}
		default:
			return eINVAL
		}
		var sign byte
		switch {
		case neg:
			sign = '-'
		case signedConv && plus:
			sign = '+'
		case signedConv && space:
			sign = ' '
		}
		body := len(s)
		if sign != 0 {
			body++
		}
		switch {
		case left:
			if sign != 0 {
				out.write(sign)
			}
			out.writeBytes(s)
			out.repeat(' ', width-body)
		case zero:
			if sign != 0 {
				out.write(sign)
			}
			out.repeat('0', width-body)
			out.writeBytes(s)
		default:
			out.repeat(' ', width-body)
			if sign != 0 {
				out.write(sign)
			}
			out.writeBytes(s)
		}
	}
	return 0
}

// formatPointer formats the %p conversion whose extension starts at f, which
// follows the "p". It returns how many bytes of f it consumed.
func formatPointer(out *printfOut, c *Call, f []byte, a uint64, width int, pad func([]byte, byte)) (int, int) {
	hex := func(v uint64, prefix bool) []byte {
		s := strconv.AppendUint(nil, v, 16)
		if prefix {
			return append([]byte("0x"), s...)
		}
		if width > 0 {
			return s
		}
		return append(bytes.Repeat([]byte{'0'}, 16-len(s)), s...)
	}
	var ext byte
	if len(f) > 0 {
		ext = f[0]
	}
	switch {
	case ext == 'K', ext == 'x':
		pad(hex(a, false), ' ')
		return 1, 0
	case ext == 'S', ext == 's':
		pad(hex(a, true), ' ')
		return 1, 0
	case ext == 'B':
		pad(hex(a, true), ' ')
		return 1, 0
	case (ext == 'k' || ext == 'u') && len(f) > 1 && f[1] == 's':
		src := probeKernel
		if ext == 'u' {
			src = probeUser
		}
		pad(readPrintfString(c, a, src), ' ')
		return 2, 0
	case ext == 'i' || ext == 'I':
		if len(f) < 2 || (f[1] != '4' && f[1] != '6') {
			return 0, eINVAL
		}
		n := 4
		if f[1] == '6' {
			n = 16
		}
		var raw [16]byte
		c.readProbe(raw[:n], a, probeKernel)
		used := 2
		var s []byte
		switch n {
		case 4:
			for j := range 4 {
				if j > 0 {
					s = append(s, '.')
				}
				d := strconv.AppendUint(nil, uint64(raw[j]), 10)
				if ext == 'i' {
					for range 3 - len(d) {
						s = append(s, '0')
					}
				}
				s = append(s, d...)
			}
		default:
			if ext == 'I' && len(f) > 2 && f[2] == 'c' {
				used = 3
			}
			for j := range 8 {
				if j > 0 && ext == 'I' {
					s = append(s, ':')
				}
				s = append(s, hexDigits[raw[2*j]>>4], hexDigits[raw[2*j]&15], hexDigits[raw[2*j+1]>>4], hexDigits[raw[2*j+1]&15])
			}
		}
		out.writeBytes(s)
		return used, 0
	case ext == 0 || !isAlnum(ext):
		pad(hex(a, false), ' ')
		return 0, 0
	}
	return 0, eINVAL
}

const hexDigits = "0123456789abcdef"

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'z'
}

// readPrintfString returns the string at addr, at most printfStrMax-1 bytes,
// or an empty one when it cannot be read.
func readPrintfString(c *Call, addr uint64, src probeSrc) []byte {
	buf := make([]byte, printfStrMax)
	if src.vm {
		if n, ok := c.readVMString(buf, addr); ok {
			return buf[:n-1]
		}
	}
	for _, m := range src.spaces(c.Env()) {
		if n, err := m.ReadString(buf, addr); err == nil {
			return buf[:n-1]
		}
	}
	return nil
}

// readProbe fills dst from addr like readPrintfString; dst is zeroed when
// the memory cannot be read.
func (c *Call) readProbe(dst []byte, addr uint64, src probeSrc) {
	if src.vm && c.readVM(dst, addr) {
		return
	}
	for _, m := range src.spaces(c.Env()) {
		if m.Read(dst, addr) == nil {
			return
		}
	}
	clear(dst)
}
