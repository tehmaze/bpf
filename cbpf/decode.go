package cbpf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
)

// instructionSize is the size in bytes of an encoded struct sock_filter.
const instructionSize = 8

// Decode reads sock_filter records from b using the given byte order. Each
// record is eight bytes: u16 code, u8 jt, u8 jf, u32 k. It returns
// [bpf.ErrShortBuffer] if len(b) is not a multiple of eight.
//
// Decode does not validate the program; see [Validate].
func Decode(b []byte, order binary.ByteOrder) ([]RawInstruction, error) {
	if len(b)%instructionSize != 0 {
		return nil, fmt.Errorf("%w: %d bytes is not a multiple of %d", bpf.ErrShortBuffer, len(b), instructionSize)
	}
	prog := make([]RawInstruction, len(b)/instructionSize)
	for i := range prog {
		rec := b[i*instructionSize:]
		prog[i] = RawInstruction{
			Op: order.Uint16(rec),
			Jt: rec[2],
			Jf: rec[3],
			K:  order.Uint32(rec[4:]),
		}
	}
	return prog, nil
}

// Encode serialises prog as sock_filter records using the given byte order.
func Encode(prog []RawInstruction, order binary.ByteOrder) []byte {
	b := make([]byte, len(prog)*instructionSize)
	for i, ins := range prog {
		rec := b[i*instructionSize:]
		order.PutUint16(rec, ins.Op)
		rec[2] = ins.Jt
		rec[3] = ins.Jf
		order.PutUint32(rec[4:], ins.K)
	}
	return b
}

// ParseDD parses the textual program emitted by "tcpdump -dd", one
// instruction per line:
//
//	{ 0x28, 0, 0, 0x0000000c },
//
// Fields may be decimal, hexadecimal (0x) or octal (leading 0). Blank lines
// and lines starting with "//" or "#" are ignored, as is the trailing comma.
// The result is not validated; see [Validate].
func ParseDD(r io.Reader) ([]RawInstruction, error) {
	var prog []RawInstruction
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSuffix(line, ",")
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			return nil, fmt.Errorf("%w: line %d: expected { code, jt, jf, k }: %q", bpf.ErrInvalidInstruction, n, line)
		}
		fields := strings.Split(line[1:len(line)-1], ",")
		if len(fields) != 4 {
			return nil, fmt.Errorf("%w: line %d: want 4 fields, got %d", bpf.ErrInvalidInstruction, n, len(fields))
		}
		var vals [4]uint64
		for i, f := range fields {
			bits := [4]int{16, 8, 8, 32}[i]
			v, err := strconv.ParseUint(strings.TrimSpace(f), 0, bits)
			if err != nil {
				return nil, fmt.Errorf("%w: line %d: field %d: %w", bpf.ErrInvalidInstruction, n, i+1, err)
			}
			vals[i] = v
		}
		prog = append(prog, RawInstruction{Op: uint16(vals[0]), Jt: uint8(vals[1]), Jf: uint8(vals[2]), K: uint32(vals[3])})
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: line too long: %w", bpf.ErrInvalidInstruction, err)
		}
		return nil, err
	}
	return prog, nil
}
