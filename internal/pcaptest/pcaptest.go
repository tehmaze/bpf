// Package pcaptest reads classic libpcap capture files for tests. It
// understands both byte orders and the microsecond and nanosecond magic
// numbers, and rejects pcapng with a clear error.
package pcaptest

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// Packet is one captured frame.
type Packet struct {
	// Data holds the captured bytes (caplen of them).
	Data []byte

	// OrigLen is the length of the frame on the wire.
	OrigLen int

	// LinkType is the capture's link-layer type (LINKTYPE_*).
	LinkType uint32
}

// ErrPcapNG is returned for pcapng files, which are not supported.
var ErrPcapNG = errors.New("pcaptest: pcapng files are not supported; convert with 'editcap -F pcap'")

const (
	magicMicro = 0xa1b2c3d4
	magicNano  = 0xa1b23c4d
	magicNG    = 0x0a0d0d0a

	maxCapLen = 1 << 28
)

// ReadFile reads all packets of the pcap file at path.
func ReadFile(path string) ([]Packet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	pkts, err := Read(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pkts, nil
}

// Read reads all packets of a classic libpcap stream.
func Read(r io.Reader) ([]Packet, error) {
	br := bufio.NewReader(r)
	var hdr [24]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("pcaptest: reading file header: %w", err)
	}
	var order binary.ByteOrder
	switch m := binary.LittleEndian.Uint32(hdr[:4]); m {
	case magicMicro, magicNano:
		order = binary.LittleEndian
	case magicNG:
		return nil, ErrPcapNG
	default:
		switch m := binary.BigEndian.Uint32(hdr[:4]); m {
		case magicMicro, magicNano:
			order = binary.BigEndian
		default:
			return nil, fmt.Errorf("pcaptest: bad magic %#08x", binary.BigEndian.Uint32(hdr[:4]))
		}
	}
	link := order.Uint32(hdr[20:]) & 0x0fffffff

	var pkts []Packet
	for {
		var rec [16]byte
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			if err == io.EOF {
				return pkts, nil
			}
			return nil, fmt.Errorf("pcaptest: reading record header %d: %w", len(pkts)+1, err)
		}
		capLen := order.Uint32(rec[8:])
		if capLen > maxCapLen {
			return nil, fmt.Errorf("pcaptest: record %d: implausible caplen %d", len(pkts)+1, capLen)
		}
		data := make([]byte, capLen)
		if _, err := io.ReadFull(br, data); err != nil {
			return nil, fmt.Errorf("pcaptest: reading record %d: %w", len(pkts)+1, err)
		}
		pkts = append(pkts, Packet{Data: data, OrigLen: int(order.Uint32(rec[12:])), LinkType: link})
	}
}
