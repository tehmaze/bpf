package ciliumdiff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
)

// Return values of the programs that the steps expect. A tc program returns
// the verdict of the uapi (0 pass, 2 drop, 7 redirect); an XDP program
// returns the XDP action (1 drop, 2 pass).
const (
	tcOK       = 0
	tcShot     = 2
	tcRedirect = 7
	xdpDrop    = 1
	xdpPass    = 2
)

// Expect is what a step is for: the return value its purpose calls for, why,
// and a check of the cheapest positive evidence that the step took the path
// in its name. The value follows from the purpose of the step, not from a
// run; a run that returns something else is a failure on its own, apart from
// any difference between the kernel and the interpreter.
type Expect struct {
	// Ret is the expected return value of the program.
	Ret uint32

	// Why says why the purpose of the step calls for Ret.
	Why string

	// Path names what Check looks at; empty when the step has no check.
	Path string

	// Check looks at the result: the maps, the packet that came back and the
	// ctx_out fields. It is nil where nothing in a result shows the path.
	// interp is true for the interpreter's result, which alone knows the
	// tunnel key the program set.
	Check func(r *Result, ty Types, interp bool) error
}

// Verify reports where the result departs from the expectation: the return
// value first, then the check of the path.
func (e Expect) Verify(r *Result, ty Types, interp bool) error {
	var errs []error
	if r.Ret != e.Ret {
		errs = append(errs, fmt.Errorf("return value %d, want %d (%s)", r.Ret, e.Ret, e.Why))
	}
	if e.Check != nil {
		if err := e.Check(r, ty, interp); err != nil {
			errs = append(errs, fmt.Errorf("path (%s): %w", e.Path, err))
		}
	}
	return errors.Join(errs...)
}

// entry is one element of a map with its key and value read by field.
type entry struct {
	key, val map[string]Leaf
	raw      Entry
}

// entries lists the elements of the map in the dump that are not in the
// other dump unchanged: with changed false the elements whose key is new, with
// true the elements whose key is old and whose value differs.
func elements(r *Result, ty Types, name string, changed bool) ([]entry, error) {
	mt, ok := ty.Maps[name]
	if !ok || mt.Key == 0 || mt.Value == 0 {
		return nil, fmt.Errorf("map %s has no types", name)
	}
	after := r.After[name]
	if after == nil {
		return nil, fmt.Errorf("no dump of map %s", name)
	}
	before := map[string]Entry{}
	if b := r.Before[name]; b != nil {
		for _, e := range b.Entries {
			before[string(e.Key)] = e
		}
	}
	var out []entry
	for _, e := range after.Entries {
		old, had := before[string(e.Key)]
		if changed != had || (had && equalValues(old, e)) {
			continue
		}
		kl, err := ty.Fields.Leaves(mt.Key, e.Key)
		if err != nil {
			return nil, err
		}
		vl, err := ty.Fields.Leaves(mt.Value, e.Values[0])
		if err != nil {
			return nil, err
		}
		x := entry{key: map[string]Leaf{}, val: map[string]Leaf{}, raw: e}
		for _, l := range kl {
			x.key[l.Path] = l
		}
		for _, l := range vl {
			x.val[l.Path] = l
		}
		out = append(out, x)
	}
	return out, nil
}

// isAddr says whether the leaf holds the address: an IPv4 address is a
// 32-bit integer in network order, which the leaf reads little endian; an
// IPv6 address is a byte string.
func isAddr(l Leaf, a netip.Addr) bool {
	if a.Is4() {
		b := a.As4()
		return l.Bytes == nil && l.Bits == 32 && l.Value == uint64(binary.LittleEndian.Uint32(b[:]))
	}
	b := a.As16()
	return bytes.Equal(l.Bytes, b[:])
}

// isPort says whether the leaf holds the port, stored in network order.
func isPort(l Leaf, p uint16) bool {
	return l.Bytes == nil && l.Value == uint64(bits.ReverseBytes16(p))
}

// tuple is a connection as a tracking entry keys it. Which of the two
// addresses is the source of the entry is the program's convention, so the
// match takes the addresses and the ports as pairs, in either order.
type tuple struct {
	a, b   netip.Addr
	pa, pb uint16 // both zero: the ports are not compared
	proto  uint8
}

func (t tuple) match(k map[string]Leaf) bool {
	d, s := k["daddr"], k["saddr"]
	if d.Path == "" {
		d, s = k["daddr.addr"], k["saddr.addr"]
	}
	if (!isAddr(d, t.a) || !isAddr(s, t.b)) && (!isAddr(d, t.b) || !isAddr(s, t.a)) {
		return false
	}
	if k["nexthdr"].Value != uint64(t.proto) {
		return false
	}
	if t.pa == 0 && t.pb == 0 {
		return true
	}
	dp, sp := k["dport"], k["sport"]
	return isPort(dp, t.pa) && isPort(sp, t.pb) || isPort(dp, t.pb) && isPort(sp, t.pa)
}

// ctAdded checks that the connection tracking map gained an entry for the
// tuple.
func ctAdded(name string, t tuple) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, _ bool) error {
		es, err := elements(r, ty, name, false)
		if err != nil {
			return err
		}
		for _, e := range es {
			if t.match(e.key) {
				return nil
			}
		}
		return fmt.Errorf("%s gained no entry for %v and %v, proto %d (%d new entries)", name, t.a, t.b, t.proto, len(es))
	}
}

// ctNone checks that none of the maps gained an entry.
func ctNone(names ...string) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, _ bool) error {
		for _, n := range names {
			es, err := elements(r, ty, n, false)
			if err != nil {
				return err
			}
			if len(es) != 0 {
				return fmt.Errorf("%s gained %d entries", n, len(es))
			}
		}
		return nil
	}
}

// ctChanged checks that an entry of the tuple was there and changed.
func ctChanged(name string, t tuple) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, _ bool) error {
		es, err := elements(r, ty, name, true)
		if err != nil {
			return err
		}
		for _, e := range es {
			if t.match(e.key) {
				return nil
			}
		}
		return fmt.Errorf("%s has no changed entry for %v and %v", name, t.a, t.b)
	}
}

// metricAdded checks that the metrics map gained an entry whose reason is
// reason, or, with reason 0, one that the drop notification wrote: a reason
// that equals the one in cb[2] of ctx_out and is not zero.
func metricDrop(reason uint32) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, _ bool) error {
		if reason == 0 {
			reason = r.Ctx.CB[2]
			if reason == 0 {
				return errors.New("ctx_out cb[2] holds no drop reason")
			}
		} else if r.Ctx.CB[2] != reason {
			return fmt.Errorf("ctx_out cb[2] is %d, want the drop reason %d", r.Ctx.CB[2], reason)
		}
		for _, changed := range []bool{false, true} {
			es, err := elements(r, ty, "cilium_metrics", changed)
			if err != nil {
				return err
			}
			for _, e := range es {
				if e.key["reason"].Value == uint64(reason) {
					return nil
				}
			}
		}
		return fmt.Errorf("cilium_metrics has no entry with reason %d", reason)
	}
}

// metricNone checks that no entry of the metrics map has the reason.
func noMetricReason(reason uint32) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, _ bool) error {
		for _, changed := range []bool{false, true} {
			es, err := elements(r, ty, "cilium_metrics", changed)
			if err != nil {
				return err
			}
			for _, e := range es {
				if e.key["reason"].Value == uint64(reason) {
					return fmt.Errorf("cilium_metrics counted reason %d", reason)
				}
			}
		}
		return nil
	}
}

// pkt is the addresses and ports of a frame.
type pkt struct {
	src, dst     netip.Addr
	sport, dport uint16
	proto        uint8
	next         uint8 // the next header field of the IPv6 header
	icmpType     uint8
	hop          uint8
}

// parsePacket reads an Ethernet frame of IPv4 or IPv6 with TCP or ICMPv6,
// walking over hop-by-hop and destination options headers.
func parsePacket(f []byte) (pkt, error) {
	var p pkt
	if len(f) < 14 {
		return p, errors.New("short frame")
	}
	switch binary.BigEndian.Uint16(f[12:]) {
	case 0x0800:
		ip := f[14:]
		if len(ip) < 20 || ip[0]>>4 != 4 {
			return p, errors.New("short IPv4 header")
		}
		p.src, p.dst = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
		p.proto, p.hop = ip[9], ip[8]
		return p, p.l4(ip[int(ip[0]&0xf)*4:])
	case etherTypeIPv6:
		ip := f[14:]
		if len(ip) < 40 {
			return p, errors.New("short IPv6 header")
		}
		p.src, p.dst = netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
		p.next, p.hop = ip[6], ip[7]
		next, rest := ip[6], ip[40:]
		for next == ipv6HopByHop || next == ipv6DestOpts {
			if len(rest) < 8 {
				return p, errors.New("short extension header")
			}
			size := 8 * (int(rest[1]) + 1)
			if len(rest) < size {
				return p, errors.New("short extension header")
			}
			next, rest = rest[0], rest[size:]
		}
		p.proto = next
		return p, p.l4(rest)
	}
	return p, fmt.Errorf("ethertype %#x", binary.BigEndian.Uint16(f[12:]))
}

func (p *pkt) l4(b []byte) error {
	switch p.proto {
	case tcpProto:
		if len(b) < 20 {
			return errors.New("short TCP header")
		}
		p.sport, p.dport = binary.BigEndian.Uint16(b[0:]), binary.BigEndian.Uint16(b[2:])
	case ipv6ICMPv6:
		if len(b) < 4 {
			return errors.New("short ICMPv6 header")
		}
		p.icmpType = b[0]
	}
	return nil
}

// packetIs checks the packet that came back: the destination (and port) after
// a DNAT, or the source (and port) after a reverse translation.
func packetIs(src, dst netip.Addr, sport, dport uint16) func(*Result, Types, bool) error {
	return func(r *Result, _ Types, _ bool) error {
		p, err := parsePacket(r.DataOut)
		if err != nil {
			return err
		}
		if p.src != src || p.dst != dst || p.sport != sport || p.dport != dport {
			return fmt.Errorf("packet %v:%d to %v:%d, want %v:%d to %v:%d", p.src, p.sport, p.dst, p.dport, src, sport, dst, dport)
		}
		return nil
	}
}

// allOf runs the checks in order and joins what they report.
func allOf(checks ...func(*Result, Types, bool) error) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, interp bool) error {
		var errs []error
		for _, c := range checks {
			if err := c(r, ty, interp); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
}

// packetIsBehind is [packetIs] for a result whose packet has bytes in front of
// the frame: the XDP program put metadata before it. The frame is the last
// size bytes.
func packetIsBehind(size int, src, dst netip.Addr, sport, dport uint16) func(*Result, Types, bool) error {
	return func(r *Result, ty Types, interp bool) error {
		if len(r.DataOut) < size {
			return fmt.Errorf("%d bytes came back, the frame has %d", len(r.DataOut), size)
		}
		cut := *r
		cut.DataOut = r.DataOut[len(r.DataOut)-size:]
		return packetIs(src, dst, sport, dport)(&cut, ty, interp)
	}
}
