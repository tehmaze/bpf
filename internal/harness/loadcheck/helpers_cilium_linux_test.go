//go:build linux

package loadcheck

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The oracle tests of this file compare the packet helpers of Cilium's tc and
// XDP datapath with the kernel's, on BPF_PROG_TEST_RUN: bpf_l3_csum_replace,
// bpf_l4_csum_replace, bpf_skb_change_tail, bpf_skb_change_type, bpf_redirect,
// bpf_xdp_get_buff_len, bpf_xdp_load_bytes and the tunnel key helpers. Each
// case records the return value, whatever the helper wrote through a pointer,
// and the packet that comes back; the run is the one of helpers_skb_linux_test.go.
//
// What a test run cannot reach stays unverified: the complete checksum
// (CHECKSUM_COMPLETE, so the effect of BPF_F_PSEUDO_HDR on skb->csum), the
// target of a redirect, and the fragments of an XDP buffer.

// ciliumFrame is metaFrame with the checksum fields of the IPv4 header (at
// 24) and of the TCP header (at 50) set to ip and tcp.
func ciliumFrame(ip, tcp uint16) []byte {
	b := bytes.Clone(metaTCPFrame)
	b[24], b[25] = byte(ip>>8), byte(ip)
	b[50], b[51] = byte(tcp>>8), byte(tcp)
	return b
}

// ciliumCsumCase is one call of a checksum helper.
type ciliumCsumCase struct {
	name  string
	frame []byte
	off   uint32
	from  uint64
	to    uint64
	flags uint64
}

func ciliumCsumCases() []ciliumCsumCase {
	f := ciliumFrame(0x1c46, 0xa1b2)
	zero := ciliumFrame(0x1c46, 0)
	ones := ciliumFrame(0xffff, 0xffff)
	return []ciliumCsumCase{
		{"size 2", f, 24, 0x1122, 0x3344, 2},
		{"size 2, tcp", f, 50, 0x0a0b, 0x0c0d, 2},
		{"size 2, to equals from", f, 24, 0x1234, 0x1234, 2},
		{"size 2, high bits ignored", f, 24, 0xffff1122, 0xaaaa3344, 2},
		{"size 2, result 0", ciliumFrame(0x0001, 0x0001), 24, 0, 0xfffe, 2},
		{"size 2, all ones", ones, 24, 0x0001, 0x0001, 2},
		{"size 4", f, 24, 0x0a000001, 0xc0a80109, 4},
		{"size 4, tcp", f, 50, 0xdeadbeef, 0x01020304, 4},
		{"size 4, from 0", f, 24, 0, 0x01020304, 4},
		{"size 4, wide values", f, 24, 0xffffffff00000001, 0x1234567800000002, 4},
		{"size 0, diff", f, 24, 0, 0x00012345, 0},
		{"size 0, diff 0", f, 24, 0, 0, 0},
		{"size 0, diff 0xffffffff", f, 24, 0, 0xffffffff, 0},
		{"size 0, from set", f, 24, 1, 0x12, 0},
		{"size 1", f, 24, 1, 2, 1},
		{"size 3", f, 24, 1, 2, 3},
		{"size 8", f, 24, 1, 2, 8},
		{"size 15", f, 24, 1, 2, 15},
		{"flag 1<<8", f, 24, 1, 2, 2 | 1<<8},
		{"flag 1<<32", f, 24, 1, 2, 2 | 1<<32},
		{"pseudo header", f, 50, 0x0a000001, 0xc0a80109, 4 | 1<<4},
		{"mangled 0, checksum 0 kept", zero, 50, 1, 2, 2 | 1<<5},
		{"mangled 0, enforced on 0", zero, 50, 1, 2, 2 | 1<<5 | 1<<6},
		{"mangled 0, result 0", ciliumFrame(0x1c46, 0xfffe), 50, 0, 0x0001, 2 | 1<<5},
		{"mangled 0, result 0, not marked", ciliumFrame(0x1c46, 0xfffe), 50, 0, 0x0001, 2},
		{"enforce alone", zero, 50, 1, 2, 2 | 1<<6},
		{"ipv6 flag", f, 50, 0x0a0b, 0x0c0d, 2 | 1<<7},
		{"ipv6 flag with pseudo header", f, 50, 0x0a000001, 0xc0a80109, 4 | 1<<4 | 1<<7},
		{"odd offset", f, 25, 1, 2, 2},
		{"offset 0", f, 0, 1, 2, 2},
		{"last field in the packet", f, uint32(len(f)) - 2, 1, 2, 2},
		{"one past the end", f, uint32(len(f)) - 1, 1, 2, 2},
		{"offset at the end", f, uint32(len(f)), 1, 2, 2},
		{"offset 0xfffe", f, 0xfffe, 1, 2, 2},
		{"offset 0x10000", f, 0x10000, 1, 2, 2},
		{"offset 0xffffffff", f, 0xffffffff, 1, 2, 2},
		{"bad flags before bad offset", f, 25, 1, 2, 1 << 9},
		{"bad offset before bad size", f, 25, 1, 2, 3},
	}
}

func ciliumCsumOracle(t *testing.T, helper int32) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, tc := range ciliumCsumCases() {
		t.Run(tc.name, func(t *testing.T) {
			body := metaCall(helper, 0,
				metaImm64(ebpf.R2, uint64(tc.off)), metaImm64(ebpf.R3, tc.from), metaImm64(ebpf.R4, tc.to), metaImm64(ebpf.R5, tc.flags))
			kr := metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: helper, frame: tc.frame, body: body})
			if kr != nil {
				t.Logf("kernel: %d (flags %#x)", int64(kr.slots[0]), tc.flags)
			}
		})
	}
}

// TestOracleCiliumL3CsumReplace compares bpf_l3_csum_replace: the checksum
// the packet comes back with, for the three field sizes and for every kind of
// bad flag, size and offset. The flags of the l4 helper are included, which
// the l3 helper must refuse.
func TestOracleCiliumL3CsumReplace(t *testing.T) { ciliumCsumOracle(t, ebpf.HelperL3CsumReplace) }

// TestOracleCiliumL4CsumReplace compares bpf_l4_csum_replace, with the flags
// BPF_F_PSEUDO_HDR, BPF_F_MARK_MANGLED_0 and BPF_F_MARK_ENFORCE, and
// BPF_F_IPV6, which only newer kernels accept: on an older one the case shows
// -EINVAL, and the interpreter's gate (csumIPv6Since) must be set to the first
// kernel where it does not. The effect of BPF_F_PSEUDO_HDR on skb->csum
// cannot be reached from a test run.
func TestOracleCiliumL4CsumReplace(t *testing.T) { ciliumCsumOracle(t, ebpf.HelperL4CsumReplace) }

// TestOracleCiliumSkbChangeTail compares bpf_skb_change_tail: the result and
// the packet that comes back, for lengths around the network header, the
// packet's own length, and the upper limit (which is either BPF_SKB_MAX_LEN or
// the device's MTU on a given kernel; the cases at both decide).
func TestOracleCiliumSkbChangeTail(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	n := uint64(len(frame))
	const limit = 4*4096 - 320
	for _, tc := range []struct {
		name  string
		n     uint64
		flags uint64
	}{
		{"same length", n, 0},
		{"one less", n - 1, 0},
		{"one more", n + 1, 0},
		{"to the transport header", 34, 0},
		{"to the network header", 14, 0},
		{"inside the Ethernet header", 13, 0},
		{"zero", 0, 0},
		{"one", 1, 0},
		{"grow to 1500", 1500, 0},
		{"grow a page", 4096, 0},
		{"to the limit", limit, 0},
		{"past the limit", limit + 1, 0},
		{"20000", 20000, 0},
		{"mtu 65535", 65535 - 14, 0},
		{"flags 1", 60, 1},
		{"flags 1<<32", 60, 1 << 32},
		{"flags and bad length", 0, 1},
		{"negative length", ^uint64(0), 0},
		{"length 1<<32 + 60", 1<<32 + 60, 0},
		{"length 0x80000000", 0x80000000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := metaCall(ebpf.HelperSkbChangeTail, 0, metaImm64(ebpf.R2, tc.n), metaImm64(ebpf.R3, tc.flags))
			// The first bytes of the packet after the call: a trimmed or
			// grown packet shows through the packet that comes back; the
			// verdict is the pass of the program type.
			metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbChangeTail, frame: frame, body: body})
		})
	}
}

// TestOracleCiliumSkbChangeType compares bpf_skb_change_type: the result and
// the skb->pkt_type that the program reads back, from each type a test run's
// frame gets (host, multicast, other host) to every type up to one above the
// range, and a type that wraps.
func TestOracleCiliumSkbChangeType(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	const pktTypeOff = 4
	macs := []struct {
		name string
		dst  []byte
	}{
		{"host", make([]byte, 6)},
		{"multicast", []byte{1, 0, 0x5e, 0, 0, 1}},
		{"other host", []byte{2, 0, 0, 0, 0, 1}},
	}
	for _, m := range macs {
		frame := bytes.Clone(metaTCPFrame)
		copy(frame, m.dst)
		for _, typ := range []uint64{0, 1, 2, 3, 4, 5, 7, 0x100, 0xffffffff, 1 << 32, 1<<32 + 3} {
			t.Run(fmt.Sprintf("%s to %#x", m.name, typ), func(t *testing.T) {
				body := []ebpf.Instruction{ebpf.LdxW(ebpf.R2, ebpf.R6, pktTypeOff), metaStore(2, ebpf.R2)}
				body = append(body, metaCall(ebpf.HelperSkbChangeType, 0, metaImm64(ebpf.R2, typ))...)
				body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R6, pktTypeOff), metaStore(1, ebpf.R2))
				// A second change from whatever the first left.
				body = append(body, metaCall(ebpf.HelperSkbChangeType, 3, ebpf.Mov64Imm(ebpf.R2, 3))...)
				body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R6, pktTypeOff), metaStore(4, ebpf.R2))
				metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbChangeType, frame: frame, body: body})
			})
		}
	}
}

// TestOracleCiliumRedirect compares the result of bpf_redirect in tc and XDP
// programs for the flags the two accept and the ones they refuse. The target
// is not visible from a test run, so only the result is compared; the program
// itself returns its pass verdict.
func TestOracleCiliumRedirect(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, typ := range []progs.Type{progs.TypeSchedCLS, progs.TypeXDP} {
		for _, tc := range []struct {
			name  string
			ifx   uint64
			flags uint64
		}{
			{"loopback", 1, 0},
			{"ingress", 1, 1},
			{"unknown device", 99999, 0},
			{"device 0", 0, 0},
			{"flag 2", 1, 2},
			{"flag 4", 1, 4},
			{"ingress and flag 2", 1, 3},
			{"high flag", 1, 1 << 32},
			{"wide ifindex", 1<<32 + 1, 0},
			{"negative ifindex", ^uint64(0), 0},
		} {
			t.Run(fmt.Sprintf("%v/%s", typ, tc.name), func(t *testing.T) {
				body := []ebpf.Instruction{metaImm64(ebpf.R1, tc.ifx), metaImm64(ebpf.R2, tc.flags), ebpf.CallImm(ebpf.HelperRedirect), metaStore(0, ebpf.R0)}
				metaRun(t, k, metaCase{typ: typ, helper: ebpf.HelperRedirect, frame: metaTCPFrame, body: body})
			})
		}
	}
}

// TestOracleCiliumXDPGetBuffLen compares bpf_xdp_get_buff_len for packets of
// several lengths, including after the program changed the length with
// bpf_xdp_adjust_tail.
func TestOracleCiliumXDPGetBuffLen(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, n := range []int{60, 100, 1500, 3000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			body := metaCall(ebpf.HelperXDPGetBuffLen, 0)
			body = append(body, metaCall(ebpf.HelperXDPAdjustTail, 1, ebpf.Mov64Imm(ebpf.R2, -8))...)
			body = append(body, metaCall(ebpf.HelperXDPGetBuffLen, 2)...)
			metaRun(t, k, metaCase{typ: progs.TypeXDP, helper: ebpf.HelperXDPGetBuffLen, frame: metaFrame(n, 6, "10.0.0.1", "10.0.0.2", 1000, 80), body: body})
		})
	}
}

// TestOracleCiliumXDPLoadBytes compares bpf_xdp_load_bytes: the result and
// the bytes that land in a stack buffer that starts out filled with 0xff, so
// that a buffer the helper zeroes, or leaves alone, on an error shows.
func TestOracleCiliumXDPLoadBytes(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frame := metaTCPFrame
	n := uint32(len(frame))
	for _, tc := range []struct {
		name string
		off  uint32
		n    int32
	}{
		{"start", 0, 8},
		{"middle", 20, 16},
		{"one byte", 50, 1},
		{"to the end", n - 8, 8},
		{"one past the end", n - 7, 8},
		{"after the end", n, 1},
		{"offset at the end, no bytes", n, 0},
		{"zero bytes", 10, 0},
		{"far after the end", 4000, 4},
		{"offset 0xffff", 0xffff, 1},
		{"offset 0x10000", 0x10000, 1},
		{"offset 0x80000000", 0x80000000, 4},
		{"offset 0xffffffff", 0xffffffff, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, -1), ebpf.StDW(ebpf.R10, -8, -1)}
			body = append(body, metaCall(ebpf.HelperXDPLoadBytes, 0,
				metaImm64(ebpf.R2, uint64(tc.off)), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16), ebpf.Mov64Imm(ebpf.R4, tc.n))...)
			body = append(body, ebpf.LdxDW(ebpf.R2, ebpf.R10, -16), metaStore(1, ebpf.R2),
				ebpf.LdxDW(ebpf.R2, ebpf.R10, -8), metaStore(2, ebpf.R2))
			metaRun(t, k, metaCase{typ: progs.TypeXDP, helper: ebpf.HelperXDPLoadBytes, frame: frame, body: body})
		})
	}
}

// tunnelWord is one word of a struct bpf_tunnel_key that a case builds: the
// byte offset and the value.
type tunnelWord struct {
	off int16
	val int32
}

// TestOracleCiliumSkbTunnelKey compares bpf_skb_get_tunnel_key and
// bpf_skb_set_tunnel_key: a get on a packet with no tunnel metadata, a set
// that fills it and a get that reads it back (the kernel returns the remote
// and local addresses of a set key swapped on a get, which the interpreter
// models), the older structure sizes, IPv6 keys, and the flags. A case's
// slots are the set result, the get result and the 11 words of the key that
// the get wrote into a buffer that starts out filled with 0xff.
func TestOracleCiliumSkbTunnelKey(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	const (
		keyOff = -48 // the key the program sets
		bufOff = -96 // the buffer the program gets into
	)
	v4 := []tunnelWord{{0, 0x01020304}, {4, 0x0a010203}, {20, 0x0907}, {28, 0x0a040506}}
	v6 := []tunnelWord{
		{0, 0x0a0b0c0d}, {4, 0x20010db8}, {8, 1}, {12, 2}, {16, 3},
		{20, 0x0907}, {24, 0x12345}, {28, 0x20010db9}, {32, 4}, {36, 5}, {40, 6},
	}
	// sizeof(struct bpf_tunnel_key) is 28 up to 5.15 and 44 from 6.1; the
	// cases use the full size of the kernel, and one case 44 as it is.
	full := int32(44)
	if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}) {
		full = 28
	}
	for _, tc := range []struct {
		name     string
		key      []tunnelWord
		size     int32
		setFlags uint64
		getFlags uint64
		skipSet  bool
	}{
		{"get without a tunnel", v4, full, 0, 0, true},
		{"get without a tunnel, ipv6 flag", v4, full, 0, 1, true},
		{"get without a tunnel, old size", v4, 28, 0, 0, true},
		{"v4", v4, full, 0, 0, false},
		{"v4, size 28", v4, 28, 0, 0, false},
		{"v4, size 24", v4, 24, 0, 0, false},
		{"v4, size 22", v4, 22, 0, 0, false},
		{"v4, size 8", v4, 8, 0, 0, false},
		{"v4, size 4", v4, 4, 0, 0, false},
		{"v4, size 12", v4, 12, 0, 0, false},
		{"v4, size 48", v4, 48, 0, 0, false},
		{"v4, size 0", v4, 0, 0, 0, false},
		{"v4 read as v6", v4, full, 0, 1, false},
		{"v6", v6, full, 1, 1, false},
		{"v6 read as v4", v6, full, 1, 0, false},
		{"v6, size 28", v6, 28, 1, 1, false},
		{"v6, size 8", v6, 8, 1, 1, false},
		{"v4 with a label", []tunnelWord{{0, 5}, {4, 1}, {24, 7}, {28, 2}}, full, 0, 0, false},
		{"v6 with a wide label", []tunnelWord{{0, 5}, {24, 0xfffff0}, {28, 2}}, full, 1, 1, false},
		{"tunnel_ext set", []tunnelWord{{0, 5}, {4, 1}, {20, 0x5a0907}, {28, 2}}, full, 0, 0, false},
		{"set flag zero csum", v4, full, 1 << 1, 0, false},
		{"set flag don't fragment", v4, full, 1 << 2, 0, false},
		{"set flag seq number", v4, full, 1 << 3, 0, false},
		{"set flag no tunnel key", v4, full, 1 << 4, 0, false},
		{"set flag 1<<5", v4, full, 1 << 5, 0, false},
		{"set flag 1<<8", v4, full, 1 << 8, 0, false},
		{"set flag 1<<32", v4, full, 1 << 32, 0, false},
		{"v4, size 44", v4, 44, 0, 0, false},
		{"v6, size 24", v6, 24, 1, 1, false},
		{"v6, size 22", v6, 22, 1, 1, false},
		{"get flag 16, v6", v6, full, 1, 1<<4 | 1, false},
		{"get flag 16, zero csum", v4, full, 1 << 1, 1 << 4, false},
		{"get flag 16, don't fragment", v4, full, 1 << 2, 1 << 4, false},
		{"get flag 16, seq number", v4, full, 1 << 3, 1 << 4, false},
		{"get flag 16, no tunnel key", v4, full, 1 << 4, 1 << 4, false},
		{"get flag 16, size 28", v4, 28, 0, 1 << 4, false},
		{"get flag 16, size 24", v4, 24, 0, 1 << 4, false},
		{"get flag 16, size 22", v4, 22, 0, 1 << 4, false},
		{"get flag 16, without a tunnel", v4, full, 0, 1 << 4, true},
		{"get flag 2", v4, full, 0, 1 << 1, false},
		{"get flag 16", v4, full, 0, 1 << 4, false},
		{"get flag 1<<8", v4, full, 0, 1 << 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body []ebpf.Instruction
			// The key, zero where the case says nothing.
			for off := int16(0); off < 44; off += 4 {
				body = append(body, ebpf.StW(ebpf.R10, keyOff+off, 0))
			}
			for _, w := range tc.key {
				body = append(body, ebpf.StW(ebpf.R10, keyOff+w.off, w.val))
			}
			for off := int16(0); off < 44; off += 4 {
				body = append(body, ebpf.StW(ebpf.R10, bufOff+off, -1))
			}
			if tc.skipSet {
				body = append(body, ebpf.Mov64Imm(ebpf.R2, 0), metaStore(0, ebpf.R2))
			} else {
				body = append(body, metaCall(ebpf.HelperSkbSetTunnelKey, 0,
					ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, keyOff), ebpf.Mov64Imm(ebpf.R3, tc.size), metaImm64(ebpf.R4, tc.setFlags))...)
			}
			body = append(body, metaCall(ebpf.HelperSkbGetTunnelKey, 1,
				ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, bufOff), ebpf.Mov64Imm(ebpf.R3, tc.size), metaImm64(ebpf.R4, tc.getFlags))...)
			for i := range 11 {
				body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R10, int16(bufOff+4*i)), metaStore(2+i, ebpf.R2))
			}
			kr := metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbSetTunnelKey, frame: metaTCPFrame, body: body})
			if kr != nil {
				t.Logf("kernel: set %d, get %d", int64(kr.slots[0]), int64(kr.slots[1]))
			}
		})
	}
}
