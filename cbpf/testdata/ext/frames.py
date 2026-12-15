"""Builds pcap/vlan_frames.{txt,pcap}: hand-designed Ethernet frames in
802.1Q-TAGGED (in-band) form, plus a hexdump of each. Stdlib only.

No traffic was captured: every byte is constructed here. MACs are locally
administered (02:00:00:...), addresses are 10/8, 192.168/16 and 2001:db8::/32.
Checksums are zero. Timestamps are fixed, so output is reproducible.
Usage: python3 -I frames.py <outdir>
"""
import struct
import sys

DST = bytes.fromhex("020000000002")
SRC = bytes.fromhex("020000000001")


def ip4(proto, l4, src=(10, 0, 0, 1), dst=(10, 0, 0, 2)):
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0x1234, 0, 64, proto, 0,
                    bytes(src), bytes(dst))
    return h + l4


def tcp(sport, dport):
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 0x2000, 0, 0)


def udp(sport, dport):
    return struct.pack(">HHHH", sport, dport, 8, 0)


def ip6(nh, l4):
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    return struct.pack(">IHBB16s16s", 0x60000000, len(l4), nh, 64, src, dst) + l4


ARP = struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, SRC, bytes([10, 0, 0, 1]),
                  bytes(6), bytes([10, 0, 0, 2]))
PAY = bytes(range(16))  # trailing payload so frames are not minimal


def frame(tags, ethertype, payload):
    """tags: list of (tpid, tci) outermost first."""
    b = DST + SRC
    for tpid, tci in tags:
        b += struct.pack(">HH", tpid, tci)
    return b + struct.pack(">H", ethertype) + payload


def tci(pcp, dei, vid):
    return pcp << 13 | dei << 12 | vid


T80 = ip4(6, tcp(40000, 80) + PAY)
T443 = ip4(6, tcp(40000, 443) + PAY)
U53 = ip4(17, udp(5353, 53) + PAY)
T6_80 = ip6(6, tcp(40001, 80) + PAY)
U6 = ip6(17, udp(5353, 5353) + PAY)

# (description, bytes, caplen or None)
FRAMES = [
    ("untagged ipv4 tcp 80", frame([], 0x0800, T80), None),
    ("vlan 100 ipv4 tcp 80", frame([(0x8100, tci(0, 0, 100))], 0x0800, T80), None),
    ("vlan 100 ipv4 tcp 443", frame([(0x8100, tci(0, 0, 100))], 0x0800, T443), None),
    ("vlan 200 ipv4 udp 53", frame([(0x8100, tci(0, 0, 200))], 0x0800, U53), None),
    ("vlan 0 pcp 5 ipv4 tcp 80", frame([(0x8100, tci(5, 0, 0))], 0x0800, T80), None),
    ("vlan 4095 ipv6 tcp 80", frame([(0x8100, tci(0, 0, 4095))], 0x86DD, T6_80), None),
    ("vlan 5 ipv6 udp", frame([(0x8100, tci(0, 0, 5))], 0x86DD, U6), None),
    ("vlan 100 pcp 7 dei ipv4 tcp 80", frame([(0x8100, tci(7, 1, 100))], 0x0800, T80), None),
    ("qinq 88a8/100 + 8100/200 ipv4 tcp 80",
     frame([(0x88A8, tci(0, 0, 100)), (0x8100, tci(0, 0, 200))], 0x0800, T80), None),
    ("qinq 8100/100 + 8100/200 ipv4 udp 53",
     frame([(0x8100, tci(0, 0, 100)), (0x8100, tci(0, 0, 200))], 0x0800, U53), None),
    ("qinq 88a8/200 + 8100/100 ipv4 tcp 80",
     frame([(0x88A8, tci(0, 0, 200)), (0x8100, tci(0, 0, 100))], 0x0800, T80), None),
    ("vlan 88a8/100 single ipv4 tcp 443", frame([(0x88A8, tci(0, 0, 100))], 0x0800, T443), None),
    ("untagged ipv6 udp", frame([], 0x86DD, U6), None),
    ("untagged arp", frame([], 0x0806, ARP), None),
    # caplen 58 = 14 + 4 + 20 + 20: headers complete, payload cut; wire length stays.
    ("vlan 100 ipv4 tcp 80 snap 58", frame([(0x8100, tci(0, 0, 100))], 0x0800, T80), 58),
    # caplen 40 cuts inside the TCP header after the IP header: ports invisible.
    ("vlan 100 ipv4 tcp 80 snap 40", frame([(0x8100, tci(0, 0, 100))], 0x0800, T80), 40),
]


def main(out):
    pcap = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    txt = []
    # 2026-01-01 00:00:00 UTC
    base = 1767225600
    for i, (desc, data, cap) in enumerate(FRAMES):
        ts = base + i + 1
        keep = data if cap is None else data[:cap]
        pcap.append(struct.pack("<IIII", ts, 0, len(keep), len(data)) + keep)
        txt.append("# %d: %s (wire %d, captured %d)" % (i + 1, desc, len(data), len(keep)))
        for off in range(0, len(keep), 16):
            txt.append("%04x  %s" % (off, " ".join("%02x" % x for x in keep[off:off + 16])))
        txt.append("")
    with open(out + "/vlan_frames.pcap", "wb") as f:
        f.write(b"".join(pcap))
    with open(out + "/vlan_frames.txt", "w") as f:
        f.write("\n".join(txt))


main(sys.argv[1])
