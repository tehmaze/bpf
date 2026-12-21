#!/bin/sh
# Regenerates the classic BPF filter and golden fixtures in cbpf/testdata/
# (filters/, golden/) from the libpcap captures in testdata/pcap/. Those
# captures are written by testdata/gen.sh, which must run first; this script
# only reads them.
#
# Usage (from the repo root, this directory, or anywhere else):
#   sh cbpf/testdata/gen.sh
#
# Needs tcpdump (found on PATH by scripts/lib/tools.sh; TCPDUMP= overrides).
#
# Outputs:
#   filters/<name>.filter            one-line filter expression
#   filters/<name>.dd                tcpdump -dd output for that filter
#   golden/<filter>__<pcap>.golden   1-based frame numbers tcpdump matches
#
# The output is deterministic: TZ is fixed and no wall-clock time is used.
set -eu

TZ=UTC
export TZ
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

# The captures are shared with the root testdata directory.
pcapdir=$(cd "$here/../../testdata/pcap" && pwd) || {
	echo "gen.sh: testdata/pcap not found; run testdata/gen.sh first" >&2
	exit 1
}

. "$here/../../scripts/lib/tools.sh"
TCPDUMP=${TCPDUMP:-$(find_tool tcpdump)}

# Filter table: name|expression. The name becomes the file basename.
FILTERS='tcp_port_80|tcp port 80
host_10_0_0_1_not_icmp|host 10.0.0.1 and not icmp
ip6_and_udp|ip6 and udp
tcp_syn_flag|tcp[tcpflags] & tcp-syn != 0
vlan_and_tcp|vlan and tcp
ether_multicast|ether multicast
ip_frag_offset|ip[6:2] & 0x1fff != 0
portrange_1000_2000|portrange 1000-2000
arp|arp
icmp|icmp
udp_port_53|udp port 53
net_10_8|net 10.0.0.0/8
ip6|ip6
tcp_port_22_or_443|tcp and (port 22 or port 443)
greater_100|greater 100
less_64|less 64
ether_broadcast|ether broadcast
ip_options|ip and ip[0] & 0xf > 5
not_ip|not ip
src_host_10_0_0_1|src host 10.0.0.1'


# Golden lists are built for these captures in testdata/pcap/<name>.pcap.
PCAPS='ip4_tcp ip4_udp_icmp ip6 l2_arp_vlan ipv4_frag_opts misc_len'

rm -f filters/*.filter filters/*.dd golden/*.golden
mkdir -p filters golden

# Every capture the golden lists are built from must exist.
for name in $PCAPS; do
	[ -f "$pcapdir/$name.pcap" ] || { echo "gen.sh: missing $pcapdir/$name.pcap; run testdata/gen.sh first" >&2; exit 1; }
done

# 1. Filter files and tcpdump -dd programs. The program is compiled against
#    the first capture; all captures share linktype and snaplen.
ref="$pcapdir/ip4_tcp.pcap"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

while IFS='|' read -r name expr; do
	printf '%s\n' "$expr" > "filters/$name.filter"
	if ! "$TCPDUMP" -r "$ref" -dd "$expr" > "$tmp" 2>/dev/null; then
		echo "gen.sh: tcpdump -dd failed for filter: $expr" >&2
		exit 1
	fi
	grep '^{' "$tmp" > "filters/$name.dd" || true
done <<LIST
$FILTERS
LIST

# 2. Golden frame lists for every filter x pcap pair.
#    tcpdump --number counts the packets it prints, so under a filter it
#    gives match ordinals, not file frame numbers. Instead, number every
#    frame of the capture once (unfiltered listing), then map each matching
#    line back to its frame via its timestamp. gen.sh requires timestamps to
#    be unique within each capture, which the hex sources guarantee.
for pcap in $PCAPS; do
	index="$tmp.index.$pcap"
	if ! "$TCPDUMP" -r "$pcapdir/$pcap.pcap" -n --number > "$index" 2>/dev/null; then
		echo "gen.sh: tcpdump -r failed reading $pcapdir/$pcap.pcap" >&2
		exit 1
	fi
	while IFS='|' read -r name expr; do
		if ! "$TCPDUMP" -r "$pcapdir/$pcap.pcap" -n --number "$expr" > "$tmp" 2>/dev/null; then
			echo "gen.sh: tcpdump -r failed: $pcap / $expr" >&2
			exit 1
		fi
		awk '
			FNR == NR {
				if ($1 !~ /^[0-9]+$/) next
				if ($2 in frame) { print "gen.sh: duplicate timestamp " $2 > "/dev/stderr"; exit 1 }
				frame[$2] = $1
				next
			}
			/^ *[0-9]+ / {
				if (!($2 in frame)) { print "gen.sh: unmapped match " $2 > "/dev/stderr"; exit 1 }
				print frame[$2]
			}
		' "$index" "$tmp" > "golden/${name}__${pcap}.golden"
	done <<LIST
$FILTERS
LIST
	rm -f "$index"
done

echo "gen.sh: done" >&2
