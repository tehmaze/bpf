#!/bin/sh
# Regenerates the BPF test fixtures in testdata/ from the hand-written hex
# sources in testdata/pcap/*.txt and the filter table below.
#
# Usage (from the repo root or the testdata directory):
#   sh testdata/gen.sh
#
# Outputs:
#   pcap/<name>.pcap                 classic libpcap captures (text2pcap -F pcap)
#   filters/<name>.filter            one-line filter expression
#   filters/<name>.dd                tcpdump -dd output for that filter
#   golden/<filter>__<pcap>.golden   1-based frame numbers tcpdump matches
#
# The output is deterministic: text2pcap is given explicit timestamps and
# no wall-clock time is used anywhere.
set -eu

TZ=UTC
export TZ
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

TCPDUMP=${TCPDUMP:-/usr/sbin/tcpdump}
TEXT2PCAP=${TEXT2PCAP:-text2pcap}
PYTHON=${PYTHON:-python3}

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

# Pcap captures built from pcap/<name>.txt.
PCAPS='ip4_tcp ip4_udp_icmp ip6 l2_arp_vlan ipv4_frag_opts misc_len'

# Records to truncate after text2pcap, as name:index:caplen. The original
# length of each record is kept, so caplen < len. Index is 0-based.
TRUNCATE='misc_len:2:30 misc_len:3:20'

rm -f pcap/*.pcap filters/*.filter filters/*.dd golden/*.golden
mkdir -p pcap filters golden

# 1. Hex dumps to classic pcap. Fixed full-date timestamps keep this deterministic.
for name in $PCAPS; do
	"$TEXT2PCAP" -q -F pcap -t '%Y-%m-%d %H:%M:%S.%f' "pcap/$name.txt" "pcap/$name.pcap" >/dev/null 2>&1
done

# 2. Truncate selected records (caplen < len) in place.
for name in $PCAPS; do
	specs=""
	for t in $TRUNCATE; do
		case $t in
			"$name:"*)
				rest=${t#"$name:"}
				specs="$specs ${rest%%:*}:${rest#*:}"
				;;
		esac
	done
	[ -n "$specs" ] || continue
	"$PYTHON" -I - "pcap/$name.pcap" $specs <<'PY'
import struct, sys

path = sys.argv[1]
trunc = {}
for spec in sys.argv[2:]:
    idx, caplen = spec.split(':')
    trunc[int(idx)] = int(caplen)

with open(path, 'rb') as f:
    data = f.read()
if data[:4] != b'\xd4\xc3\xb2\xa1':
    sys.exit('expected little-endian classic pcap')

out = [data[:24]]
pos = 24
idx = 0
while pos < len(data):
    ts_s, ts_us, caplen, origlen = struct.unpack('<IIII', data[pos:pos + 16])
    body = data[pos + 16:pos + 16 + caplen]
    if idx in trunc:
        n = trunc[idx]
        out.append(struct.pack('<IIII', ts_s, ts_us, n, origlen))
        out.append(body[:n])
    else:
        out.append(data[pos:pos + 16 + caplen])
    pos += 16 + caplen
    idx += 1

with open(path, 'wb') as f:
    f.write(b''.join(out))
PY
done

# 3. Filter files and tcpdump -dd programs. The program is compiled against
#    the first capture; all captures share linktype and snaplen.
ref="pcap/ip4_tcp.pcap"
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

# 4. Golden frame lists for every filter x pcap pair.
#    tcpdump --number counts the packets it prints, so under a filter it
#    gives match ordinals, not file frame numbers. Instead, number every
#    frame of the capture once (unfiltered listing), then map each matching
#    line back to its frame via its timestamp. gen.sh requires timestamps to
#    be unique within each capture, which the hex sources guarantee.
for pcap in $PCAPS; do
	index="$tmp.index.$pcap"
	if ! "$TCPDUMP" -r "pcap/$pcap.pcap" -n --number > "$index" 2>/dev/null; then
		echo "gen.sh: tcpdump -r failed reading pcap/$pcap.pcap" >&2
		exit 1
	fi
	while IFS='|' read -r name expr; do
		if ! "$TCPDUMP" -r "pcap/$pcap.pcap" -n --number "$expr" > "$tmp" 2>/dev/null; then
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
