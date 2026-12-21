#!/bin/sh
# Regenerates cbpf/testdata/ext: libpcap bytecode (Linux, in docker) and the
# macOS-tcpdump goldens for the tagged VLAN frames.
#
# Usage: sh cbpf/testdata/ext/gen.sh        (needs docker, tcpdump, python3)
#
# Outputs (committed; `go test` never needs docker):
#   <name>.dd/.filter/.dlt   libpcap program, expression, link type
#   pcap/vlan_frames.pcap/.txt   tagged frames (frames.py) and a hexdump
#   golden/<name>__vlan_frames.golden   1-based frame numbers tcpdump matches
set -eu
TZ=UTC
export TZ
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
. "$here/../../../scripts/lib/tools.sh"
TCPDUMP=${TCPDUMP:-$(find_tool tcpdump)}
PYTHON=${PYTHON:-python3}
# debian:bookworm-20250520-slim, linux/arm64 index digest.
IMAGE=${IMAGE:-debian@sha256:90522eeb7e5923ee2b871c639059537b30521272f10ca86fdbbbb2b75a8c40cd}
LIBPCAP_VERSION=1.10.3-1

rm -f libpcap.version ./*.dd ./*.filter ./*.dlt golden/*.golden
mkdir -p pcap golden

# 1. Bytecode from Linux libpcap. A live handle is required: libpcap only
#    enables the SKF_AD_VLAN_TAG_PRESENT code path on live Linux handles.
#    Rejected probes ("#reject" lines) must really be rejected.
sed 's/^#reject //' filters.list | grep -v '^#' > .list.tmp
trap 'rm -f .list.tmp .index.tmp .match.tmp' EXIT
docker run --rm --platform linux/arm64 -v "$here":/work "$IMAGE" sh -c "
	set -eu
	apt-get update -qq >/dev/null
	apt-get install -y -qq gcc libc6-dev libpcap-dev=$LIBPCAP_VERSION libpcap0.8-dev=$LIBPCAP_VERSION >/dev/null
	gcc -O1 -o /tmp/gen /work/gen.c -lpcap
	/tmp/gen /work /work/.list.tmp
	dpkg -s libpcap0.8-dev | sed -n 's/^Version: /libpcap /p' > /work/libpcap.version
"
for n in $(sed -n 's/^#reject \([^|]*\)|.*/\1/p' filters.list); do
	[ ! -e "$n.dd" ] || { echo "gen.sh: $n was expected to be rejected" >&2; exit 1; }
done
# Sanity: extension-bearing filters must contain 0xfffff0xx loads.
for n in vlan vlan_100 vlan_tcp_80 vlan_ip vlan_5_ip6 vlan_100_vlan_200 not_vlan_tcp not_vlan ip_and_vlan tcp_and_vlan_100 inbound outbound ifindex_2; do
	grep -qi '0xfffff0' "$n.dd" || { echo "gen.sh: $n.dd has no ancillary load" >&2; exit 1; }
done
for n in inbound_sll outbound_sll inbound_sll2 ifindex_2_sll2; do
	! grep -qi '0xfffff0' "$n.dd" || { echo "gen.sh: $n.dd unexpectedly has an ancillary load" >&2; exit 1; }
done

# 2. Tagged frames.
"$PYTHON" -I frames.py pcap

# 3. Goldens (not for ip_and_vlan / tcp_and_vlan_100: macOS libpcap 1.10.1 rejects
#    those expressions as matching nothing, so they only have semantic vectors): macOS tcpdump on the tagged frames; match ordinals are mapped
#    to frame numbers via the (unique) timestamps, as in cbpf/testdata/gen.sh.
"$TCPDUMP" -r pcap/vlan_frames.pcap -n --number > .index.tmp 2>/dev/null
for n in vlan vlan_100 vlan_0 vlan_4095 vlan_tcp_80 vlan_ip vlan_5_ip6 vlan_100_vlan_200 not_vlan not_vlan_tcp; do
	"$TCPDUMP" -r pcap/vlan_frames.pcap -n --number "$(cat "$n.filter")" > .match.tmp 2>/dev/null
	awk '
		FNR == NR { if ($1 ~ /^[0-9]+$/) frame[$2] = $1; next }
		/^ *[0-9]+ / { if (!($2 in frame)) { print "unmapped " $2 > "/dev/stderr"; exit 1 } print frame[$2] }
	' .index.tmp .match.tmp > "golden/${n}__vlan_frames.golden"
done
echo "gen.sh: done" >&2
