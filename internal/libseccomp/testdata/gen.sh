#!/bin/sh
# Regenerate testdata/names.txt and ztables.go: build every libseccomp release
# of releases.sh in a pinned container, ask each what a rule for every system
# call name of ../since/testdata/syscalls_*.txt does, and merge the answers.
#
# Needs go, the network and docker on an x86_64 engine. DOCKER is the docker
# command (default: docker); it takes the build context and the names on stdin,
# so it may run docker on another machine. libseccomp (LGPL) is only built in
# the image: nothing of it is committed but what it answers.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DOCKER=${DOCKER:-docker}
IMAGE=bpf-libseccomp-names

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# "arch name number" for every architecture and every name of any table, with
# -1 where the architecture's table lacks the name.
SINCE=$HERE/../../since/testdata
cat "$SINCE"/syscalls_*.txt | awk '!/^#/ { print $1 }' | LC_ALL=C sort -u >"$TMP/names"
for a in x86_64:x86_64 x86:i386 x32:x32 aarch64:aarch64 arm:arm riscv64:riscv64; do
	awk -v arch="${a%:*}" '
		/^#/ { next }
		FNR == NR { nr[$1] = $2; next }
		{ print arch, $1, ($1 in nr) ? nr[$1] : -1 }
	' "$SINCE/syscalls_${a#*:}.txt" "$TMP/names"
done >"$TMP/calls"

tar -C "$HERE" -cf - Dockerfile releases.sh resolve.c |
	$DOCKER build --platform linux/amd64 -t "$IMAGE" - >"$TMP/build.log" 2>&1 ||
	{ tail -60 "$TMP/build.log" >&2; exit 1; }
$DOCKER run --platform linux/amd64 -i --rm "$IMAGE" <"$TMP/calls" >"$TMP/raw"

cd "$HERE/.."
go run mktable.go -raw "$TMP/raw"
