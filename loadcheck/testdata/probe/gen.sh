#!/bin/sh
# Records the probe fixtures of this directory: what loadcheck.Probe saw on
# real kernels, as the errnos and verifier logs that the classifier replays
# (TestProbeReplay). Each kernel boots in qemu through "make loadcheck"; the
# test TestProbeMatchesMainline writes its recordings to the directory that
# -dump-logs names, and they are copied to <kernel>/.
#
# Usage: gen.sh [series ...]   (default: 4.19 7.3, the oldest and the newest)
#
# The kernels are disposable VMs. Never run the probe tests on a machine you
# cannot lose.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"

[ $# -gt 0 ] || set -- 4.19 7.3
out=build/loadcheck
dump=$out/dump
rm -rf "$out"

# The flags that "make loadcheck" passes, and the dump of the logs.
show=$(mktemp)
trap 'rm -f "$show"' EXIT
printf 'show-flags:\n\t@echo $(LOADCHECK_FLAGS)\n' >"$show"
flags=$(make -s -f Makefile -f "$show" show-flags)

for k in "$@"; do
	make loadcheck KERNEL="$k" \
		LOADCHECK_FLAGS="$flags -dump-logs $dump" \
		LOADCHECK_ARGS='-test.v -test.run=TestProbe' || true
	[ -d "$dump/$k/probe" ] || { echo "no recordings for $k" >&2; continue; }
	rm -rf "$here/$k"
	mkdir -p "$here/$k"
	cp "$dump/$k"/probe/*.json "$here/$k"/
done
echo "recorded: $(ls "$here")"
