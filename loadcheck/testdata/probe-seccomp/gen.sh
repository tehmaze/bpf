#!/bin/sh
# Records the fixtures of this directory: what the seccomp and system call
# probes of loadcheck.Probe saw on real kernels (TestProbeSeccompEvidence):
#
#   actions_avail.txt     /proc/sys/kernel/seccomp/actions_avail, verbatim
#   tracefs_events.txt    the sys_enter_* events of events/syscalls (names)
#   kallsyms_strong.txt   the system call entry points that /proc/kallsyms has
#   kallsyms_weak.txt     as a function (T) and as a weak stub (W): names only,
#                         no addresses and no other symbols
#   seccomp.txt           what the probes made of the seccomp features
#   syscalls_*.txt        what the tracefs and kallsyms methods made of the calls
#
# Each kernel boots in qemu through "make loadcheck"; the test writes to the
# directory that -dump-logs names, and the files are copied to <kernel>/.
#
# Usage: gen.sh [series ...]   (default: 4.19 6.1 7.3)
#
# The kernels are disposable VMs. Never run the probe tests on a machine you
# cannot lose.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"

[ $# -gt 0 ] || set -- 4.19 6.1 7.3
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
		LOADCHECK_ARGS='-test.v -test.run=TestProbeSeccompEvidence' || true
	[ -d "$dump/$k/probe-seccomp" ] || { echo "no recordings for $k" >&2; continue; }
	rm -rf "$here/$k"
	mkdir -p "$here/$k"
	cp "$dump/$k"/probe-seccomp/*.txt "$here/$k"/
done
echo "recorded: $(ls "$here")"
