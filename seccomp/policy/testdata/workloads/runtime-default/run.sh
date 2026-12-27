#!/bin/sh
# The script of the runtime-default workload: nginx serves, logs and reloads
# as for internet-facing-daemon, and under the baseline a program in the
# container cannot create a user namespace.
set -eu

sh "$(dirname "$0")/../internet-facing-daemon/run.sh"

[ "$WORKLOAD_FILTERED" = 1 ] || exit 0

# shellcheck disable=SC2086
if out=$($WORKLOAD_EXEC unshare --user true 2>&1); then
	echo "workload: unshare --user was not refused" >&2
	exit 1
fi
echo "$out" | grep -q "Operation not permitted" || { echo "workload: unshare: $out" >&2; exit 1; }
echo "workload ok: unshare --user refused"
