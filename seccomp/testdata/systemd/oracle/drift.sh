#!/usr/bin/env bash
# drift.sh runs the systemd oracle for both trees of goldens on this machine,
# replays the fresh dumps with the oracle tests and reports what differs from
# the committed ones:
#
#   seccomp/testdata/systemd              the decoder fixtures (../units)
#   seccomp/policy/testdata/systemd       the drop-ins of the policy compiler
#
# It writes into the working tree, so a run on a clean checkout is also how
# the goldens of a new machine are made: commit what it leaves.
#
#   seccomp/testdata/systemd/oracle/drift.sh [dir ...]
#
# The arguments are rows of releases.tsv, as for gen.sh. With DRIFT_DIFF=FILE
# the differences go to FILE as well. The kernel line of INFO is the kernel of
# the host, not of the release, so it is left out of the comparison. Exit
# status 1 means a run failed or the dumps differ; the systemd-oracle workflow
# runs this weekly on x86_64.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
cd "$root"

status=0

echo "== decoder goldens"
"$here/gen.sh" "$@" || status=1

echo "== policy goldens"
SDO_UNITS=seccomp/policy/testdata/systemd SDO_OUT=seccomp/policy/testdata/systemd "$here/gen.sh" "$@" || status=1

echo "== replay"
go test -count=1 ./seccomp -run 'TestSystemd(Groups)?Oracle' || status=1
go test -count=1 ./seccomp/policy -run 'TestSystemd(Oracle|Probe|OracleMachines)$' || status=1

echo "== compare"
trees=(seccomp/testdata/systemd seccomp/policy/testdata/systemd)
# Compare with HEAD through an index of our own, in which new files are
# marked to be added so that they show; the real index is not touched.
index=$(mktemp)
trap 'rm -f "$index"' EXIT
GIT_INDEX_FILE=$index git read-tree HEAD
GIT_INDEX_FILE=$index git add --intent-to-add -- "${trees[@]}"
# systemd adds the architectures of SystemCallArchitectures= from a hash set.
# The archs-multi filter of 245 to 247 checks three besides the host's, in an
# order that changes with each start of systemd; from 248 it checks one. The
# replay judges these files, the comparison leaves them out.
unstable=(
	':(exclude,glob)seccomp/testdata/systemd/v245-*/*/archs-multi.filters'
	':(exclude,glob)seccomp/testdata/systemd/v246-*/*/archs-multi.filters'
	':(exclude,glob)seccomp/testdata/systemd/v247-*/*/archs-multi.filters'
)
diff=$(GIT_INDEX_FILE=$index git diff --ignore-matching-lines='^kernel: ' -- "${trees[@]}" "${unstable[@]}")

if [ -n "$diff" ]; then
	printf '%s\n' "$diff" | git apply --stat - 2>/dev/null || true
	if [ -n "${DRIFT_DIFF:-}" ]; then
		printf '%s\n' "$diff" >"$DRIFT_DIFF"
	fi
	echo "the dumps of real systemd differ from the committed goldens" >&2
	status=1
else
	echo "no drift"
fi

exit $status
