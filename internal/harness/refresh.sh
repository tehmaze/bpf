#!/usr/bin/env bash
# The verify steps of the refresh workflows (since-refresh.yml and
# profiles.yml), shared by those workflows and by a local replay of a run:
#
#   refresh.sh apply KIND DIR    apply the run's artifacts, downloaded to DIR
#   refresh.sh regenerate KIND   regenerate what follows from them
#   refresh.sh test KIND         run every test that checks them
#   refresh.sh replay RUN        download the artifacts of the GitHub Actions
#                                run RUN and do the three above in a scratch
#                                worktree of HEAD
#
# KIND is "since" or "profiles". DIR holds the artifacts as the verify jobs
# download them: tables.tar (since) or manifest/ (profiles), and new/ with
# the probed profiles/ and crosscheck/ of every probe job merged. Every step
# but replay runs in the repository root.
#
# test runs every command and fails at the end, so one run shows all the
# failures. A replay probes no kernel: it reuses what the run's probe jobs
# found and needs only go, git and an authenticated gh. It answers in minutes
# what a dry run of the workflow answers in an hour, and checks the code of
# HEAD, so a fix can be tried against the run's data before it is pushed.
set -euo pipefail

usage() {
	sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

kind() {
	case "${1:-}" in
	since | profiles) ;;
	*) usage ;;
	esac
}

# merge copies the probed profiles and cross-checks of DIR/new.
merge() {
	local dir=$1 f
	for f in "$dir"/new/profiles/*.json; do
		[ -e "$f" ] && cp "$f" kernel/profiles/
	done
	for f in "$dir"/new/crosscheck/*.json; do
		[ -e "$f" ] && cp "$f" kernel/testdata/crosscheck/
	done
	return 0
}

apply() {
	kind "$1"
	local dir=$2
	case "$1" in
	since)
		# Only what the refresh generates: the tables, their Go code and
		# the kernel pins. An archive of an older run may hold more of
		# internal/since, such as its tests, which stay as they are here.
		local x f s
		x=$(mktemp -d)
		tar -xf "$dir/tables.tar" -C "$x"
		rm -rf internal/since/testdata
		cp -R "$x/internal/since/testdata" internal/since/testdata
		cp "$x"/internal/since/z*.go internal/since/
		cp "$x/internal/harness/vmrun/kernels.txt" internal/harness/vmrun/kernels.txt
		cp "$x/internal/harness/distro/kernels.txt" internal/harness/distro/kernels.txt
		rm -rf "$x"
		# A pin that is gone takes its mainline profile with it.
		for f in kernel/profiles/mainline-*.json; do
			s=$(basename "$f" .json)
			s=${s#mainline-}
			s=${s%-arm64}
			grep -q "^$s " internal/harness/vmrun/kernels.txt || git rm -q "$f"
		done
		;;
	profiles)
		cp "$dir/manifest/internal/harness/distro/kernels.txt" internal/harness/distro/kernels.txt
		;;
	esac
	merge "$dir"
}

# The aliases follow the manifest: a new newest RHEL minor release takes
# "rhel-9" from the previous one, whose file was not probed again. An
# exception of profile_exceptions.txt that no profile needs any more (the
# probe now decides it) is removed; a difference that nothing explains still
# fails the tests, as its reason needs a person.
regenerate() {
	kind "$1"
	go run -C internal/harness ./cmd/bpf-loadcheck profile aliases -root ../..
	if [ "$1" = since ]; then
		go test ./kernel -run TestGolden -update
		# The examples of the documentation judge for the newest release.
		go test ./cmd/bpf-verify -run TestWebsite -update
	fi
	go test -C internal/harness ./profiles -run "TestBackports|TestNonBackporting" -update
	go run -C internal/harness ./cmd/bpf-loadcheck profile table -root ../.. -write docs/profiles.md
}

test_() {
	kind "$1"
	local failed=0
	case "$1" in
	since)
		go test ./internal/since/... ./internal/mksince/... ./ebpf/... ./seccomp/... ./kernel/... ./cmd/... || failed=1
		go test -C internal/harness ./vmrun/... ./distro/... ./profiles/... ./kernelbtf/... ./cmd/bpf-loadcheck/... ./cmd/bpf-distro/... || failed=1
		;;
	profiles)
		go test ./kernel/... || failed=1
		go test -C internal/harness ./distro/... ./profilesbot/... ./profiles/... ./cmd/bpf-loadcheck/... ./cmd/bpf-distro/... || failed=1
		;;
	esac
	return "$failed"
}

replay() {
	local run=${1:-} kind wt dir d
	[ -n "$run" ] || usage
	case "$(gh run view "$run" --json workflowName --jq .workflowName)" in
	since-refresh) kind=since ;;
	profiles) kind=profiles ;;
	*)
		echo "refresh.sh: run $run is not of since-refresh or profiles" >&2
		exit 2
		;;
	esac

	dir=$(mktemp -d "${TMPDIR:-/tmp}/refresh-replay-$run.XXXXXX")
	wt="$dir/tree"
	echo "refresh.sh: replaying $kind run $run on $(git rev-parse --short HEAD) in $wt" >&2
	if [ "$kind" = since ]; then
		gh run download "$run" -n tables -D "$dir"
		gh run download "$run" -p 'since-profile-*' -D "$dir/dl"
	else
		gh run download "$run" -n manifest -D "$dir/manifest"
		gh run download "$run" -p 'profile-*' -D "$dir/dl"
	fi
	# merge-multiple: one new/ with the files of every probe job.
	mkdir -p "$dir/new/profiles" "$dir/new/crosscheck"
	for d in "$dir"/dl/*/; do
		[ -d "$d/profiles" ] && cp "$d"/profiles/*.json "$dir/new/profiles/"
		[ -d "$d/crosscheck" ] && cp "$d"/crosscheck/*.json "$dir/new/crosscheck/" 2> /dev/null
		true
	done

	git worktree add -q --detach "$wt" HEAD
	# Each step runs as its own process: set -e does not hold in a function
	# whose status is tested.
	local self="$wt/internal/harness/refresh.sh" status=0
	# They run in the scratch tree: each goes to the top of the checkout it
	# starts in.
	(cd "$wt" && "$self" apply "$kind" "$dir" && "$self" regenerate "$kind" && "$self" test "$kind") || status=$?
	if [ "$status" -eq 0 ]; then
		echo "refresh.sh: run $run verifies on $(git rev-parse --short HEAD)" >&2
		git worktree remove --force "$wt"
		rm -rf "$dir"
	else
		echo "refresh.sh: run $run fails on $(git rev-parse --short HEAD); the tree is kept in $wt" >&2
		echo "refresh.sh: remove it with: git worktree remove --force $wt" >&2
	fi
	return "$status"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
apply) [ $# -eq 2 ] || usage; cd "$(git rev-parse --show-toplevel)"; apply "$@" ;;
regenerate) [ $# -eq 1 ] || usage; cd "$(git rev-parse --show-toplevel)"; regenerate "$@" ;;
test) [ $# -eq 1 ] || usage; cd "$(git rev-parse --show-toplevel)"; test_ "$@" ;;
replay) [ $# -eq 1 ] || usage; cd "$(git rev-parse --show-toplevel)"; replay "$@" ;;
*) usage ;;
esac
