#!/bin/sh
# Starts nginx twice, without a filter and under the baseline, and checks that
# it serves a page both times and that the filter is in force the second time.
set -eu

bpf-seccomp compile -to docker -builtin internet-facing-daemon -o profile.json 2>/dev/null

check() {
	name=$1 opt=$2 want=$3
	id=$(docker run -d --rm --security-opt "$opt" -p 127.0.0.1:8080:80 nginx:stable)
	trap 'docker stop "$id" >/dev/null' EXIT
	for _ in $(seq 20); do
		curl -fsS -o /dev/null http://127.0.0.1:8080/ 2>/dev/null && break
		sleep 0.5
	done
	curl -fsS -o /dev/null http://127.0.0.1:8080/
	mode=$(docker exec "$id" sh -c 'sed -n "s/^Seccomp:\t//p" /proc/1/status')
	[ "$mode" = "$want" ] || { echo "$name: Seccomp is $mode, want $want" >&2; exit 1; }
	echo "$name: served a page, Seccomp: $mode"
	docker stop "$id" >/dev/null
	trap - EXIT
}

check control seccomp=unconfined 0
check filtered "seccomp=$PWD/profile.json" 2
