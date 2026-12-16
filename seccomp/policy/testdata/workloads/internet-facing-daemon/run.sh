#!/bin/sh
# The script of the internet-facing-daemon workload. The test starts nginx
# under the compiled baseline and runs this on the host with:
#
#   WORKLOAD_MODE    docker or systemd
#   WORKLOAD_HTTP    host:port of port 80
#   WORKLOAD_HTTPS   host:port of port 443
#   WORKLOAD_EXEC    prefix that runs a program in the workload's container
#   WORKLOAD_RELOAD  command that sends the service the reload signal
#
# Exit status 0 means that nginx serves, logs and reloads.
set -eu

fail() { echo "workload: $*" >&2; exit 1; }

get() { curl -ksS --max-time 10 "$1" 2>&1; }

# 1. It serves a page over HTTP and over TLS.
for i in $(seq 40); do
	get "http://$WORKLOAD_HTTP/" | grep -q "workload ok" && break
	[ "$i" = 40 ] && fail "no answer over HTTP"
	sleep 0.5
done
get "https://$WORKLOAD_HTTPS/" | grep -q "workload ok" || fail "no answer over TLS"

# 2. It writes its logs.
# shellcheck disable=SC2086
$WORKLOAD_EXEC cat /var/log/nginx/access.log | grep -q '"GET / HTTP/1.1" 200' || fail "no access log line"
# shellcheck disable=SC2086
$WORKLOAD_EXEC cat /var/log/nginx/error.log | grep -q "start worker process" || fail "no error log line"

# 3. It reloads on HUP, and serves again afterwards.
$WORKLOAD_RELOAD || fail "reload failed"
for i in $(seq 20); do
	# shellcheck disable=SC2086
	$WORKLOAD_EXEC cat /var/log/nginx/error.log | grep -q "signal 1 (SIGHUP)" && break
	[ "$i" = 20 ] && fail "no reconfiguring line in the error log"
	sleep 0.5
done
get "http://$WORKLOAD_HTTP/" | grep -q "workload ok" || fail "no answer after the reload"
get "https://$WORKLOAD_HTTPS/" | grep -q "workload ok" || fail "no answer over TLS after the reload"

echo "workload ok: served over HTTP and TLS, logged, reloaded"
