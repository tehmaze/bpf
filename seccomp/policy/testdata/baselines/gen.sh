#!/bin/sh
# Regenerates sources.tsv, the table the internet-facing-daemon baseline is
# drafted from, and ../docker-default.yaml. The inputs are committed:
# seccomp/testdata (Docker and containers-common profiles), the systemd group
# tables of package seccomp, units.raw.txt and the hand-written decisions.tsv.
# `go test` never runs this. units.sh refreshes units.raw.txt and needs docker.
# Usage: sh seccomp/policy/testdata/baselines/gen.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../internal/mkfixtures"
go run . baselines "$here/sources.tsv"
go run . docker-default "$here/../docker-default.yaml"
