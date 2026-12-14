#!/bin/sh
# Re-fetch the bpf_conformance test data at a pinned commit.
set -eu
SHA=${1:-698e379525f44cf422bc1dbd43efe8495a76ab87}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp/bc"
git -C "$tmp/bc" fetch -q --depth 1 https://github.com/Alan-Jowett/bpf_conformance "$SHA"
git -C "$tmp/bc" checkout -q FETCH_HEAD
rm -f "$here"/*.data
cp "$tmp"/bc/tests/*.data "$here"/
cp "$tmp"/bc/LICENSE "$here"/LICENSE
echo "fetched $(git -C "$tmp/bc" rev-parse HEAD); update SOURCES.md if the pin changed"
