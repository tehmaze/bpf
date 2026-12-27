#!/bin/sh
# Rebuilds the objects of the verifier examples from the C files next to it, with
# the clang and libbpf headers of Debian 13. Needs Docker.
set -eu

here=$(cd "$(dirname "$0")" && pwd)

docker run --rm -v "$here:/src" -w /src debian:13 sh -c '
	apt-get update -qq
	apt-get install -y -qq --no-install-recommends clang libbpf-dev >/dev/null
	for name in count bad-count connect; do
		clang -target bpfel -mcpu=v3 -O2 -g -fno-ident -Wall -Werror \
			-I"/usr/include/$(uname -m)-linux-gnu" \
			-ffile-prefix-map=/src/= -fdebug-prefix-map=/src=. \
			-c "$name.c" -o "$name.o"
	done
	clang --version | head -n 1
'
