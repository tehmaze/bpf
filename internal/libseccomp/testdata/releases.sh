#!/bin/sh
# Builds /out/resolve-<release> for every release below, inside the image.
# Each is "release commit-of-the-tag".
set -eu
git clone -q https://github.com/seccomp/libseccomp /src
mkdir /out
while read -r release commit; do
	rm -rf /build
	git -C /src worktree add -q --force /build "$commit"
	cd /build
	test "$(git rev-parse "v$release^{commit}")" = "$commit"
	{ ./autogen.sh && ./configure --enable-python=no --enable-shared=no && make -j8; } >/tmp/build.log 2>&1 ||
		{ tail -50 /tmp/build.log; exit 1; }
	gcc -O1 -Wall -Werror -Iinclude -o "/out/resolve-$release" /resolve.c src/.libs/libseccomp.a
	echo "$release" >>/out/releases
	cd /
	git -C /src worktree remove --force /build
done <<LIST
2.4.0 4d64011741375bb1a4ba7d71905ca37b97885083
2.4.1 fb43972ea1aab24f2a70193fb7445c2674f594e3
2.4.2 1b6cfd1fc0b7499a28c24299a93a80bd18619563
2.4.3 1dde9d94e0848e12da20602ca38032b91d521427
2.4.4 8c76d7bb694a3f072c5f791c812bb4e2ea385f89
2.5.0 f13f58efc690493fe7aa69f54cb52a118f3769c1
2.5.1 4bf70431a339a2886ab8c82e9a45378f30c6e6c7
2.5.2 9b07575c31840e2d2c6f810b3c7f854d2a952d77
2.5.3 57357d2741a3b3d3e8425889a6b79a130e0fa2f3
2.5.4 f33f95014b36f97b42f0c2290e96d5c31647ed10
2.5.5 f0b04ab0b4fc0bc2cde6da1f407b4a487fe6d78f
2.5.6 292a4aa70d70908b75a29568727576680fbdf5f5
2.6.0 c7c0caed1d04292500ed4b9bb386566053eb9775
2.6.1 a81cc2de8ee7a33633defc88bb8a2d986b421613
2.6.2 72d90906ebcc6a2706868d58404e10a3086ed142
LIST
rm -rf /src /tmp/build.log
