# Pinned build environment for names.txt: one resolver per libseccomp release,
# statically linked to that release. See gen.sh.
FROM debian@sha256:d365f4920711a9074c4bcd178e8f457ee59250426441ab2a5f8106ed8fe948eb
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential git ca-certificates gperf autoconf automake libtool pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY resolve.c releases.sh /
RUN sh /releases.sh
ENTRYPOINT ["sh", "-c", "cat >/calls && for r in $(cat /out/releases); do /out/resolve-$r $r </calls || exit 1; done"]
