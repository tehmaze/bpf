# Pinned build environment for the seccomp fixtures. See gen.sh.
FROM debian@sha256:d365f4920711a9074c4bcd178e8f457ee59250426441ab2a5f8106ed8fe948eb
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential git ca-certificates gperf autoconf automake libtool pkg-config \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/seccomp/libseccomp /src && cd /src \
    && git checkout v2.5.5 \
    && ./autogen.sh && ./configure --enable-python=no --prefix=/usr/local \
    && make -j4 && make install && ldconfig \
    && cp tools/scmp_bpf_sim /usr/local/bin/
