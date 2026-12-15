# Pinned build environment for the classic BPF assembler fixtures: the
# kernel's own bpf_asm (tools/bpf) at tag v6.12. See gen.sh.
FROM debian@sha256:d365f4920711a9074c4bcd178e8f457ee59250426441ab2a5f8106ed8fe948eb
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential git ca-certificates flex bison \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch v6.12 --filter=blob:none --sparse \
        https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git /linux \
    && cd /linux && git sparse-checkout set tools/bpf tools/include tools/scripts tools/build include/uapi \
    && make -C tools/bpf bpf_asm \
    && cp tools/bpf/bpf_asm /usr/local/bin/
