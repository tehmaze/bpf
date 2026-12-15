# Pinned build environment for the uapi constants and the argument widths. See
# gen.sh. The base is the same Debian image as the libseccomp oracle.
FROM debian@sha256:d365f4920711a9074c4bcd178e8f457ee59250426441ab2a5f8106ed8fe948eb
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang git ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
