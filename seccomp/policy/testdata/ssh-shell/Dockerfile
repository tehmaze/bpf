# The image of the ssh-shell workload suites: an interactive SSH host with the
# tools the suites use. Debian 12 is the base of the oracle row v252-debian12.
# The tools of the staging and development suites are installed for all three,
# so that the production suite can check that the filter stops them.
FROM debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    openssh-server sudo procps vim tar gzip curl python3 passwd util-linux \
    strace gdb linux-perf \
 && rm -rf /var/lib/apt/lists/* \
 && ssh-keygen -A \
 && mkdir -p /run/sshd
EXPOSE 22
