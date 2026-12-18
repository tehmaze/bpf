# The systemd of a nixpkgs revision (the build NixOS ships), booted as init by
# gen.sh. BASE is NixOS/nixpkgs@REVISION; the image below only supplies nix.
FROM nixos/nix@sha256:c6d705b3a31501522d4492c4c136d785618a593ea0f30a6be1cbf3e5d8e0fc90
ARG BASE
RUN nix-env -f "https://github.com/NixOS/nixpkgs/archive/${BASE#NixOS/nixpkgs@}.tar.gz" -iA systemd procps libseccomp \
 && mkdir -p /sbin /usr/local/bin /etc/systemd/system \
 && ln -s "$(readlink -f /root/.nix-profile/lib/systemd/systemd)" /sbin/init \
 && nix-env -q libseccomp >/etc/libseccomp-version \
 && printf 'PRETTY_NAME="NixOS (nixpkgs %s)"\n' "$(nix-env -q systemd)" >/etc/os-release \
 && nix-collect-garbage >/dev/null
ENV PATH=/usr/local/bin:$PATH
# Older nixpkgs builds search /etc only and expect NixOS to link the units of
# the package there.
ENV SYSTEMD_UNIT_PATH=/etc/systemd/system:/root/.nix-profile/example/systemd/system:/root/.nix-profile/lib/systemd/system
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
