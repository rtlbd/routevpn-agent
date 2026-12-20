#!/bin/sh
# Builds the Debian 13 image of the direct AmneziaWG engine used by
# `make test-awg` (test/awg/run.sh) and the awg mode of the end-to-end test,
# and prints its name.
#
# The engine is the pinned amneziawg-go (pins.sh), built by build-engine.sh
# exactly as the release builds it, installed where install.sh puts it:
# /usr/local/libexec/routevpn/amneziawg-go (root:root 0755) with
# amneziawg-go.version beside it. The image has the users of a node (the
# engine's routevpn-awg, the Agent's routevpn-agent, the UAPI group
# routevpn-uapi with only the Agent in it), nftables, iproute2, setpriv,
# perl-base (the helper's `exec` binds the UAPI socket with it) and
# systemd's tools (systemd-tmpfiles for the helper's check,
# systemd-analyze verify and security --offline; systemd does not run as
# PID 1 in the container).
#
# The deploy/ files (helper, units, nft template) are NOT in the image: the
# tests copy them in from the checkout at run time, so the image does not
# have to be rebuilt for a change to them. supervise.sh stands in for
# systemd's routevpn-awg@.service in a container (no PID 1 systemd there).
#
#   ENGINE_IMAGE_ARCH   the platform's architecture (default: go env GOARCH)
#   ENGINE_BASE_IMAGE   the base image (default debian:13-slim, the production
#                       OS). Only for a host without access to the Debian
#                       archive: an image that already has nft, ip, setpriv,
#                       ps and perl, used as it is (the packages are not installed
#                       then). run.sh prints the base's os-release, and a
#                       result from another base is not a Debian 13 result.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=test/awg/pins.sh
. "$here/pins.sh"
arch=${ENGINE_IMAGE_ARCH:-$(go env GOARCH)}
base=${ENGINE_BASE_IMAGE:-debian:13-slim}
image=routevpn-agent-awg-engine-test:$AWG_GO_TAG-$arch
[ "$base" = debian:13-slim ] || image=$image-otherbase
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$here/build-engine.sh" "$work/ctx" "$arch"
cp "$here/supervise.sh" "$work/ctx/supervise.sh"
cat > "$work/ctx/Dockerfile" <<DOCKERFILE
FROM $base
RUN if [ "$base" = debian:13-slim ]; then \\
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
        nftables iproute2 procps systemd kmod perl-base && rm -rf /var/lib/apt/lists/*; \\
    else for t in nft ip setpriv ps perl; do command -v \$t >/dev/null || { echo "base $base has no \$t" >&2; exit 1; }; done; fi
RUN groupadd --system routevpn-awg && groupadd --system routevpn-uapi \\
 && useradd --system --gid routevpn-awg --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin routevpn-awg \\
 && useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin routevpn-agent \\
 && usermod -aG routevpn-uapi routevpn-agent \\
 && install -d -m 0755 /usr/local/libexec/routevpn /etc/routevpn-agent/awg /var/lib/routevpn-agent
COPY --chmod=0755 amneziawg-go-linux-$arch /usr/local/libexec/routevpn/amneziawg-go
COPY --chmod=0644 amneziawg-go.version /usr/local/libexec/routevpn/amneziawg-go.version
COPY --chmod=0755 supervise.sh /usr/local/sbin/rv-supervise
DOCKERFILE
docker build -q --platform "linux/$arch" -t "$image" "$work/ctx" >/dev/null
v=$(docker run --rm --entrypoint cat "$image" /usr/local/libexec/routevpn/amneziawg-go.version)
[ "$v" = "$AWG_GO_TAG $AWG_GO_COMMIT" ] || { echo "engine-image: version file says '$v'" >&2; exit 1; }
echo "$image"
