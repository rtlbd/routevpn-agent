#!/bin/sh
# Builds the Docker image of the official AmneziaWG Linux client used by the
# end-to-end test, and prints its name: amneziawg-go (the userspace
# implementation) and amneziawg-tools (awg, awg-quick), built from the
# upstream sources at pinned commits. The pair is the one upstream's own
# amneziawg-go Dockerfile builds. The test brings the Core's client
# configuration up with awg-quick exactly as a Linux customer would.
#
# Both pins are in pins.sh. amneziawg-go is built by build-engine.sh, as
# the release builds the node's engine (tag and commit asserted, go mod
# verify, the pinned toolchain, CGO_ENABLED=0 -trimpath -buildvcs=false);
# the tools are compiled in the image, which needs apt for its packages.
#
# A container has no resolvconf of its own (Ubuntu desktops use
# systemd-resolved's), so the image has a stand-in that records the DNS
# servers awg-quick hands it in /run/resolvconf-<interface>; the test checks
# them there. Applying them is the operating system's part, not the client's.
set -eu
cd "$(dirname "$0")/../.."
# shellcheck source=test/awg/pins.sh
. test/awg/pins.sh
image=routevpn-agent-awg-client-test:$AWG_GO_TAG
arch=$(go env GOARCH)
mkdir -p .e2e-work
work=$(mktemp -d "$PWD/.e2e-work/awg.XXXXXX")
trap 'rm -rf "$work"' EXIT

fetch() { # repository tag commit directory
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "https://github.com/amnezia-vpn/$1" "$4" >&2
  [ "$(git -C "$4" rev-parse HEAD)" = "$3" ] || { echo "$1 $2 is not commit $3" >&2; exit 1; }
}
echo "fetching amneziawg-tools $AWG_TOOLS_TAG" >&2
fetch amneziawg-tools "$AWG_TOOLS_TAG" "$AWG_TOOLS_COMMIT" "$work/ctx/tools"
test/awg/build-engine.sh "$work/go" "$arch" >&2
mv "$work/go/amneziawg-go-linux-$arch" "$work/ctx/amneziawg-go"
cat > "$work/ctx/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc libc6-dev make iproute2 nftables procps curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY tools /src/tools
RUN make -C /src/tools/src && make -C /src/tools/src install PREFIX=/usr WITH_WGQUICK=yes \
      WITH_BASHCOMPLETION=no WITH_SYSTEMDUNITS=no && rm -rf /src
COPY amneziawg-go /usr/bin/amneziawg-go
COPY resolvconf /usr/sbin/resolvconf
DOCKERFILE
cat > "$work/ctx/resolvconf" <<'RESOLVCONF'
#!/bin/sh
# Test stand-in for resolvconf(8), as awg-quick calls it: -a IFACE (servers
# on stdin), -d IFACE, -l IFACE. Options after the interface are ignored.
f=/run/resolvconf-$2
case "$1" in
  -a) cat > "$f" ;;
  -d) rm -f "$f" ;;
  -l) cat "$f" 2>/dev/null ;;
  *) echo "resolvconf stand-in: unsupported $1" >&2; exit 1 ;;
esac
RESOLVCONF
chmod 755 "$work/ctx/resolvconf"

docker build -q -t "$image" "$work/ctx" >/dev/null
docker run --rm --entrypoint awg "$image" --version >&2
echo "$image"
