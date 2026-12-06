#!/bin/sh
# Builds the Docker image of the official AmneziaWG Linux client used by the
# end-to-end test, and prints its name: amneziawg-go (the userspace
# implementation) and amneziawg-tools (awg, awg-quick), built from the
# upstream sources at pinned commits. The pair is the one upstream's own
# amneziawg-go Dockerfile builds. The test brings the Core's client
# configuration up with awg-quick exactly as a Linux customer would.
#
# amneziawg-go is built here with the host's Go (as the Agent is); the
# tools are compiled in the image, which needs apt for its packages.
#
# A container has no resolvconf of its own (Ubuntu desktops use
# systemd-resolved's), so the image has a stand-in that records the DNS
# servers awg-quick hands it in /run/resolvconf-<interface>; the test checks
# them there. Applying them is the operating system's part, not the client's.
set -eu
GO_TAG=v3.1.20261116
GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
TOOLS_TAG=v3.1.20260812
TOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
image=routevpn-agent-awg-client-test:$GO_TAG
cd "$(dirname "$0")/../.."
mkdir -p .e2e-work
work=$(mktemp -d "$PWD/.e2e-work/awg.XXXXXX")
trap 'rm -rf "$work"' EXIT

fetch() { # repository tag commit directory
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "https://github.com/amnezia-vpn/$1" "$4" >&2
  [ "$(git -C "$4" rev-parse HEAD)" = "$3" ] || { echo "$1 $2 is not commit $3" >&2; exit 1; }
}
echo "fetching amneziawg-go $GO_TAG and amneziawg-tools $TOOLS_TAG" >&2
fetch amneziawg-go "$GO_TAG" "$GO_COMMIT" "$work/go"
fetch amneziawg-tools "$TOOLS_TAG" "$TOOLS_COMMIT" "$work/ctx/tools"
(cd "$work/go" && go mod verify >&2 && CGO_ENABLED=0 go build -trimpath -o "$work/ctx/amneziawg-go" .)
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
