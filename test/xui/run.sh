#!/bin/sh
# Integration tests against a real 3x-ui v3.10.0 (make test-xui).
#
# Starts the official 3x-ui release in a Debian container (panel on
# loopback, subscription server off, an admin API token), then runs the
# tests tagged `xui` in a second container that shares the panel's network
# namespace, so the panel never leaves loopback.
#
# Environment:
#   XUI_DIR       an extracted 3x-ui v3.10.0 release (the x-ui directory);
#                 without it the release is downloaded and its sha256 checked
#   XUI_TEST_RUN  -run pattern (default: all)
set -eu
cd "$(dirname "$0")/../.."
# A name of its own: CI runners may run several jobs on one Docker host.
name=routevpn-agent-xui-test-$(od -An -N4 -tx4 /dev/urandom | tr -d " ")
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
image=$(test/xui/image.sh)

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --cap-add NET_ADMIN --device /dev/net/tun --entrypoint sh "$image" -c \
  '/usr/local/x-ui/x-ui setting -port 2053 -webBasePath rvtest -listenIP 127.0.0.1 >/dev/null 2>&1; exec /usr/local/x-ui/x-ui run' >/dev/null
# panel_down explains a panel container that is not running (it crashed,
# or something on the Docker host stopped or removed it) and fails.
panel_down() {
  echo "test-xui: the 3x-ui container $name is not running:" >&2
  docker inspect -f 'status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' "$name" >&2 ||
    echo "test-xui: the container no longer exists (removed by someone else?)" >&2
  docker logs --tail 40 "$name" >&2 || true
  exit 1
}
for _ in $(seq 1 30); do
  docker exec "$name" /usr/local/x-ui/x-ui setting -show >/dev/null 2>&1 && break
  sleep 1
done
sleep 3
[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ] || panel_down
(umask 077 && docker exec "$name" /usr/local/x-ui/x-ui setting -getApiToken -tokenName routevpn-test -tokenScope admin |
  sed -n 's/^apiToken: //p' > "$work/token")
[ -s "$work/token" ] || { echo "test-xui: no API token" >&2; panel_down; }

# in_panel runs a test binary in a container that shares the panel's network
# namespace. Files are copied in with docker cp rather than bind-mounted:
# on a runner that itself runs in a container, a bind-mounted path would be
# looked up on the Docker host, where it does not exist.
in_panel() {
  bin=$1; shift
  rm -rf "$work/in" && mkdir -m 700 "$work/in"
  cp "$work/$bin" "$work/token" "$work/in/"
  cid=$(docker create --network "container:$name" -e XUI_TEST_URL=http://127.0.0.1:2053/rvtest \
    -e XUI_TEST_TOKEN_FILE=/w/token -e XUI_TEST_LARGE="${XUI_TEST_LARGE:-}" debian:13-slim "/w/$bin" "$@")
  docker cp "$work/in" "$cid:/w" >/dev/null
  rc=0
  docker start -a "$cid" || rc=$?
  docker rm -f "$cid" >/dev/null 2>&1 || true
  return "$rc"
}

# The subscription server listens on all interfaces by default; the Agent
# refuses such a panel. Turn it off through the settings API, then restart.
CGO_ENABLED=0 go test -c -tags xui -o "$work/settings.test" ./test/xui
in_panel settings.test -test.run TestPrepare >/dev/null
docker restart "$name" >/dev/null
sleep 6
[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ] || panel_down

CGO_ENABLED=0 go test -c -tags xui -o "$work/engine.test" ./internal/engine
in_panel engine.test -test.v -test.count=1 -test.run "${XUI_TEST_RUN:-TestRealPanel}"
