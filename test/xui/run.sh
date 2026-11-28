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
SHA256=b647a3e7d6695600bdd18cbfd34959991be09d4b1ad1e05efa790c0cf69ca40d # ADR-0006
URL=https://github.com/MHSanaei/3x-ui/releases/download/v3.10.0/x-ui-linux-amd64.tar.gz
name=routevpn-agent-xui-test
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

if [ -n "${XUI_DIR:-}" ]; then
  cp -a "$XUI_DIR" "$work/x-ui"
else
  echo "test-xui: downloading 3x-ui v3.10.0"
  curl -fsSL -o "$work/xui.tar.gz" "$URL"
  echo "$SHA256  $work/xui.tar.gz" | sha256sum -c -
  tar -xzf "$work/xui.tar.gz" -C "$work"
fi
"$work/x-ui/x-ui" -v | grep -qx 3.10.0 || { echo "test-xui: not 3x-ui 3.10.0" >&2; exit 1; }
cat > "$work/Dockerfile" <<'EOF'
FROM debian:13-slim
COPY x-ui /usr/local/x-ui
WORKDIR /usr/local/x-ui
EOF
docker build -q -t "$name:latest" "$work" >/dev/null

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --cap-add NET_ADMIN --device /dev/net/tun --entrypoint sh "$name:latest" -c \
  '/usr/local/x-ui/x-ui setting -port 2053 -webBasePath rvtest -listenIP 127.0.0.1 >/dev/null 2>&1; exec /usr/local/x-ui/x-ui run' >/dev/null
for _ in $(seq 1 30); do
  docker exec "$name" /usr/local/x-ui/x-ui setting -show >/dev/null 2>&1 && break
  sleep 1
done
sleep 3
(umask 077 && docker exec "$name" /usr/local/x-ui/x-ui setting -getApiToken -tokenName routevpn-test -tokenScope admin |
  sed -n 's/^apiToken: //p' > "$work/token")
[ -s "$work/token" ] || { echo "test-xui: no API token" >&2; exit 1; }

# The subscription server listens on all interfaces by default; the Agent
# refuses such a panel. Turn it off through the settings API, then restart.
CGO_ENABLED=0 go test -c -tags xui -o "$work/settings.test" ./test/xui
docker run --rm --network "container:$name" -v "$work:/w:ro" -e XUI_TEST_URL=http://127.0.0.1:2053/rvtest \
  -e XUI_TEST_TOKEN_FILE=/w/token debian:13-slim /w/settings.test -test.run TestPrepare >/dev/null
docker restart "$name" >/dev/null
sleep 6

CGO_ENABLED=0 go test -c -tags xui -o "$work/engine.test" ./internal/engine
docker run --rm --network "container:$name" -v "$work:/w:ro" -e XUI_TEST_URL=http://127.0.0.1:2053/rvtest \
  -e XUI_TEST_TOKEN_FILE=/w/token -e XUI_TEST_LARGE="${XUI_TEST_LARGE:-}" debian:13-slim \
  /w/engine.test -test.v -test.count=1 -test.run "${XUI_TEST_RUN:-TestRealPanel}"
