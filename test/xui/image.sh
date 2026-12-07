#!/bin/sh
# Builds the Docker image of the official 3x-ui v3.12.0 release used by the
# integration and end-to-end tests, and prints its name.
#
#   XUI_DIR   an extracted 3x-ui v3.12.0 release (the x-ui directory);
#             without it the release is downloaded and its sha256 checked
set -eu
SHA256=1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2
URL=https://github.com/MHSanaei/3x-ui/releases/download/v3.12.0/x-ui-linux-amd64.tar.gz
image=routevpn-agent-xui-test:3.12.0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "${XUI_DIR:-}" ]; then
  cp -a "$XUI_DIR" "$work/x-ui"
else
  echo "downloading 3x-ui v3.12.0" >&2
  curl -fsSL -o "$work/xui.tar.gz" "$URL"
  echo "$SHA256  $work/xui.tar.gz" | sha256sum -c - >&2
  tar -xzf "$work/xui.tar.gz" -C "$work"
fi
"$work/x-ui/x-ui" -v | grep -qx 3.12.0 || { echo "not 3x-ui 3.12.0" >&2; exit 1; }
cat > "$work/Dockerfile" <<'EOF'
FROM debian:13-slim
COPY x-ui /usr/local/x-ui
WORKDIR /usr/local/x-ui
EOF
docker build -q -t "$image" "$work" >/dev/null
echo "$image"
