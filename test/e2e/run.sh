#!/bin/sh
# End-to-end test of the Agent with the real RouteVPN Core, a real 3x-ui
# v3.10.0 node and a real AmneziaWG client (make test-e2e). See run.py.
#
# Needs a running Core stack started from a routevpn-core checkout with its
# Compose file (docker compose up -d, development PKI in secrets/pki).
#
# Environment:
#   CORE_DIR              the routevpn-core checkout (default ../routevpn-core)
#   COMPOSE_PROJECT_NAME  the Core stack's Compose project (default routevpn)
#   E2E_API               the Core API (default http://127.0.0.1:${HTTP_PORT:-8080})
#   E2E_MAILPIT           Mailpit (default http://127.0.0.1:${MAILPIT_UI_PORT:-8025})
#   XUI_DIR               an extracted 3x-ui v3.10.0 release (else downloaded)
#   E2E_KEEP=1            keep the containers afterwards
set -eu
cd "$(dirname "$0")/../.."
CORE_DIR=$(cd "${CORE_DIR:-../routevpn-core}" && pwd)
export CORE_DIR
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-routevpn}"
export E2E_API="${E2E_API:-http://127.0.0.1:${HTTP_PORT:-8080}}"
export E2E_MAILPIT="${E2E_MAILPIT:-http://127.0.0.1:${MAILPIT_UI_PORT:-8025}}"
python3 -c 'import cryptography' 2>/dev/null || { echo "test-e2e: needs python3 with cryptography" >&2; exit 1; }
[ -f "$CORE_DIR/secrets/pki/root/root.crt" ] || { echo "test-e2e: no Core PKI in $CORE_DIR/secrets/pki" >&2; exit 1; }
docker network inspect "${COMPOSE_PROJECT_NAME}_agents" >/dev/null 2>&1 ||
  { echo "test-e2e: the Core stack ${COMPOSE_PROJECT_NAME} is not running" >&2; exit 1; }

# The work directory is under the checkout, not in /tmp: the test bind-mounts
# it into containers, and a CI runner that runs in a container shares only
# its workspace with the Docker host (at the same path).
mkdir -p .e2e-work
work=$(mktemp -d "$PWD/.e2e-work/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
CGO_ENABLED=0 go build -trimpath -o "$work/routevpn-agent" ./cmd/routevpn-agent
XUI_IMAGE=$(test/xui/image.sh)
export XUI_IMAGE AGENT_BIN="$work/routevpn-agent" E2E_WORK="$work/run"
python3 -I test/e2e/run.py
