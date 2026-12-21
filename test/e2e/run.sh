#!/bin/sh
# End-to-end test of the Agent with the real RouteVPN Core, a real 3x-ui
# v3.12.0 node and real AmneziaWG clients, among them the official Linux
# client (make test-e2e). See run.py.
#
# Needs a running Core stack started from a routevpn-core checkout with its
# Compose file (docker compose up -d, development PKI in secrets/pki), and a
# caller who may use Docker. Root is not needed: what takes root on the
# Agent's files is done in a container (as_root in run.py).
#
# Environment:
#   CORE_DIR              the routevpn-core checkout (default ../routevpn-core)
#   COMPOSE_PROJECT_NAME  the Core stack's Compose project (default routevpn)
#   E2E_API               the Core API (default http://127.0.0.1:${HTTP_PORT:-8080})
#   E2E_MAILPIT           Mailpit (default http://127.0.0.1:${MAILPIT_UI_PORT:-8025})
#   XUI_DIR               an extracted 3x-ui v3.12.0 release (else downloaded)
#   AWG_IMAGE             an image built by test/awg/image.sh (else built here)
#   E2E_KEEP=1            keep the containers afterwards (not the work directory)
#   E2E_ENGINE            xui (default): the 3x-ui node; awg: the direct
#                         AmneziaWG engine (Phase 1): the engine image of
#                         test/awg/engine-image.sh with deploy/'s helper, the
#                         Agent installed in it as under systemd (main_awg in
#                         run.py); awg2: two awg nodes in two regions on the
#                         Core's revision sync path (ADR-0048 Phase 2,
#                         two_nodes.py), with the same engine image and binary;
#                         its Core stack needs NODE_SYNC_ENABLED=true and
#                         NODE_PROBE_URL exported when it is started
#                         (docs/testing.md); awg runs with NODE_SYNC_ENABLED off
#   E2E_BURST_DEVICES     awg2: devices in the burst (default 1000)
#   E2E_API_RATE          awg2: requests a second to the Core API (default 15)
#   E2E_SYNC_ROLLBACK=1   awg2: also turn NODE_SYNC_ENABLED off (recreates the
#                         Core's nodegw) and check the mailbox path, then on
#   E2E_FLEET=1           awg2: also two fleet nodes (ADR-0048 Phase 3) and
#                         a device installed on both; the Core stack needs
#                         VPN_FLEET_MODE=all exported when it is started, and
#                         the leg waits for the Core's 10-minute sync hold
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
# The Agent runs from its release image (Dockerfile), built here from this
# checkout's binary.
arch=$(go env GOARCH)
AGENT_IMAGE="routevpn-agent:e2e-${E2E_PREFIX:-rv-e2e}-$$"
# The caller can remove all of $work: the Agent's directories in it belong to
# the Agent's uid, and run.py removes them before it ends (as_root there).
trap 'rm -rf "$work"; docker rmi "$AGENT_IMAGE" >/dev/null 2>&1 || true' EXIT
chmod 755 "$work"
mkdir "$work/image"
CGO_ENABLED=0 go build -trimpath -o "$work/image/routevpn-agent-linux-$arch" ./cmd/routevpn-agent
docker build -q --platform "linux/$arch" -t "$AGENT_IMAGE" -f Dockerfile "$work/image" >/dev/null
E2E_ENGINE=${E2E_ENGINE:-xui}
case "$E2E_ENGINE" in
  xui)
    XUI_IMAGE=$(test/xui/image.sh)
    export XUI_IMAGE
    ;;
  awg|awg2)
    # The node: the engine image, the deploy/ files and this Agent binary.
    ENGINE_IMAGE=$(test/awg/engine-image.sh)
    AGENT_BIN="$work/image/routevpn-agent-linux-$arch"
    export ENGINE_IMAGE AGENT_BIN
    ;;
  *) echo "test-e2e: E2E_ENGINE must be xui, awg or awg2" >&2; exit 2 ;;
esac
AWG_IMAGE="${AWG_IMAGE:-$(test/awg/image.sh)}"
export E2E_ENGINE AWG_IMAGE AGENT_IMAGE E2E_WORK="$work/run"
if [ "$E2E_ENGINE" = awg2 ]; then
  python3 -I test/e2e/two_nodes.py
else
  python3 -I test/e2e/run.py
fi
