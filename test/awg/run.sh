#!/bin/sh
# make test-awg: the Phase 1 hard gate of the direct AmneziaWG engine
# (routevpn-core docs/roadmap/instant-connect-final-plan.md §15.2), on the
# pinned amneziawg-go in containers. Nothing runs on the host's network:
# every engine is in its own container (--cap-add NET_ADMIN, --device
# /dev/net/tun), UDP 41820, interfaces rvawg*/rvcli*. See docs/testing.md.
#
# Containers (one Docker network; names carry a random suffix):
#   srv    the node: the engine rvawg0 (10.200.0.1/16) as routevpn-awg under
#          rv-supervise (supervise.sh, the unit's stand-in), and the gate
#          driver (gate_*_test.go, tag awg) run as root
#   cli-a  client A: an engine (rvcli0, 10.200.0.2) and a reflector
#   cli-b  client B: an engine (rvcli0, 10.200.0.3), a reflector and a beacon
#   int    a second node engine (rvawg1) for the adapter's own integration
#          tests (internal/engine/awg, tag awg), when that package exists
#   sink   test 7 only: "the internet" behind the node's uplink
# The clients' UAPI sockets are shared with srv through volumes.
#
# Steps: the engine image (engine-image.sh); unit checks (systemd-analyze,
# when deploy/ has the units and the image has systemd); the gate (tests 2,
# 3, 4, 8 smoke, 9, 10 by raw UAPI, and through the adapter when it is in the
# tree); the adapter's integration tests; test 7 (baseline.sh, when deploy/
# has the helper); the log check (no key, hex or base64, in any log).
#
# Environment:
#   AWG_GATE_SCALE     test 8 peers (default 10000; 65536 = the full test)
#   AWG_GATE_BATCH     peers per set (default 256, the Agent's default)
#   AWG_TEST_RUN       -run pattern for the gate (default TestGate)
#   ENGINE_BASE_IMAGE  see engine-image.sh (offline hosts only)
#   AWG_KEEP=1         keep containers, volumes and the work directory
set -eu
cd "$(dirname "$0")/../.."
root=$PWD
suffix=$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')
p=rv-awg-gate-$suffix
net=$p-net
mkdir -p .e2e-work
work=$(mktemp -d "$PWD/.e2e-work/awg-gate.XXXXXX")
results=$root/.e2e-work/awg-gate-results.json
port=41820
# The adapter's integration tests: a port below 1024 (the fleet default).
low_port=443
fail=0

cleanup() {
  rc=$?
  if [ "${AWG_KEEP:-}" = 1 ]; then
    echo "test-awg: kept containers $p-*, volumes and $work" >&2
    exit "$rc"
  fi
  for c in srv cli-a cli-b int sink; do docker rm -f "$p-$c" >/dev/null 2>&1 || true; done
  docker volume rm "$p-a" "$p-b" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT INT TERM

image=$(test/awg/engine-image.sh)
echo "test-awg: engine image $image" >&2
os=$(docker run --rm --entrypoint sh "$image" -c '. /etc/os-release && echo "$PRETTY_NAME"')
echo "test-awg: container OS: $os; host kernel: $(uname -r)" >&2
case "$os" in "Debian GNU/Linux 13"*) ;; *) echo "test-awg: WARNING: not Debian 13 (ENGINE_BASE_IMAGE): not a Debian 13 result" >&2 ;; esac

# The deploy files of the awg engine (Phase 1 contract, engineer B). Absent
# until that work is merged: their steps are skipped and say so.
helper=deploy/routevpn-awg-helper.sh
tmpfiles=deploy/routevpn-awg.tmpfiles.conf
unit=deploy/routevpn-awg@.service
netbase=deploy/routevpn-netbase.service
have_helper=no
[ -f "$helper" ] && have_helper=yes

tags=awg
if [ -d internal/engine/awg ]; then
  tags=awg,awgadapter
else
  echo "test-awg: SKIP the adapter variants: internal/engine/awg is not in this tree" >&2
fi
CGO_ENABLED=0 go test -c -tags "$tags" -o "$work/gate.test" ./test/awg

docker network create "$net" >/dev/null
docker volume create "$p-a" >/dev/null
docker volume create "$p-b" >/dev/null

# run_node NAME IFACE [docker args...]: a node container whose engine starts
# when /run/rv-go exists (after the files are copied in), so that its log
# is the container's log.
run_node() {
  name=$1 iface=$2
  shift 2
  docker run -d --name "$name" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun \
    --security-opt systempaths=unconfined "$@" --entrypoint sh "$image" -c \
    "while [ ! -e /run/rv-go ]; do sleep 0.2; done; exec rv-supervise $iface" >/dev/null
}

# prepare_node NAME IFACE PORT: what install.sh does on a node. /dev/net/tun
# is made 0666 as on Debian (some hosts, this one maybe, pass it as 0600: the
# engine user cannot open it then, "Failed to create TUN device: permission
# denied").
prepare_node() {
  name=$1 iface=$2 nport=$3
  docker exec "$name" chmod 0666 /dev/net/tun
  docker exec "$name" sh -c "umask 022; printf 'LISTEN_PORT=%s\nIPV4_SUBNET=10.200.0.0/16\nMTU=1420\n' $nport > /etc/routevpn-agent/awg/$iface.conf"
  if [ "$have_helper" = yes ]; then
    # Installed as install.sh does: root-owned, not writable by others
    # (docker cp keeps the caller's uid).
    docker cp "$helper" "$name:/usr/local/libexec/routevpn/routevpn-awg-helper"
    docker cp "$tmpfiles" "$name:/usr/lib/tmpfiles.d/routevpn-awg.conf"
    docker exec "$name" sh -c 'chown root:root /usr/local/libexec/routevpn/routevpn-awg-helper /usr/lib/tmpfiles.d/routevpn-awg.conf &&
      chmod 0755 /usr/local/libexec/routevpn/routevpn-awg-helper && chmod 0644 /usr/lib/tmpfiles.d/routevpn-awg.conf'
    docker exec "$name" sh -c "umask 022; printf 'UPLINK4=eth0\nICMP_ECHO=on\n' > /etc/routevpn-agent/awg/netbase.conf"
    docker exec "$name" /usr/local/libexec/routevpn/routevpn-awg-helper netbase up
  else
    # What deploy/routevpn-awg.tmpfiles.conf creates (the helper's check
    # runs systemd-tmpfiles itself).
    docker exec "$name" install -d -m 2750 -o routevpn-awg -g routevpn-uapi /run/amneziawg
  fi
  docker exec "$name" touch /run/rv-go
}

wait_engine() { # NAME SOCKET
  i=0
  until docker exec "$1" sh -c "[ -S '$2' ] && pgrep -x amneziawg-go >/dev/null && ip -br link show | grep -q UP"; do
    i=$((i + 1))
    if [ "$i" -gt 50 ] || [ "$(docker inspect -f '{{.State.Running}}' "$1")" != true ]; then
      echo "test-awg: the engine in $1 did not come up:" >&2
      docker logs --tail 30 "$1" >&2 || true
      if docker logs "$1" 2>&1 | grep -q 'interface up' && docker logs "$1" 2>&1 | grep -q 'engine exited with status 0'; then
        echo "test-awg: the engine stopped by itself right after ifup: a chmod or chown of its socket stops the pinned engine (IN_ATTRIB watch, ipc/uapi_linux.go:80-111; docs/testing.md)" >&2
      fi
      exit 1
    fi
    sleep 0.2
  done
}

echo "== engines" >&2
run_node "$p-srv" rvawg0 -v "$p-a:/run/rvclient/a" -v "$p-b:/run/rvclient/b"
prepare_node "$p-srv" rvawg0 "$port"
for c in a b; do
  ip=10.200.0.2
  [ "$c" = b ] && ip=10.200.0.3
  docker run -d --name "$p-cli-$c" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun \
    -e RV_AS_ROOT=1 -e "RV_ADDR=$ip/32" -v "$p-$c:/run/amneziawg" --entrypoint sh "$image" -c \
    'chmod 0666 /dev/net/tun && exec rv-supervise rvcli0' >/dev/null
done
wait_engine "$p-srv" /run/amneziawg/rvawg0.sock
for c in a b; do
  wait_engine "$p-cli-$c" /run/amneziawg/rvcli0.sock
  docker exec "$p-cli-$c" ip route replace 10.200.0.0/16 dev rvcli0
done
srv_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$p-srv")
docker exec "$p-srv" sh -c 'ls -l /run/amneziawg/; grep -E "^(Uid|CapEff|CapAmb|CapBnd):" /proc/$(pgrep -x amneziawg-go)/status' >&2

echo "== unit files (systemd-analyze, Debian 13 container)" >&2
if [ ! -f "$unit" ] || [ ! -f "$netbase" ]; then
  echo "test-awg: SKIP unit checks: $unit or $netbase is not in this tree" >&2
elif ! docker exec "$p-srv" sh -c 'command -v systemd-analyze >/dev/null'; then
  echo "test-awg: SKIP unit checks: the image has no systemd-analyze (ENGINE_BASE_IMAGE)" >&2
else
  docker cp "$unit" "$p-srv:/etc/systemd/system/routevpn-awg@.service"
  docker cp "$netbase" "$p-srv:/etc/systemd/system/routevpn-netbase.service"
  docker exec "$p-srv" chown root:root /etc/systemd/system/routevpn-awg@.service /etc/systemd/system/routevpn-netbase.service
  out=$(docker exec "$p-srv" systemd-analyze verify --man=no routevpn-awg@rvawg0.service routevpn-netbase.service 2>&1 || true)
  printf '%s\n' "$out" >&2
  if printf '%s\n' "$out" | grep -E 'routevpn-(awg|netbase)' | grep -q .; then
    echo "test-awg: FAIL: systemd-analyze verify reports the units" >&2
    fail=1
  fi
  docker exec "$p-srv" systemd-analyze security --offline=yes --no-pager routevpn-awg@rvawg0.service >&2 || true
fi

echo "== the gate (tests 2, 3, 4, 8 smoke, 9, 10)" >&2
for c in srv cli-a cli-b; do
  docker exec "$p-$c" mkdir -p -m 0700 /w
  docker cp "$work/gate.test" "$p-$c:/w/gate.test"
done
docker exec -d "$p-cli-a" env AWG_GATE_ROLE=reflect AWG_GATE_LISTEN_IP=10.200.0.2 /w/gate.test
docker exec -d "$p-cli-b" env AWG_GATE_ROLE=reflect AWG_GATE_LISTEN_IP=10.200.0.3 AWG_GATE_BEACON=10.200.0.1:9001 /w/gate.test
rc=0
docker exec "$p-srv" env \
  AWG_GATE_SOCKET=/run/amneziawg/rvawg0.sock \
  AWG_GATE_CLIENT_A_SOCKET=/run/rvclient/a/rvcli0.sock \
  AWG_GATE_CLIENT_B_SOCKET=/run/rvclient/b/rvcli0.sock \
  AWG_GATE_ENDPOINT="$srv_ip:$port" AWG_GATE_PORT="$port" \
  AWG_GATE_BATCH="${AWG_GATE_BATCH:-256}" AWG_GATE_SCALE="${AWG_GATE_SCALE:-10000}" \
  AWG_GATE_RESULTS=/w/results.json AWG_GATE_SECRETS=/w/secrets AWG_GATE_CANARY=/w/canary AWG_GATE_SENT=/w/sent \
  AWG_GATE_ENGINE_UID="$(docker exec "$p-srv" id -u routevpn-awg)" \
  AWG_GATE_UAPI_GID="$(docker exec "$p-srv" getent group routevpn-uapi | cut -d: -f3)" \
  /w/gate.test -test.v -test.count=1 -test.timeout 90m -test.run "${AWG_TEST_RUN:-TestGate}" || rc=$?
[ "$rc" = 0 ] || { echo "test-awg: FAIL: the gate (exit $rc)" >&2; fail=1; }
docker cp "$p-srv:/w/results.json" "$results" 2>/dev/null && echo "test-awg: measurements in $results" >&2

if [ -d internal/engine/awg ]; then
  echo "== the adapter's integration tests (internal/engine/awg, tag awg)" >&2
  # On UDP 443 with Debian's unprivileged port floor (Docker lowers it to 0
  # in a container): the engine binds the port the Agent sets, so this
  # proves the unit's CAP_NET_BIND_SERVICE (supervise.sh grants the same).
  run_node "$p-int" rvawg1 --sysctl net.ipv4.ip_unprivileged_port_start=1024
  prepare_node "$p-int" rvawg1 "$low_port"
  wait_engine "$p-int" /run/amneziawg/rvawg1.sock
  floor=$(docker exec "$p-int" cat /proc/sys/net/ipv4/ip_unprivileged_port_start)
  if [ "$floor" != 1024 ]; then
    echo "test-awg: FAIL: ip_unprivileged_port_start is $floor in $p-int, not 1024: UDP $low_port would not test CAP_NET_BIND_SERVICE" >&2
    fail=1
  fi
  CGO_ENABLED=0 go test -c -tags awg -o "$work/awgpkg.test" ./internal/engine/awg
  docker exec "$p-int" mkdir -p /w
  docker cp "$work/awgpkg.test" "$p-int:/w/awgpkg.test"
  docker exec "$p-int" chmod 0755 /w /w/awgpkg.test
  # As the Agent's user (in routevpn-uapi) when the socket lets that group
  # in; the pinned engine's socket is 0700 otherwise, and only root can test.
  user=routevpn-agent
  if [ "$(docker exec "$p-int" stat -c %a /run/amneziawg/rvawg1.sock)" != 660 ]; then
    echo "test-awg: WARNING: the socket is not 0660: the adapter's tests run as root (permissions not exercised; see test 7)" >&2
    user=root
  fi
  rc=0
  docker exec -u "$user" -w /w "$p-int" env AWG_TEST_SOCKET=/run/amneziawg/rvawg1.sock AWG_TEST_SOCKET_DIR=/run/amneziawg \
    AWG_TEST_PORT="$low_port" \
    AWG_TEST_ENGINE_UID="$(docker exec "$p-int" id -u routevpn-awg)" \
    AWG_TEST_UAPI_GID="$(docker exec "$p-int" getent group routevpn-uapi | cut -d: -f3)" \
    /w/awgpkg.test -test.v -test.count=1 -test.timeout 20m || rc=$?
  [ "$rc" = 0 ] || { echo "test-awg: FAIL: internal/engine/awg integration tests (exit $rc)" >&2; fail=1; }
else
  echo "test-awg: SKIP the adapter's integration tests: internal/engine/awg is not in this tree" >&2
fi

if [ "$have_helper" = yes ]; then
  echo "== test 7: network baseline (container part)" >&2
  rc=0
  AWG_GATE_PREFIX=$p AWG_GATE_NET=$net AWG_GATE_IMAGE=$image AWG_GATE_SRV_IP=$srv_ip AWG_GATE_BIN=$work/gate.test \
    test/awg/baseline.sh || rc=$?
  [ "$rc" = 0 ] || { echo "test-awg: FAIL: test 7 (exit $rc)" >&2; fail=1; }
else
  echo "test-awg: SKIP test 7: $helper (nft table, exec, ifup) is not in this tree" >&2
fi

echo "== logs: no key, no raw UAPI text" >&2
logs=$work/logs
: > "$logs"
for c in srv cli-a cli-b int; do
  docker logs "$p-$c" > "$work/log.$c" 2>&1 || : > "$work/log.$c"
  cat "$work/log.$c" >> "$logs"
done
docker exec "$p-srv" cat /w/secrets > "$work/secrets" 2>/dev/null || : > "$work/secrets"
docker exec "$p-srv" cat /w/canary > "$work/canary" 2>/dev/null || : > "$work/canary"
docker exec "$p-srv" cat /w/sent > "$work/sent" 2>/dev/null || : > "$work/sent"
if [ ! -s "$work/secrets" ]; then
  echo "test-awg: FAIL: the gate recorded no keys to look for" >&2
  fail=1
elif grep -F -f "$work/secrets" "$logs" >/dev/null; then
  echo "test-awg: FAIL: a private key (hex or base64) is in a log" >&2
  fail=1
else
  echo "test-awg: no private key in $(wc -l < "$logs") log lines" >&2
fi
if grep -E 'private_key=|preshared_key=' "$logs" >/dev/null; then
  echo "test-awg: FAIL: raw UAPI secret lines in a log" >&2
  fail=1
fi
if [ -s "$work/canary" ]; then
  if grep -F -f "$work/canary" "$logs" >/dev/null; then
    echo "test-awg: MEASURED: after a failing set the engine logs the next line raw: the canary header_protection_key is in its log" >&2
  else
    echo "test-awg: MEASURED: the canary header_protection_key is not in the engine's log" >&2
  fi
fi
# Fragments: after a failed set the engine logs the rest of the payload raw
# from wherever its read-ahead stopped, often mid-line (device/uapi.go:768),
# so a key can appear cut. No run of 16 or more hex digits or base64
# characters in any log may be part of a private key the gate set. In the
# gate's own engines (srv, cli-a, cli-b) every hex run on an "invalid UAPI
# operation" line must be a public key the gate sent (AWG_GATE_SENT) or the
# canary. The int container's (internal/engine/awg's integration tests)
# keys are not recorded: its fragments are listed, not classified.
grep -oE '[0-9a-f]{16,}' "$logs" | sort -u > "$work/frags16" || :
grep -oE '[A-Za-z0-9+/]{16,}' "$logs" | sort -u > "$work/frags64" || :
if { [ -s "$work/frags16" ] && grep -F -f "$work/frags16" "$work/secrets" >/dev/null; } ||
  { [ -s "$work/frags64" ] && grep -F -f "$work/frags64" "$work/secrets" >/dev/null; }; then
  echo "test-awg: FAIL: part of a private key (hex or base64) is in a log" >&2
  fail=1
else
  echo "test-awg: no part (16+ digits) of a private key in the logs" >&2
fi
for c in srv cli-a cli-b int; do
  grep -E 'invalid UAPI operation' "$work/log.$c" > "$work/ops.$c" || continue
  echo "test-awg: $(wc -l < "$work/ops.$c") 'invalid UAPI operation' lines in $c:" >&2
  grep -oE '[0-9a-f]{16,}' "$work/ops.$c" > "$work/opfrags.$c" || :
  while read -r f; do
    if grep -F -q -e "$f" "$work/secrets"; then
      what='PART OF A PRIVATE KEY'
      fail=1
    elif grep -F -q -e "$f" "$work/canary"; then
      what='the canary header_protection_key'
    elif [ "$c" = int ]; then
      what='from the integration tests (not classified)'
    elif grep -F -q -e "$f" "$work/sent"; then
      what='a public key the gate sent'
    else
      what='UNEXPLAINED (not sent by the gate)'
      fail=1
    fi
    echo "  a run of ${#f} hex digits: $what" >&2
  done < "$work/opfrags.$c"
  short=$(grep -cvE '[0-9a-f]{16,}' "$work/ops.$c" || true)
  [ "$short" = 0 ] || echo "  $short lines with no hex run of 16 or more digits" >&2
done

[ "$fail" = 0 ] || { echo "test-awg: FAILED" >&2; exit 1; }
echo "test-awg: passed" >&2
