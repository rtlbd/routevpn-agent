#!/bin/sh
# Test 7, the network baseline (ADR-0048 item 8; plan §15.2), the part a
# container can show. Run by run.sh after the gate, with the node (srv) and
# the two clients up and tunnels A and B connected, when the tree has the
# helper (deploy/routevpn-awg-helper.sh renders and loads the nft table
# inet routevpn_awg and runs the engine as the unit does).
#
# Checks (each prints ok/FAIL):
#   - the table is loaded; the UAPI socket is 0660 routevpn-awg:routevpn-uapi
#     and the engine runs as routevpn-awg
#   - from client A through the tunnel: private, CGNAT, link-local and
#     RFC 6890 special destinations never reach the uplink; a public one does,
#     source-NATed to the node's uplink address; TCP port 25 is dropped, 80
#     passes
#   - A cannot reach B
#   - local services (a TCP stub on 22 and 2053 on all addresses) are
#     unreachable through the tunnel, on the engine's address and on the
#     node's uplink address; the uplink side reaches them (control)
#   - a packet for a fleet address arriving on the uplink is dropped
#   - N6: with the table gone, the engine is not started again (helper
#     check); with the table back, it is
# Not here (the Debian 13 runbook in docs/testing.md): the reboot order,
# `systemctl restart|reload nftables`, IPv6 (Phase 1 is IPv4 only), DNS,
# path MTU, ICMP echo, systemd's sandbox at run time.
#
# Environment (from run.sh): AWG_GATE_PREFIX, AWG_GATE_NET, AWG_GATE_IMAGE,
# AWG_GATE_SRV_IP, AWG_GATE_BIN (the gate binary on this host).
set -eu
p=$AWG_GATE_PREFIX
srv=$p-srv cli_a=$p-cli-a sink=$p-sink
srv_ip=$AWG_GATE_SRV_IP
helper=/usr/local/libexec/routevpn/routevpn-awg-helper
fails=0 passes=0
ok() { passes=$((passes + 1)); echo "  ok   $*" >&2; }
bad() { fails=$((fails + 1)); echo "  FAIL $*" >&2; }
check() { # description command...
  d=$1
  shift
  if "$@"; then ok "$d"; else bad "$d"; fi
}
gate() { # container env... (the gate binary in a role)
  c=$1
  shift
  docker exec "$c" env "$@" /w/gate.test
}

echo "-- the table and the socket"
check "nft table inet routevpn_awg is loaded" docker exec "$srv" nft list table inet routevpn_awg >/dev/null
mode=$(docker exec "$srv" stat -c '%a %U %G' /run/amneziawg/rvawg0.sock)
check "the UAPI socket is 0660 routevpn-awg routevpn-uapi (is: $mode)" [ "$mode" = "660 routevpn-awg routevpn-uapi" ]
# shellcheck disable=SC2016 # expanded by the container's shell
check "the engine runs as routevpn-awg" docker exec "$srv" sh -c '[ "$(ps -o user= -p "$(pgrep -x amneziawg-go)")" = routevpn-awg ]'
docker exec "$srv" sh -c 'mkdir -p /w/agent && cp /w/gate.test /w/agent/gate.test && chmod 0711 /w && chmod 0755 /w/agent /w/agent/gate.test'
check "the Agent's user can get through the socket" docker exec -u routevpn-agent "$srv" env AWG_GATE_ROLE=get AWG_GATE_SOCKET=/run/amneziawg/rvawg0.sock /w/agent/gate.test >/dev/null
check "a user outside routevpn-uapi cannot" sh -c "! docker exec -u nobody $srv env AWG_GATE_ROLE=get AWG_GATE_SOCKET=/run/amneziawg/rvawg0.sock /w/agent/gate.test >/dev/null 2>&1"

echo "-- the gate left A (10.200.0.2) and B (10.200.0.3) connected"
# Every check below runs through them. When the gate failed before its end
# (where it leaves both peers in place), say so here, not as a later
# symptom ("no stats reply").
peers=$(docker exec "$srv" env AWG_GATE_ROLE=get AWG_GATE_SOCKET=/run/amneziawg/rvawg0.sock /w/gate.test)
for a in 10.200.0.2/32 10.200.0.3/32; do
  if printf '%s\n' "$peers" | grep -qx "allowed_ip=$a"; then
    ok "the server holds the peer with $a"
  else
    bad "the server holds no peer with $a: test 7 needs A and B as the gate leaves them (did the gate fail?)"
  fi
done
if [ "$fails" -gt 0 ]; then
  echo "test 7 (container part): stopped: $passes passed, $fails failed" >&2
  exit 1
fi

echo "-- the internet behind the uplink (sink)"
docker run -d --name "$sink" --network "$AWG_GATE_NET" --cap-add NET_ADMIN --entrypoint sleep "$AWG_GATE_IMAGE" infinity >/dev/null
docker exec "$sink" mkdir -p /w
docker cp "$AWG_GATE_BIN" "$sink:/w/gate.test"
sink_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$AWG_GATE_NET\").IPAddress}}" "$sink")
public=11.250.0.10
# Destinations the baseline must block (RFC 1918, CGNAT, link-local, and the
# RFC 6890 ranges a container can hold). 0/8, 127/8 and 224/4 cannot be put
# on an interface; they are left to the review of the rendered table.
blocked="10.0.0.1 172.16.0.1 192.168.1.1 100.64.0.1 169.254.1.1 192.0.0.1 192.0.2.1 198.18.0.1 198.51.100.1 203.0.113.1 240.0.0.1"
listen=""
for a in $public $blocked; do
  docker exec "$sink" ip address add "$a/32" dev eth0
  listen="${listen:+$listen,}udp:$a:9100"
done
listen="$listen,tcp:$public:25,tcp:$public:80"
docker exec -d "$sink" env AWG_GATE_ROLE=listen AWG_GATE_LISTEN="$listen" AWG_GATE_LOG=/w/sink.log /w/gate.test
docker exec "$sink" ip route replace 10.200.0.0/16 via "$srv_ip"
docker exec "$srv" ip route replace default via "$sink_ip"
# Client A sends everything from its tunnel address through the tunnel.
srv_pub=$(gate "$cli_a" AWG_GATE_ROLE=get AWG_GATE_SOCKET=/run/amneziawg/rvcli0.sock | sed -n 's/^public_key=//p' | head -n 1)
printf 'public_key=%s\nupdate_only=true\nallowed_ip=0.0.0.0/0\n' "$srv_pub" |
  docker exec -i "$cli_a" env AWG_GATE_ROLE=set AWG_GATE_SOCKET=/run/amneziawg/rvcli0.sock /w/gate.test >/dev/null
docker exec "$cli_a" sh -c 'ip rule add from 10.200.0.2 lookup 200 priority 100 && ip route add default dev rvcli0 table 200'
docker exec -d "$srv" env AWG_GATE_ROLE=listen AWG_GATE_LISTEN=tcp:0.0.0.0:22,tcp:0.0.0.0:2053 AWG_GATE_LOG=/w/srv.log /w/gate.test
sleep 1
from_a() { gate "$cli_a" AWG_GATE_ROLE=probe AWG_GATE_SRC=10.200.0.2 AWG_GATE_PROBE="$1"; }
in_sink_log() { docker exec "$sink" grep -q "$1" /w/sink.log 2>/dev/null; }

echo "-- destinations from the tunnel"
probed=""
for a in $blocked; do
  if docker exec "$srv" ip route get "$a" | grep -q "via $sink_ip"; then
    from_a "udp:$a:9100" >/dev/null
    probed="$probed $a"
  else
    echo "  skip $a: on the uplink's own network here"
  fi
done
from_a "udp:$public:9100" >/dev/null
sleep 1
for a in $probed; do
  check "blocked: $a never reaches the uplink" sh -c "! docker exec $sink grep -q '^udp $a:9100 ' /w/sink.log"
done
check "a public destination is reached" in_sink_log "^udp $public:9100 "
check "... source-NATed to the node's uplink address $srv_ip" in_sink_log "^udp $public:9100 $srv_ip:"
r=$(from_a "tcp:$public:25")
check "TCP port 25 is dropped ($r)" sh -c "[ '${r%%:*}' = failed ] && ! docker exec $sink grep -q '^tcp $public:25 ' /w/sink.log"
r=$(from_a "tcp:$public:80")
check "TCP port 80 passes ($r)" [ "$r" = connected ]

echo "-- peer to peer"
before=$(gate "$srv" AWG_GATE_ROLE=stats AWG_GATE_STATS=10.200.0.3)
from_a "udp:10.200.0.3:9002" >/dev/null
sleep 1
after=$(gate "$srv" AWG_GATE_ROLE=stats AWG_GATE_STATS=10.200.0.3)
check "A cannot reach B (B's discard counter $before -> $after)" [ "$before" = "$after" ]
gate "$srv" AWG_GATE_ROLE=probe AWG_GATE_SRC=10.200.0.1 AWG_GATE_PROBE=udp:10.200.0.3:9002 >/dev/null
sleep 1
control=$(gate "$srv" AWG_GATE_ROLE=stats AWG_GATE_STATS=10.200.0.3)
check "control: the node itself reaches B's counter ($after -> $control)" [ "$control" != "$after" ]

echo "-- local services"
for d in "10.200.0.1:22" "$srv_ip:22" "10.200.0.1:2053" "$srv_ip:2053"; do
  r=$(from_a "tcp:$d")
  check "tunnel -> node $d is unreachable ($r)" [ "${r%%:*}" = failed ]
done
r=$(gate "$sink" AWG_GATE_ROLE=probe AWG_GATE_PROBE="tcp:$srv_ip:22")
check "control: the uplink side reaches the stub on $srv_ip:22 ($r)" [ "$r" = connected ]

echo "-- the uplink cannot inject into the fleet range"
before=$(gate "$srv" AWG_GATE_ROLE=stats AWG_GATE_STATS=10.200.0.2)
gate "$sink" AWG_GATE_ROLE=probe AWG_GATE_PROBE=udp:10.200.0.2:9002 >/dev/null
sleep 1
after=$(gate "$srv" AWG_GATE_ROLE=stats AWG_GATE_STATS=10.200.0.2)
check "a packet for 10.200.0.2 from the uplink is dropped (A's counter $before -> $after)" [ "$before" = "$after" ]

echo "-- N6: no engine interface without the table"
docker exec "$srv" nft delete table inet routevpn_awg
docker exec "$srv" sh -c 'kill -KILL "$(pgrep -x amneziawg-go)"'
sleep 6
check "the engine is not started without the table" sh -c "! docker exec $srv pgrep -x amneziawg-go >/dev/null && ! docker exec $srv ip link show rvawg0 >/dev/null 2>&1"
docker exec "$srv" "$helper" netbase up
i=0
until docker exec "$srv" sh -c '[ -S /run/amneziawg/rvawg0.sock ] && pgrep -x amneziawg-go >/dev/null' || [ "$i" -ge 50 ]; do
  i=$((i + 1))
  sleep 0.2
done
check "with the table back, the engine starts again" docker exec "$srv" pgrep -x amneziawg-go >/dev/null

echo "test 7 (container part): $passes passed, $fails failed"
[ "$fails" = 0 ]
