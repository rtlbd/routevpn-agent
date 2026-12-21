#!/bin/sh
# rv-supervise IFACE: what systemd does for routevpn-awg@IFACE.service, in a
# test container that has no systemd as PID 1 (installed in the engine test
# image as /usr/local/sbin/rv-supervise, run as root).
#
# Mirrors deploy/routevpn-awg@.service:
#   ExecStartPre=+helper check IFACE   as root
#   ExecStart=helper exec IFACE        as routevpn-awg with only CAP_NET_ADMIN
#                                      and CAP_NET_BIND_SERVICE (ambient),
#                                      UMask=0077,
#                                      WG_PROCESS_FOREGROUND=1 LOG_LEVEL=error;
#                                      the helper binds the UAPI socket 0660
#                                      and execs amneziawg-go -f IFACE with
#                                      WG_UAPI_FD=3
#   ExecStartPost=helper ifup IFACE    as routevpn-awg with the same
#                                      capabilities (no "+")
#   Restart=on-failure, RestartSec=2
# The sandboxing directives (ProtectSystem=, SystemCallFilter=, ...) are not
# reproduced: run.sh checks the unit file with systemd-analyze, and the
# Debian 13 runbook (docs/testing.md) runs the real unit.
#
# Without the helper in the image (a tree without deploy/routevpn-awg-helper.sh)
# the engine is started directly and the ifup step is done here as root:
# the address RV_ADDR (default 10.200.0.1/16), MTU RV_MTU (default 1420),
# link up. The socket is then the engine's own, 0700, and is NOT changed:
# the pinned engine watches it for IN_ATTRIB and shuts down (exit status 0)
# on any chmod or chown of it (ipc/uapi_linux.go:80-86, 99-111; measured,
# docs/testing.md). RV_AS_ROOT=1 runs the engine as root that way (the
# test's client devices, which stand for customers' computers).
set -eu
iface=${1:?usage: rv-supervise IFACE}
case "$iface" in rvawg[0-9]|rvawg[0-9][0-9]|rvcli[0-9]) ;; *) echo "rv-supervise: bad interface $iface" >&2; exit 2 ;; esac
engine=/usr/local/libexec/routevpn/amneziawg-go
helper=/usr/local/libexec/routevpn/routevpn-awg-helper
sock=/run/amneziawg/$iface.sock
use_helper=no
[ -x "$helper" ] && [ "${RV_AS_ROOT:-}" != 1 ] && use_helper=yes
as_engine() {
  if [ "${RV_AS_ROOT:-}" = 1 ]; then
    "$@"
  else
    setpriv --reuid=routevpn-awg --regid=routevpn-awg --clear-groups \
      --inh-caps=-all,+net_admin,+net_bind_service --ambient-caps=-all,+net_admin,+net_bind_service \
      --bounding-set=-all,+net_admin,+net_bind_service -- "$@"
  fi
}
log() { echo "rv-supervise[$iface] $(date -u +%H:%M:%S.%3N) $*"; }

pid=
stop() {
  [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null
  exit 0
}
trap stop TERM INT

ifup_fallback() {
  i=0
  while [ ! -e "/sys/class/net/$iface" ] || [ ! -S "$sock" ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { log "no interface or socket after 10 s"; return 1; }
    sleep 0.1
  done
  ip -4 address replace "${RV_ADDR:-10.200.0.1/16}" dev "$iface"
  ip link set dev "$iface" mtu "${RV_MTU:-1420}" up
}

while :; do
  if [ "$use_helper" = yes ]; then
    if ! "$helper" check "$iface"; then
      log "ExecStartPre (helper check) failed"
      sleep 2
      continue
    fi
    # shellcheck disable=SC2016 # $0 and $1 are the inner shell's
    as_engine env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin WG_PROCESS_FOREGROUND=1 LOG_LEVEL=error \
      sh -c 'umask 0077 && exec "$0" exec "$1"' "$helper" "$iface" &
  else
    # shellcheck disable=SC2016 # $0 and $1 are the inner shell's
    as_engine env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin WG_PROCESS_FOREGROUND=1 LOG_LEVEL=error \
      sh -c 'umask 0077 && exec "$0" -f "$1"' "$engine" "$iface" &
  fi
  pid=$!
  log "engine started, pid $pid (helper: $use_helper)"
  if [ "$use_helper" = yes ]; then
    up() { as_engine "$helper" ifup "$iface"; }
  else
    up() { ifup_fallback; }
  fi
  failed=no
  if ! up; then
    log "ExecStartPost (ifup) failed: stopping the engine"
    kill -TERM "$pid" 2>/dev/null || true
    failed=yes
  else
    log "interface up"
  fi
  rc=0
  wait "$pid" || rc=$?
  pid=
  log "engine exited with status $rc"
  # Restart=on-failure: a clean exit (status 0) is not restarted; a socket
  # deleted or changed under the engine makes it exit 0 too.
  # A failed ExecStartPost fails the start, which is restarted too.
  [ "$rc" -ne 0 ] || [ "$failed" = yes ] || exit 0
  sleep 2
done
