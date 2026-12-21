#!/bin/sh
# Installs (or upgrades) the RouteVPN Agent on a node that runs 3x-ui v3.12.0,
# or, with --install-xui, sets up a fresh server from scratch.
#
#   sudo ./install.sh --core core.example.com:9443 --ca-file core-ca.pem
#
# The Core's one-command setup runs it as (docs/install.md):
#
#   sh ./install.sh --core HOST:PORT --ca-file ./core-ca.pem --token-file ./token \
#      --install-xui --secure-panel --inbound PORT:CIDR --open-firewall
#
# Run it from the directory of a release (it holds routevpn-agent-linux-amd64,
# routevpn-agent-linux-arm64, routevpn-agent.service and SHA256SUMS; check
# SHA256SUMS first: docs/install.md). It:
#   1. copies the binary and the unit somewhere only root can write and
#      checks the copies against SHA256SUMS;
#   2. creates the routevpn-agent system user and its directories;
#   3. with --install-xui: installs 3x-ui v3.12.0 if there is none (the
#      official release, checked against a pinned sha256), with a random
#      login, port and base path, listening on 127.0.0.1 only;
#   4. finds the local 3x-ui panel and creates an API token for the Agent
#      (stored in /etc/routevpn-agent/xui-token, readable by the Agent only);
#   5. writes /etc/routevpn-agent/agent.conf;
#   6. with --secure-panel: makes the panel safe and restarts 3x-ui; with
#      --inbound: creates the AmneziaWG inbound unless it exists;
#   7. runs `routevpn-agent check` and stops if the panel is not safe; with
#      --open-firewall, then opens the inbound's UDP port in the host firewall;
#   8. enrols the node with an enrolment token from the Core's admin API
#      (asked for, or read from --token-file; never taken on the command line);
#   9. installs the binary and the systemd service and starts it. Nothing
#      of the Agent is replaced before every earlier step succeeded.
# Running it again upgrades the binary and keeps the configuration, the
# panel token and the node's identity; running the same command again
# changes nothing.
#
#   --core HOST[:PORT]    the Core's node gateway (port 9443 by default)
#   --ca-file FILE        the Core's root CA certificate (from the Core operator)
#   --server-name NAME    the name in the gateway's certificate, if not HOST
#   --token-file FILE     the enrolment token (otherwise asked for)
#   --engines LIST        engines when 3x-ui has several AmneziaWG inbounds,
#                         e.g. default=51820,alt=51821
#   --panel-url URL       the panel's loopback URL, if it cannot be detected
#   --panel-server-name N the panel's domain, for a panel with HTTPS or a
#                         domain set in 3x-ui (the connection stays on loopback)
#   --panel-ca-file FILE  the CA of an HTTPS panel's certificate, if not public
#   --secure-panel        bind the 3x-ui panel to 127.0.0.1 and turn a public
#                         subscription server off (3x-ui's defaults), then
#                         restart 3x-ui; nothing else in 3x-ui is changed
#   --install-xui         install 3x-ui v3.12.0 if it is absent; its login
#                         goes to /root/routevpn-xui-credentials (0600). A 3x-ui
#                         v3.12.0 that is there is kept (a default admin login
#                         is replaced by a random one); another version is refused
#   --inbound PORT:CIDR   create the AmneziaWG inbound on UDP PORT with the IPv4
#                         subnet CIDR (both from the Core), unless it exists; a
#                         new agent.conf then names it as engine "default"
#   --open-firewall       with --inbound: allow UDP PORT in ufw or firewalld,
#                         whichever is active (cloud firewalls are not touched)
#   --reconfigure         rewrite agent.conf even if it exists
#   --uninstall           stop and remove the service and the binary (keeps
#                         /etc/routevpn-agent and /var/lib/routevpn-agent);
#                         on an AmneziaWG node also the engines, their units,
#                         the nftables table inet routevpn_awg and
#                         /etc/routevpn-agent/awg, and restores the forwarding
#                         settings it changed (keeps the users)
#
# The direct AmneziaWG engine (Phase 1; Debian 13 only; docs/install.md
# "AmneziaWG nodes"), without 3x-ui:
#
#   sudo ./install.sh --engine awg --core HOST:PORT --ca-file core-ca.pem \
#      --awg rvawg0:51821:10.200.0.0/24 [--uplink eth0]
#
#   --engine xui|awg      xui (the default): the 3x-ui node described above,
#                         unchanged. awg: amneziawg-go in its own hardened
#                         unit per interface; no 3x-ui option is accepted
#   --awg IFACE:PORT:CIDR an engine interface rvawgN, its UDP port (1 to
#                         65535 but 51820; below 1024, e.g. 443, works: the
#                         engine unit holds CAP_NET_BIND_SERVICE) and IPv4
#                         subnet (repeatable); --engines then maps engine IDs
#                         to interfaces (default=IFACE when there is one)
#   --uplink IFACE        the interface to the Internet (default: the one of
#                         the IPv4 default route)
#   --allow-host-firewall install although Docker, ufw, firewalld or a
#                         FORWARD policy of drop is active (their rules are
#                         never changed; they must let the engines through)
set -eu

BIN=/usr/local/bin/routevpn-agent
ETC=/etc/routevpn-agent
STATE=/var/lib/routevpn-agent
UNIT=/etc/systemd/system/routevpn-agent.service
USER_NAME=routevpn-agent
# The 3x-ui release --install-xui installs: the official one, pinned by
# version and sha256 (docs/security.md).
XUI_VERSION=3.12.0
XUI_RELEASE=https://github.com/MHSanaei/3x-ui/releases/download/v$XUI_VERSION
XUI_SHA256_amd64=1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2
XUI_SHA256_arm64=0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3
XUI_DIR=/usr/local/x-ui
XUI_UNIT=/etc/systemd/system/x-ui.service
XUI_CREDENTIALS=/root/routevpn-xui-credentials
# --engine awg (docs/install.md, docs/security.md).
AWG_LIBEXEC=/usr/local/libexec/routevpn
AWG_BIN=$AWG_LIBEXEC/amneziawg-go
AWG_HELPER=$AWG_LIBEXEC/routevpn-awg-helper
AWG_UNIT=/etc/systemd/system/routevpn-awg@.service
NETBASE_UNIT=/etc/systemd/system/routevpn-netbase.service
AWG_TMPFILES=/usr/lib/tmpfiles.d/routevpn-awg.conf
AWG_MODULES=/etc/modules-load.d/routevpn-awg.conf
AWG_ETC=$ETC/awg
AWG_RUN=/run/routevpn-awg
AWG_SOCK_DIR=/run/amneziawg
AWG_PREV=$STATE/awg-sysctl.prev
AWG_USER=routevpn-awg
UAPI_GROUP=routevpn-uapi
# The amneziawg-go build --engine awg installs, pinned by sha256 (S2). These
# lines are deploy/engine.lock's, verbatim (deploy/check-engine-lock.sh).
AWG_ENGINE_TAG=v3.1.20261116
AWG_ENGINE_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
AWG_ENGINE_GO=go1.27.5
AWG_ENGINE_SHA256_amd64=29039421f66facb5acad936d20baedd3c6ab7de2a924f12be0e82ae6fcd5dfc5
AWG_ENGINE_SHA256_arm64=5b6e3de976dcd95e54eabe26d4808873d6b8bf885a0629cdf809e626364a0dc8

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

core='' ca_file='' server_name='' token_file='' engines='' panel_url='' panel_name='' panel_ca='' reconfigure=0 uninstall=0 secure=0
install_xui=0 inbound='' open_firewall=0
engine_kind=xui awg_specs='' uplink='' allow_fw=0
while [ $# -gt 0 ]; do
  case "$1" in
    --core) core=${2:?}; shift 2 ;;
    --ca-file) ca_file=${2:?}; shift 2 ;;
    --server-name) server_name=${2:?}; shift 2 ;;
    --token-file) token_file=${2:?}; shift 2 ;;
    --engines) engines=${2:?}; shift 2 ;;
    --panel-url) panel_url=${2:?}; shift 2 ;;
    --panel-server-name) panel_name=${2:?}; shift 2 ;;
    --panel-ca-file) panel_ca=${2:?}; shift 2 ;;
    --reconfigure) reconfigure=1; shift ;;
    --secure-panel) secure=1; shift ;;
    --install-xui) install_xui=1; shift ;;
    --inbound) inbound=${2:?}; shift 2 ;;
    --open-firewall) open_firewall=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    --engine) engine_kind=${2:?}; shift 2 ;;
    --awg) awg_specs="$awg_specs ${2:?}"; shift 2 ;;
    --uplink) uplink=${2:?}; shift 2 ;;
    --allow-host-firewall) allow_fw=1; shift ;;
    --token|--token=*) die "the enrolment token is never taken on the command line; use --token-file or answer the prompt" ;;
    -h|--help) sed -n '2,/^set -eu$/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

# --engine: the 3x-ui options and the AmneziaWG ones do not mix.
case "$engine_kind" in
  xui)
    [ -z "$awg_specs$uplink" ] && [ "$allow_fw" -eq 0 ] ||
      die "--awg, --uplink and --allow-host-firewall need --engine awg"
    ;;
  awg)
    [ "$install_xui$secure$open_firewall" = 000 ] && [ -z "$inbound$panel_url$panel_name$panel_ca" ] ||
      die "--engine awg takes no 3x-ui option (--install-xui, --secure-panel, --inbound, --open-firewall, --panel-*)"
    ;;
  *) die "--engine must be xui or awg" ;;
esac

# --inbound PORT:CIDR. routevpn-agent create-inbound checks the subnet
# against the Core's rules; this only splits it, before anything changes.
in_port='' in_subnet=''
if [ -n "$inbound" ]; then
  case "$inbound" in *:*/*) ;; *) die "--inbound expects PORT:CIDR, e.g. 51820:10.70.0.0/16" ;; esac
  in_port=${inbound%%:*} in_subnet=${inbound#*:}
  case "$in_port" in
    ''|0*|*[!0-9]*|??????*) die "--inbound: the port must be a number from 1 to 65535" ;;
  esac
  [ "$in_port" -le 65535 ] || die "--inbound: the port must be a number from 1 to 65535"
fi
[ "$open_firewall" -eq 0 ] || [ -n "$inbound" ] || die "--open-firewall opens the inbound's port: it needs --inbound PORT:CIDR"

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 ...)"
[ "$(uname -s)" = Linux ] || die "the Agent runs on Linux only"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
as_agent() { runuser -u "$USER_NAME" -- "$@"; }

# Cleanup on every exit: the terminal echo, the work directories, temporary
# files, and a new binary that was never put in place.
work='' new="$BIN.new" staging='' conf_tmp='' cred_tmp='' awg_tmp=''
cleanup() {
  stty echo 2>/dev/null || true
  [ -n "$work" ] && rm -rf "$work"
  [ -n "$staging" ] && rm -rf "$staging"
  [ -n "$conf_tmp" ] && rm -f "$conf_tmp"
  [ -n "$cred_tmp" ] && rm -f "$cred_tmp"
  [ -n "$awg_tmp" ] && rm -f "$awg_tmp"
  rm -f "$new"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------------------
# --engine awg: amneziawg-go engines without 3x-ui (docs/install.md,
# docs/security.md). Nothing below runs for --engine xui, apart from
# awg_uninstall, which does nothing on a node without AmneziaWG files.

# AWK_NET4 checks IPv4 prefixes. Input lines: "C IFACE CIDR" (a candidate
# engine subnet: network address, /16 to /29, inside the Phase 1 fleet
# range 10.200.0.0/16, as the Agent requires) and "H WHAT PREFIX" (a host
# address or route, any form). Prints one line per problem; exits non-zero
# if there is one.
# shellcheck disable=SC2016 # an awk program
AWK_NET4='
function ip4(s,   a, n, i, x) {
  n = split(s, a, ".")
  if (n != 4) return -1
  x = 0
  for (i = 1; i <= 4; i++) {
    if (a[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || a[i] + 0 > 255) return -1
    x = x * 256 + a[i]
  }
  return x
}
function inside(net, len, base, blen) {
  return len >= blen && int(net / 2 ^ (32 - blen)) == int(ip4(base) / 2 ^ (32 - blen))
}
function over(n1, l1, n2, l2,   m) {
  m = l1 < l2 ? l1 : l2
  return int(n1 / 2 ^ (32 - m)) == int(n2 / 2 ^ (32 - m))
}
$1 == "C" {
  p = index($3, "/"); net = ip4(substr($3, 1, p - 1)); len = substr($3, p + 1)
  if (p == 0 || net < 0 || len !~ /^[1-9][0-9]$/ || len + 0 < 16 || len + 0 > 29) {
    print $2 ": " $3 " must be an IPv4 network from /16 to /29"; bad = 1; next
  }
  len += 0
  if (net % 2 ^ (32 - len)) { print $2 ": " $3 " has host bits set (give the network address)"; bad = 1; next }
  if (!inside(net, len, "10.200.0.0", 16)) { print $2 ": " $3 " must lie inside the fleet range 10.200.0.0/16"; bad = 1; next }
  for (j = 1; j <= nc; j++)
    if (over(CN[j], CL[j], net, len)) { print $2 ": " $3 " overlaps " CI[j] " (" CS[j] ")"; bad = 1 }
  nc++; CN[nc] = net; CL[nc] = len; CI[nc] = $2; CS[nc] = $3
  next
}
$1 == "H" {
  s = $3; p = index(s, "/")
  if (p) { net = ip4(substr(s, 1, p - 1)); len = substr(s, p + 1) + 0 } else { net = ip4(s); len = 32 }
  if (net < 0 || len < 1 || len > 32) next
  net = int(net / 2 ^ (32 - len)) * 2 ^ (32 - len)
  for (j = 1; j <= nc; j++)
    if (over(CN[j], CL[j], net, len)) { print CI[j] ": " CS[j] " overlaps " $3 " (" $2 ") on this host"; bad = 1 }
}
END { exit bad }
'

# PREV_LINE: the only lines of $AWG_PREV that are ever acted on (S6).
PREV_LINE='^(net/ipv4/ip_forward=[01]|net/ipv6/conf/all/forwarding=[01]|net/ipv6/conf/[A-Za-z0-9_.-]+/accept_ra=[0-2])$'

# sum_ok FILE: exactly one text-mode SHA256SUMS line for FILE, and its hash
# matches the copy in $work (as for the Agent's files above).
sum_ok() {
  want=$(awk -v f="$1" '$2 == f && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { n++; h = $1 } END { if (n == 1) print h }' "$work/SHA256SUMS")
  [ -n "$want" ] || die "SHA256SUMS has no single entry for $1: download the release again"
  got=$(sha256sum "$work/$1" | awk '{ print $1 }')
  [ "$got" = "$want" ] || die "checksum mismatch for $1: download the release again"
}

# awg_files: the AmneziaWG files of the release, copied next to the Agent's
# and checked like them (SHA256SUMS); the engine also against the sha256
# pinned above (S2).
awg_files() {
  for f in "amneziawg-go-linux-$arch" routevpn-awg@.service routevpn-netbase.service routevpn-awg-helper.sh routevpn-awg.tmpfiles.conf; do
    [ -f "$here/$f" ] || die "missing $here/$f: --engine awg needs a release with the AmneziaWG files"
    cp "$here/$f" "$work/"
    sum_ok "$f"
  done
  case "$arch" in
    amd64) pin=$AWG_ENGINE_SHA256_amd64 ;;
    arm64) pin=$AWG_ENGINE_SHA256_arm64 ;;
  esac
  case "$pin" in *[!0-9a-f]* | '') die "this install.sh pins no amneziawg-go sha256 for $arch" ;; esac
  [ "${#pin}" -eq 64 ] || die "this install.sh pins no amneziawg-go sha256 for $arch"
  got=$(sha256sum "$work/amneziawg-go-linux-$arch" | awk '{ print $1 }')
  [ "$got" = "$pin" ] || die "amneziawg-go-linux-$arch is not the pinned $AWG_ENGINE_TAG build (sha256 $got): not installing it"
  say "Verified amneziawg-go $AWG_ENGINE_TAG ($AWG_ENGINE_COMMIT, built with $AWG_ENGINE_GO)"
}

# udp_bound PORT: does any UDP socket use PORT (IPv4 or IPv6)?
udp_bound() {
  cat /proc/net/udp /proc/net/udp6 2>/dev/null |
    awk -v p="$(printf ':%04X$' "$1")" '$2 ~ p { f = 1 } END { exit !f }'
}

# conf_value FILE KEY prints KEY's value in a KEY=value file, if any.
conf_value() {
  if [ -f "$1" ]; then sed -n "s/^$2=//p" "$1" | head -n 1; fi
}

# forward_drop: does a forward chain with policy drop exist (nftables,
# iptables-nft, or legacy iptables if its tables are loaded)? Read only.
forward_drop() {
  nft list chains 2>/dev/null | grep -Eq 'hook forward .*policy drop' && return 0
  if [ -s /proc/net/ip_tables_names ] && command -v iptables-legacy >/dev/null 2>&1; then
    iptables-legacy -S FORWARD 2>/dev/null | grep -qx -- '-P FORWARD DROP' && return 0
  fi
  if [ -s /proc/net/ip6_tables_names ] && command -v ip6tables-legacy >/dev/null 2>&1; then
    ip6tables-legacy -S FORWARD 2>/dev/null | grep -qx -- '-P FORWARD DROP' && return 0
  fi
  return 1
}

# awg_preflight checks everything before anything is changed: the system,
# the --awg engines, their ports and subnets, the uplink and other
# firewalls (owner decision 6). Sets awg_ifaces (all engines after this
# run), awg_uplink and awg_engines (AWG_ENGINES for agent.conf).
awg_preflight() {
  os_id=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"')
  os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '"')
  [ "$os_id $os_ver" = "debian 13" ] || die "--engine awg supports Debian 13 only (this is ${os_id:-unknown} ${os_ver:-})"
  for t in nft ip perl systemd-tmpfiles modprobe stat cmp sha256sum getent groupadd useradd usermod; do
    command -v "$t" >/dev/null 2>&1 || die "--engine awg needs $t (apt-get install nftables iproute2 kmod)"
  done
  perl -MSocket -MPOSIX -e 1 2>/dev/null || die "perl cannot load Socket and POSIX (perl-base is broken)"

  # The engines: the ones configured already, plus --awg.
  set --
  for f in "$AWG_ETC"/rvawg*.conf; do
    if [ -f "$f" ]; then set -- "$@" "$f"; fi
  done
  [ $# -gt 0 ] || [ -n "$awg_specs" ] || die "pass --awg IFACE:PORT:CIDR (for example --awg rvawg0:51821:10.200.0.0/24)"
  checks='' awg_ifaces='' ports=''
  for spec in $awg_specs; do
    case "$spec" in
      rvawg[0-9]:*:*/* | rvawg[0-9][0-9]:*:*/*) ;;
      *) die "--awg expects IFACE:PORT:CIDR with IFACE rvawg0 to rvawg99, e.g. rvawg0:51821:10.200.0.0/24" ;;
    esac
    i=${spec%%:*} rest=${spec#*:}
    p=${rest%%:*} c=${rest#*:}
    case "$p" in ''|0*|*[!0-9]*|??????*) die "--awg $i: the port must be a number from 1 to 65535" ;; esac
    [ "$p" -le 65535 ] || die "--awg $i: the port must be a number from 1 to 65535"
    # 51820 is WireGuard's and 3x-ui's usual port; it is never taken.
    [ "$p" -ne 51820 ] || die "--awg $i: UDP port 51820 is reserved (WireGuard and 3x-ui use it); choose another"
    case " $awg_ifaces " in *" $i "*) die "--awg $i is given twice" ;; esac
    case " $ports " in *" $p "*) die "--awg: UDP port $p is given twice" ;; esac
    f=$AWG_ETC/$i.conf
    if [ -f "$f" ] && { [ "$(conf_value "$f" LISTEN_PORT)" != "$p" ] || [ "$(conf_value "$f" IPV4_SUBNET)" != "$c" ]; }; then
      [ "$reconfigure" -eq 1 ] || die "$f exists with another port or subnet: add --reconfigure to change it (restarts that engine)"
    fi
    # The port must be free, unless this engine already holds it.
    if ! { [ "$(conf_value "$f" LISTEN_PORT)" = "$p" ] && systemctl is-active --quiet "routevpn-awg@$i.service"; }; then
      ! udp_bound "$p" || die "--awg $i: UDP port $p is in use on this host (another VPN, a 3x-ui inbound?)"
    fi
    awg_ifaces="$awg_ifaces $i" ports="$ports $p"
    checks="${checks}C $i $c
"
  done
  for f in "$@"; do
    i=${f##*/}; i=${i%.conf}
    case " $awg_ifaces " in *" $i "*) continue ;; esac
    p=$(conf_value "$f" LISTEN_PORT) c=$(conf_value "$f" IPV4_SUBNET)
    case " $ports " in *" $p "*) die "UDP port $p of --awg is used by $f" ;; esac
    awg_ifaces="$awg_ifaces $i" ports="$ports $p"
    checks="${checks}C $i $c
"
  done
  # Subnets: well formed, apart, and clear of every address and route of
  # this host (wg0 and Docker included), except the engines' own.
  host=$(
    ip -o -4 address show 2>/dev/null | awk '$2 !~ /^rvawg/ { print "H " $2 " " $4 }'
    ip -4 route show table all 2>/dev/null | awk '
      { d = $1; if (d ~ /^(unicast|local|broadcast|multicast|unreachable|blackhole|prohibit|throw|anycast|nat)$/) d = $2
        dev = "-"
        for (i = 1; i < NF; i++) if ($i == "dev") { if ($(i + 1) ~ /^rvawg/) next; dev = $(i + 1) }
        if (d != "default") print "H route-dev-" dev " " d }'
  )
  printf '%s%s\n' "$checks" "$host" | awk "$AWK_NET4" >&2 || die "fix the subnets above (nothing was changed)"

  # The uplink.
  if [ -n "$uplink" ]; then
    case "$uplink" in rvawg* | lo | *[!A-Za-z0-9_.-]*) die "--uplink $uplink is not a usable interface name" ;; esac
    [ -d "/sys/class/net/$uplink" ] || die "--uplink: no interface $uplink"
    awg_uplink=$uplink
  elif [ -f "$AWG_ETC/netbase.conf" ]; then
    awg_uplink=$(conf_value "$AWG_ETC/netbase.conf" UPLINK4)
  else
    awg_uplink=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' | sort -u)
    case "$awg_uplink" in
      '' | *[!A-Za-z0-9_.-]*) die "cannot tell the uplink from the IPv4 default route: pass --uplink IFACE" ;;
    esac
  fi
  if [ -f "$AWG_ETC/netbase.conf" ] && [ "$(conf_value "$AWG_ETC/netbase.conf" UPLINK4)" != "$awg_uplink" ] && [ "$reconfigure" -eq 0 ]; then
    die "$AWG_ETC/netbase.conf names another uplink: add --reconfigure to change it"
  fi

  # Other firewalls (owner decision 6): their verdicts apply to the
  # engines' traffic too, and this installer never edits them.
  fw=''
  if [ -S /run/docker.sock ] || systemctl is-active --quiet docker.service 2>/dev/null; then fw="$fw Docker"; fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then fw="$fw ufw"; fi
  if systemctl is-active --quiet firewalld.service 2>/dev/null; then fw="$fw firewalld"; fi
  if forward_drop; then fw="$fw a-FORWARD-policy-of-drop"; fi
  if [ -n "$fw" ]; then
    [ "$allow_fw" -eq 1 ] ||
      die "found:$fw. Their rules also apply to the AmneziaWG engines and are not changed by this installer. Make them accept UDP to the engines' ports and forwarding from and to rvawg*, then run again with --allow-host-firewall"
    say "Note:$fw active (--allow-host-firewall): their rules are not changed; they must accept UDP to the engines' ports and forwarding from and to rvawg*."
  fi

  # The socket directory may hold only these engines' sockets.
  for s in "$AWG_SOCK_DIR"/*; do
    [ -e "$s" ] || continue
    case "${s##*/}" in
      rvawg[0-9].sock | rvawg[0-9][0-9].sock) ;;
      *) die "$AWG_SOCK_DIR holds ${s##*/}, another AmneziaWG interface: --engine awg would take over that directory" ;;
    esac
  done

  # AWG_ENGINES for agent.conf: --engines ID=IFACE,..., or default=IFACE.
  if [ -n "$engines" ]; then
    old_ifs=$IFS; IFS=,
    for e in $engines; do
      id=${e%%=*} i=${e#*=}
      printf '%s\n' "$id" | grep -Eqx '[a-z0-9][a-z0-9_-]{0,31}' || die "--engines: invalid engine ID in $e"
      case " $awg_ifaces " in *" $i "*) ;; *) die "--engines: $i is not an engine (--awg)" ;; esac
    done
    IFS=$old_ifs
    awg_engines=$engines
  elif [ -n "$(conf_value "$ETC/agent.conf" AWG_ENGINES)" ]; then
    awg_engines=$(conf_value "$ETC/agent.conf" AWG_ENGINES) # kept as it is
  else
    # shellcheck disable=SC2086 # interface names, checked above
    set -- $awg_ifaces
    [ $# -eq 1 ] || die "several engines: pass --engines ID=IFACE,... (for example default=rvawg0,alt=rvawg1)"
    awg_engines="default=$1"
  fi
}

# put SRC DST MODE installs SRC as DST, root:root MODE (octal without the
# leading 0), through a temporary file in DST's directory and a rename
# (S3), and only when DST differs (S4). Sets changed=1 when it wrote.
put() {
  if [ -f "$2" ] && [ ! -L "$2" ] && cmp -s "$1" "$2" && [ "$(stat -c '%u:%g %a' "$2")" = "0:0 $3" ]; then
    return 0
  fi
  awg_tmp=$(mktemp "$(dirname "$2")/.${2##*/}.XXXXXX")
  cat "$1" > "$awg_tmp"
  chown root:root "$awg_tmp"
  chmod "0$3" "$awg_tmp"
  mv -f "$awg_tmp" "$2"
  awg_tmp=
  changed=1
}

# awg_install: users, files, configuration, units; then the network
# baseline and the engines are started, or reloaded and restarted only
# where something changed (S4).
awg_install() {
  # Users: the engine's own (not in routevpn-uapi), the socket group, and
  # the Agent in that group.
  getent group "$UAPI_GROUP" >/dev/null || groupadd --system "$UAPI_GROUP"
  getent group "$AWG_USER" >/dev/null || groupadd --system "$AWG_USER"
  if ! id "$AWG_USER" >/dev/null 2>&1; then
    useradd --system --gid "$AWG_USER" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$AWG_USER"
  fi
  if id -nG "$AWG_USER" | tr ' ' '\n' | grep -qx "$UAPI_GROUP"; then
    die "$AWG_USER is a member of $UAPI_GROUP: remove it (gpasswd -d $AWG_USER $UAPI_GROUP)"
  fi
  agent_restart=0
  if ! id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$UAPI_GROUP"; then
    usermod -aG "$UAPI_GROUP" "$USER_NAME"
    agent_restart=1
    say "Added $USER_NAME to $UAPI_GROUP (the engines' UAPI sockets)."
  fi
  install -d -m 0755 -o root -g root "$AWG_LIBEXEC" "$AWG_ETC"
  for d in "${AWG_TMPFILES%/*}" "${AWG_MODULES%/*}"; do
    [ -d "$d" ] || install -d -m 0755 -o root -g root "$d"
  done

  # Files.
  changed=0
  put "$work/amneziawg-go-linux-$arch" "$AWG_BIN" 755
  printf '%s %s\n' "$AWG_ENGINE_TAG" "$AWG_ENGINE_COMMIT" > "$work/version"
  put "$work/version" "$AWG_BIN.version" 644
  engine_changed=$changed
  changed=0; put "$work/routevpn-awg@.service" "$AWG_UNIT" 644; awg_unit_changed=$changed
  changed=0; put "$work/routevpn-netbase.service" "$NETBASE_UNIT" 644
  netbase_unit_changed=$changed netbase_changed=$changed
  changed=0
  put "$work/routevpn-awg-helper.sh" "$AWG_HELPER" 755
  put "$work/routevpn-awg.tmpfiles.conf" "$AWG_TMPFILES" 644
  printf '# The AmneziaWG engines need /dev/net/tun (written by install.sh).\ntun\n' > "$work/modules"
  put "$work/modules" "$AWG_MODULES" 644
  netbase_changed=$((netbase_changed | changed))

  # Configuration: netbase.conf and one file per engine (root:root 0644,
  # which the Agent requires; never sourced).
  if [ -f "$AWG_ETC/netbase.conf" ] && [ "$(conf_value "$AWG_ETC/netbase.conf" UPLINK4)" = "$awg_uplink" ]; then
    cp "$AWG_ETC/netbase.conf" "$work/netbase.conf"
  elif [ -f "$AWG_ETC/netbase.conf" ]; then
    { grep -v '^UPLINK4=' "$AWG_ETC/netbase.conf" || true; printf 'UPLINK4=%s\n' "$awg_uplink"; } > "$work/netbase.conf"
  else
    {
      say "# RouteVPN AmneziaWG network baseline (docs/install.md). Written by install.sh."
      say "UPLINK4=$awg_uplink"
      say "ICMP_ECHO=off"
    } > "$work/netbase.conf"
  fi
  changed=0; put "$work/netbase.conf" "$AWG_ETC/netbase.conf" 644
  netbase_changed=$((netbase_changed | changed))
  restart_ifaces=''
  for spec in $awg_specs; do
    i=${spec%%:*} rest=${spec#*:}
    p=${rest%%:*} c=${rest#*:}
    f=$AWG_ETC/$i.conf
    if [ -f "$f" ] && [ "$(conf_value "$f" LISTEN_PORT)" = "$p" ] && [ "$(conf_value "$f" IPV4_SUBNET)" = "$c" ]; then
      cp "$f" "$work/$i.conf" # kept, with any MTU or IPv6 line added by hand
    else
      {
        say "# RouteVPN AmneziaWG engine $i (docs/install.md). Written by install.sh."
        say "LISTEN_PORT=$p"
        say "IPV4_SUBNET=$c"
      } > "$work/$i.conf"
    fi
    changed=0; put "$work/$i.conf" "$f" 644
    if [ "$changed" -eq 1 ]; then
      netbase_changed=1 restart_ifaces="$restart_ifaces $i" agent_restart=1
    fi
  done

  # /run/amneziawg, the TUN device, and systemd.
  systemd-tmpfiles --create "$AWG_TMPFILES"
  [ -c /dev/net/tun ] || modprobe tun || die "cannot load the tun module"
  [ -c /dev/net/tun ] || die "/dev/net/tun is missing"
  if [ "$awg_unit_changed$netbase_unit_changed" != 00 ]; then systemctl daemon-reload; fi

  # The network baseline before any engine (N6).
  systemctl is-enabled --quiet routevpn-netbase.service 2>/dev/null ||
    systemctl enable routevpn-netbase.service >/dev/null 2>&1 || die "cannot enable routevpn-netbase.service"
  if ! systemctl is-active --quiet routevpn-netbase.service; then
    systemctl start routevpn-netbase.service || { journalctl -u routevpn-netbase -n 20 --no-pager >&2 || true; die "the network baseline did not load (see above)"; }
    say "Loaded the nftables table inet routevpn_awg."
  elif [ "$netbase_changed" -eq 1 ]; then
    systemctl reload routevpn-netbase.service || { journalctl -u routevpn-netbase -n 20 --no-pager >&2 || true; die "the network baseline did not reload (see above)"; }
    say "Reloaded the nftables table inet routevpn_awg."
  fi
  "$AWG_HELPER" netbase check

  # The engines. A running engine is restarted only when its binary, its
  # unit or its configuration changed: a restart drops its peers until the
  # Agent restores them.
  for i in $awg_ifaces; do
    u=routevpn-awg@$i.service
    systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl enable "$u" >/dev/null 2>&1 || die "cannot enable $u"
    why=''
    [ "$engine_changed$awg_unit_changed" = 00 ] || why=upgrade
    case " $restart_ifaces " in *" $i "*) why=configuration ;; esac
    if ! systemctl is-active --quiet "$u"; then
      systemctl start "$u" || { journalctl -u "$u" -n 20 --no-pager >&2 || true; die "$u did not start (see above)"; }
      say "Started the AmneziaWG engine $i."
    elif [ -n "$why" ]; then
      systemctl restart "$u" || { journalctl -u "$u" -n 20 --no-pager >&2 || true; die "$u did not restart (see above)"; }
      say "Restarted the AmneziaWG engine $i ($why)."
    fi
  done
}

# write_conf_awg: agent.conf of an AmneziaWG node. No XUI_* key and no
# ENGINES (the Agent refuses them with ENGINE_BACKEND=awg); the AWG_* paths
# and users are the Agent's defaults and are not written.
write_conf_awg() {
  say "# RouteVPN Agent configuration (docs/configuration.md)."
  say "CORE_ADDR=$core"
  if [ -n "$server_name" ]; then say "CORE_SERVER_NAME=$server_name"; fi
  say "CORE_CA_FILE=$ETC/core-ca.pem"
  say "ENGINE_BACKEND=awg"
  say "AWG_ENGINES=$awg_engines"
  say "STATE_DIR=$STATE"
}

# awg_agent: agent.conf, `routevpn-agent check`, enrolment, then the binary
# and the unit, each replaced only when it changed (S4), and the Agent
# restarted only when something it reads changed.
awg_agent() {
  if [ -n "$ca_file" ]; then
    [ -f "$ca_file" ] || die "no such file: $ca_file"
    grep -q 'BEGIN CERTIFICATE' "$ca_file" || die "$ca_file is not a PEM certificate"
    changed=0; put "$ca_file" "$ETC/core-ca.pem" 644
    [ "$changed" -eq 0 ] || agent_restart=1
  fi
  [ -f "$ETC/core-ca.pem" ] || die "pass --ca-file with the Core's root CA certificate"
  if [ -f "$ETC/agent.conf" ] && [ "$reconfigure" -eq 0 ]; then
    grep -qx 'ENGINE_BACKEND=awg' "$ETC/agent.conf" ||
      die "$ETC/agent.conf is a 3x-ui configuration: add --reconfigure to turn this node into an AmneziaWG node"
    if [ -n "$core$server_name$engines" ]; then
      conf_tmp=$(mktemp "$ETC/.agent.conf.XXXXXX")
      write_conf_awg > "$conf_tmp"
      cmp -s "$conf_tmp" "$ETC/agent.conf" ||
        die "$ETC/agent.conf exists: add --reconfigure to apply --core, --server-name or --engines"
      rm -f "$conf_tmp"; conf_tmp=
    fi
  else
    # --reconfigure keeps the Core of an AmneziaWG agent.conf unless --core
    # is given.
    if [ -z "$core" ] && grep -qx 'ENGINE_BACKEND=awg' "$ETC/agent.conf" 2>/dev/null; then
      core=$(conf_value "$ETC/agent.conf" CORE_ADDR)
      server_name=$(conf_value "$ETC/agent.conf" CORE_SERVER_NAME)
    fi
    [ -n "$core" ] || die "pass --core HOST[:PORT] (the Core's node gateway)"
    conf_tmp=$(mktemp "$ETC/.agent.conf.XXXXXX")
    write_conf_awg > "$conf_tmp"
    if cmp -s "$conf_tmp" "$ETC/agent.conf" 2>/dev/null; then
      rm -f "$conf_tmp"
    else
      chown "root:$USER_NAME" "$conf_tmp" && chmod 0640 "$conf_tmp" && mv -f "$conf_tmp" "$ETC/agent.conf"
      agent_restart=1
      say "Wrote $ETC/agent.conf"
    fi
    conf_tmp=
  fi

  if ! as_agent "$new" check --config "$ETC/agent.conf"; then
    die "fix the FAIL lines above, then run this script again"
  fi
  if [ ! -f "$STATE/node.json" ]; then
    if [ -n "$token_file" ]; then
      [ -r "$token_file" ] || die "cannot read $token_file"
      as_agent "$new" enroll --config "$ETC/agent.conf" < "$token_file"
    else
      [ -t 0 ] || die "no terminal to ask for the enrolment token: pass --token-file"
      printf 'Enrolment token (from the Core admin, starts with rvn_enrol_): '
      stty -echo
      IFS= read -r token || true
      stty echo
      printf '\n'
      printf '%s\n' "$token" | as_agent "$new" enroll --config "$ETC/agent.conf"
      token=
    fi
    agent_restart=1
  fi

  if cmp -s "$new" "$BIN"; then
    rm -f "$new"
  else
    mv -f "$new" "$BIN"
    agent_restart=1
    say "Installed $("$BIN" version) to $BIN"
  fi
  changed=0; put "$work/routevpn-agent.service" "$UNIT" 644
  if [ "$changed" -eq 1 ]; then systemctl daemon-reload; agent_restart=1; fi
  systemctl is-enabled --quiet routevpn-agent 2>/dev/null || systemctl enable routevpn-agent >/dev/null 2>&1
  systemctl is-active --quiet routevpn-agent || agent_restart=1
  if [ "$agent_restart" -eq 1 ]; then
    systemctl restart routevpn-agent
    sleep 2
  fi
  if systemctl is-active --quiet routevpn-agent; then
    say "The RouteVPN Agent is running (AmneziaWG engines:$awg_ifaces). Logs: journalctl -u routevpn-agent -f"
  else
    journalctl -u routevpn-agent -n 20 --no-pager >&2 || true
    die "the service did not start (see the log above)"
  fi
}

# keep_forwarding KEY prints why the forwarding sysctl KEY must stay on,
# and fails when nothing needs it: a sysctl configuration file sets it, or
# a virtual interface (WireGuard, Docker, a bridge, a tunnel ...) exists.
# The files are only read.
keep_forwarding() {
  case "$1" in
    net/ipv4/*) re='^[[:space:]]*-?net[./]ipv4[./](ip_forward|conf[./](all|default)[./]forwarding)[[:space:]]*=' ;;
    *) re='^[[:space:]]*-?net[./]ipv6[./]conf[./](all|default)[./]forwarding[[:space:]]*=' ;;
  esac
  for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf; do
    if [ -f "$f" ] && grep -Eq "$re" "$f"; then printf '%s sets it\n' "$f"; return 0; fi
  done
  for d in /sys/class/net/*; do
    n=${d##*/}
    if [ "$n" != lo ] && [ ! -e "$d/device" ]; then printf 'interface %s may need it\n' "$n"; return 0; fi
  done
  return 1
}

# awg_restore_sysctl puts back the forwarding settings the helper changed
# (S6), unless something else on the host relies on them.
awg_restore_sysctl() {
  if [ ! -f "$AWG_PREV" ] || [ -L "$AWG_PREV" ] || [ "$(stat -c %u "$AWG_PREV")" -ne 0 ]; then
    rm -f "$AWG_PREV"
    return 0
  fi
  lines=$(grep -E "$PREV_LINE" "$AWG_PREV" || true)
  for key in net/ipv4/ip_forward net/ipv6/conf/all/forwarding; do
    val=$(printf '%s\n' "$lines" | awk -F= -v k="$key" '$1 == k { print $2; exit }')
    [ -n "$val" ] && [ -f "/proc/sys/$key" ] || continue
    [ "$(cat "/proc/sys/$key")" != "$val" ] || continue
    if why=$(keep_forwarding "$key"); then
      say "Left $key=$(cat "/proc/sys/$key"): $why."
      continue
    fi
    printf '%s\n' "$val" > "/proc/sys/$key"
    say "Restored $key=$val."
  done
  # accept_ra only once IPv6 forwarding is off again.
  if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 1)" = 0 ]; then
    printf '%s\n' "$lines" | awk -F= '$1 ~ /\/accept_ra$/ { print $1 " " $2 }' | while read -r key val; do
      [ -f "/proc/sys/$key" ] && [ "$(cat "/proc/sys/$key")" = 2 ] || continue
      printf '%s\n' "$val" > "/proc/sys/$key"
      say "Restored $key=$val."
    done
  fi
  rm -f "$AWG_PREV"
}

# awg_uninstall (S6): the engines first, then the table (never while an
# engine interface exists, N6), the forwarding settings, and the files.
# The users and groups, $STATE and the Agent's group membership are kept.
# Nothing to do on a node without AmneziaWG files.
awg_uninstall() {
  set --
  for f in "$AWG_UNIT" "$NETBASE_UNIT" "$AWG_BIN" "$AWG_HELPER" "$AWG_TMPFILES" "$AWG_MODULES" "$AWG_ETC" "$AWG_PREV" /sys/class/net/rvawg*; do
    if [ -e "$f" ]; then set -- "$@" "$f"; fi
  done
  if [ $# -eq 0 ] && ! { command -v nft >/dev/null 2>&1 && nft list table inet routevpn_awg >/dev/null 2>&1; }; then
    return 0
  fi
  ifaces=$(
    for f in "$AWG_ETC"/rvawg*.conf /sys/class/net/rvawg*; do
      if [ -e "$f" ]; then f=${f##*/}; printf '%s\n' "${f%.conf}"; fi
    done
    systemctl list-units --all --plain --no-legend 'routevpn-awg@*' 2>/dev/null |
      awk '{ sub(/^routevpn-awg@/, "", $1); sub(/\.service$/, "", $1); print $1 }'
  )
  for i in $(printf '%s\n' "$ifaces" | grep -Ex 'rvawg[0-9]{1,2}' | sort -u); do
    systemctl disable --now "routevpn-awg@$i.service" >/dev/null 2>&1 || true
    say "Stopped the AmneziaWG engine $i."
  done
  systemctl disable --now routevpn-netbase.service >/dev/null 2>&1 || true
  for d in /sys/class/net/rvawg*; do
    if [ -e "$d" ]; then die "interface ${d##*/} still exists: the table inet routevpn_awg is kept (stop it, then run --uninstall again)"; fi
  done
  if command -v nft >/dev/null 2>&1 && nft list table inet routevpn_awg >/dev/null 2>&1; then
    nft delete table inet routevpn_awg
    say "Deleted the nftables table inet routevpn_awg."
  fi
  awg_restore_sysctl
  rm -f "$AWG_UNIT" "$NETBASE_UNIT" "$AWG_BIN" "$AWG_BIN.version" "$AWG_HELPER" "$AWG_TMPFILES" "$AWG_MODULES"
  rm -rf "$AWG_ETC" "$AWG_RUN"
  rm -f "$AWG_SOCK_DIR"/rvawg*.sock
  rmdir "$AWG_SOCK_DIR" "$AWG_LIBEXEC" 2>/dev/null || true
  say "Removed the AmneziaWG engine, its units and $AWG_ETC ($AWG_USER and $UAPI_GROUP are kept)."
}

if [ "$uninstall" -eq 1 ]; then
  systemctl disable --now routevpn-agent 2>/dev/null || true
  awg_uninstall
  rm -f "$UNIT" "$BIN"
  systemctl daemon-reload
  say "Removed the service and the binary. $ETC and $STATE are kept (delete them to forget this node)."
  exit 0
fi

# 1. The binary and the unit: copied where only root can write, then
# checked, so nothing can swap them between the check and their use.
here=$(cd "$(dirname "$0")" && pwd)
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m) (amd64 and arm64 are)" ;;
esac
for f in "routevpn-agent-linux-$arch" routevpn-agent.service SHA256SUMS; do
  [ -f "$here/$f" ] || die "missing $here/$f: run this script from the release directory"
done
work=$(mktemp -d)
cp "$here/routevpn-agent-linux-$arch" "$here/routevpn-agent.service" "$here/SHA256SUMS" "$work/"
for f in "routevpn-agent-linux-$arch" routevpn-agent.service; do
  # Exactly one text-mode line for the file, and its hash must match.
  want=$(awk -v f="$f" '$2 == f && $1 ~ /^[0-9a-f]{64}$/ { n++; h = $1 } END { if (n == 1) print h }' "$work/SHA256SUMS")
  [ -n "$want" ] || die "SHA256SUMS has no single entry for $f: download the release again"
  got=$(sha256sum "$work/$f" | awk '{ print $1 }')
  [ "$got" = "$want" ] || die "checksum mismatch for $f: download the release again"
done
install -m 0755 "$work/routevpn-agent-linux-$arch" "$new"
say "Verified routevpn-agent $("$new" version)"
if [ "$engine_kind" = awg ]; then
  awg_files
  awg_preflight
fi

# 2. User and directories.
if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$USER_NAME"
fi
install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE"

# --engine awg: engines, network baseline, then the Agent; 3x-ui is not
# involved (steps 3 to 9 below are the 3x-ui node's).
if [ "$engine_kind" = awg ]; then
  awg_install
  awg_agent
  exit 0
fi

# Helpers for 3x-ui.

# rand_hex N prints 2N random hexadecimal digits.
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# tcp_listening PORT: is a TCP socket listening on PORT (any address)?
tcp_listening() {
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null |
    awk -v p="$(printf ':%04X$' "$1")" '$2 ~ p && $4 == "0A" { f = 1 } END { exit !f }'
}

# random_port prints a free TCP port from 20000 to 60000 for the panel.
random_port() {
  i=0
  while [ "$i" -lt 100 ]; do
    p=$((20000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 40001))
    if ! tcp_listening "$p"; then printf '%s\n' "$p"; return 0; fi
    i=$((i + 1))
  done
  die "found no free TCP port for the 3x-ui panel"
}

# find_xui sets xui to the 3x-ui binary, or to '' when there is none.
find_xui() {
  xui=
  for c in "$XUI_DIR/x-ui" "$(command -v x-ui 2>/dev/null || true)"; do
    if [ -n "$c" ] && [ -x "$c" ] && "$c" -v 2>/dev/null | grep -q '^[0-9]'; then xui=$c; break; fi
  done
}

# fetch FILE URL downloads URL with curl or wget.
fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 20 -o "$1" "$2"
  else
    wget -q -T 60 -t 3 -O "$1" "$2"
  fi
}

# install_xui_release installs the pinned 3x-ui release as the official
# installer does (binary, Xray and x-ui.sh in /usr/local/x-ui, the menu as
# /usr/bin/x-ui, the systemd unit for this distribution), but from the
# checked archive only, owned by root, and without starting it.
install_xui_release() {
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die "--install-xui needs curl or wget"
  for t in tar gzip sha256sum; do
    command -v "$t" >/dev/null 2>&1 || die "--install-xui needs $t (install it with the package manager)"
  done
  case "$arch" in
    amd64) want=$XUI_SHA256_amd64 ;;
    arm64) want=$XUI_SHA256_arm64 ;;
  esac
  # Downloaded and unpacked next to its final place: on disk rather than
  # in a small /tmp, and on one file system, so the move is a rename.
  staging=$(mktemp -d /usr/local/.x-ui.XXXXXX)
  say "Downloading 3x-ui v$XUI_VERSION ($arch) from GitHub ..."
  fetch "$staging/x-ui.tar.gz" "$XUI_RELEASE/x-ui-linux-$arch.tar.gz" || die "could not download $XUI_RELEASE/x-ui-linux-$arch.tar.gz"
  got=$(sha256sum "$staging/x-ui.tar.gz" | awk '{ print $1 }')
  [ "$got" = "$want" ] || die "the 3x-ui download does not match its pinned sha256 (got $got): not installing it"
  # Owned by root whatever the archive says.
  tar -xzf "$staging/x-ui.tar.gz" -C "$staging" --no-same-owner
  rm -f "$staging/x-ui.tar.gz"
  for f in x-ui x-ui.sh "bin/xray-linux-$arch" x-ui.service.debian x-ui.service.rhel x-ui.service.arch; do
    [ -f "$staging/x-ui/$f" ] || die "the 3x-ui archive has no x-ui/$f"
  done
  [ "$("$staging/x-ui/x-ui" -v 2>/dev/null)" = "$XUI_VERSION" ] || die "the 3x-ui archive is not v$XUI_VERSION"
  chown -R root:root "$staging/x-ui"
  chmod 0755 "$staging/x-ui" "$staging/x-ui/x-ui" "$staging/x-ui/x-ui.sh" "$staging/x-ui/bin/xray-linux-$arch"
  # The unit differs only in its environment file; the official installer
  # picks it by the distribution's ID (x-ui.sh reads the same file).
  os_id=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"')
  case "$os_id" in
    ubuntu|debian|armbian) flavour=debian ;;
    arch|manjaro|parch) flavour=arch ;;
    *) flavour=rhel ;;
  esac
  mv "$staging/x-ui" "$XUI_DIR"
  rmdir "$staging"; staging=
  install -m 0755 "$XUI_DIR/x-ui.sh" /usr/bin/x-ui
  install -m 0644 "$XUI_DIR/x-ui.service.$flavour" "$XUI_UNIT"
  # The sandbox drop-in the official installer writes for the default
  # folders: the panel's stores stay writable, and a system call filter
  # where systemd knows @system-service (239 and later).
  install -d -m 0755 "$XUI_UNIT.d"
  {
    say "# Written by the RouteVPN Agent installer, as 3x-ui's install.sh writes it."
    say "[Service]"
    say "ReadWritePaths=-/etc/x-ui -/var/log/x-ui -$XUI_DIR/bin -$XUI_DIR"
    say "ReadWriteDirectories=-/etc/x-ui -/var/log/x-ui -$XUI_DIR/bin -$XUI_DIR"
    v=$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 }')
    case "$v" in ''|*[!0-9]*) v=0 ;; esac
    if [ "$v" -ge 239 ]; then
      say "SystemCallFilter=@system-service"
      say "SystemCallErrorNumber=EPERM"
    fi
  } > "$XUI_UNIT.d/10-xui-sandbox.conf"
  chmod 0644 "$XUI_UNIT.d/10-xui-sandbox.conf"
  install -d -m 0755 /var/log/x-ui
  systemctl daemon-reload
  say "Installed 3x-ui v$XUI_VERSION to $XUI_DIR (unit x-ui.service, $flavour flavour)."
}

# xui_login USER PASSWORD PORT PATH [-port ... flags] records a new panel
# login in $XUI_CREDENTIALS (first, so it is never lost), then sets it with
# the remaining arguments to `x-ui setting`. Each setting must report
# success: the CLI can print an error and still exit 0.
xui_login() {
  u=$1 pw=$2 lport=$3 lpath=$4
  shift 4
  cred_tmp=$(mktemp /root/.routevpn-xui-credentials.XXXXXX)
  {
    say "# The 3x-ui panel login, written by the RouteVPN Agent installer on $(date -u +%Y-%m-%dT%H:%M:%SZ)."
    say "# The panel listens on 127.0.0.1 only. From your computer:"
    say "#   ssh -L $lport:127.0.0.1:$lport root@THIS-SERVER"
    say "# then open http://127.0.0.1:$lport/${lpath:+$lpath/} in a browser."
    say "XUI_USERNAME=$u"
    say "XUI_PASSWORD=$pw"
    say "XUI_PORT=$lport"
    say "XUI_WEB_BASE_PATH=$lpath"
  } > "$cred_tmp"
  chmod 0600 "$cred_tmp" && mv -f "$cred_tmp" "$XUI_CREDENTIALS"
  cred_tmp=
  out=$("$xui" setting -username "$u" -password "$pw" "$@" 2>&1) || die "x-ui setting failed: $out"
  printf '%s\n' "$out" | grep -qx 'Username and password updated successfully' || die "3x-ui did not take the new login: $out"
  for want in "$@"; do
    case "$want" in
      -port) printf '%s\n' "$out" | grep -qx "Port set successfully: $lport" || die "3x-ui did not take the port: $out" ;;
      -webBasePath) printf '%s\n' "$out" | grep -qx 'Base URI path set successfully' || die "3x-ui did not take the base path: $out" ;;
      -listenIP) printf '%s\n' "$out" | grep -qx 'listen 127.0.0.1 set successfully' || die "3x-ui did not take the listen address: $out" ;;
    esac
  done
  say "The 3x-ui login is in $XUI_CREDENTIALS (readable by root only)."
}

# wait_panel PORT waits up to 60 s for the panel to listen on PORT.
wait_panel() {
  i=0
  until tcp_listening "$1"; do
    [ "$i" -lt 60 ] || die "3x-ui does not listen on port $1 (journalctl -u x-ui)"
    sleep 1; i=$((i + 1))
  done
}

# 3. With --install-xui: 3x-ui v3.12.0, installed if absent.
find_xui
if [ "$install_xui" -eq 1 ]; then
  if [ -z "$xui" ]; then
    if [ -e "$XUI_DIR" ] || [ -e "$XUI_UNIT" ]; then
      die "a broken 3x-ui installation is here ($XUI_DIR or $XUI_UNIT exists, but no working $XUI_DIR/x-ui): repair or remove it first"
    fi
    install_xui_release
    find_xui
    [ -n "$xui" ] || die "the installed 3x-ui does not run"
    # A random login, port and base path, on loopback, before its first
    # start (the official installer does the same, except for loopback).
    xport=$(random_port) xpath=$(rand_hex 9)
    xui_login "rv$(rand_hex 5)" "$(rand_hex 16)" "$xport" "$xpath" -port "$xport" -webBasePath "$xpath" -listenIP 127.0.0.1
    systemctl enable x-ui >/dev/null 2>&1 || die "cannot enable x-ui.service"
    systemctl restart x-ui || die "cannot start 3x-ui (journalctl -u x-ui)"
    "$xui" setting -show >/dev/null 2>&1 || die "cannot read the new 3x-ui's settings"
    wait_panel "$xport"
    say "3x-ui v$XUI_VERSION is running."
  else
    v=$("$xui" -v 2>/dev/null)
    [ "$v" = "$XUI_VERSION" ] || die "3x-ui $v is installed; the Agent manages 3x-ui v$XUI_VERSION only and --install-xui does not replace another version: upgrade or downgrade it first (x-ui legacy, enter $XUI_VERSION)"
    say "3x-ui v$XUI_VERSION is installed: keeping it."
  fi
fi

# 4. The 3x-ui panel and its API token.
[ -n "$xui" ] || die "3x-ui not found (expected $XUI_DIR/x-ui); install 3x-ui v$XUI_VERSION first, or pass --install-xui"
xui_version=$("$xui" -v 2>/dev/null)
[ "$xui_version" = "$XUI_VERSION" ] || die "3x-ui $xui_version is not supported: the Agent manages 3x-ui v$XUI_VERSION only"
show=$("$xui" setting -show 2>/dev/null) || die "cannot read the 3x-ui settings ($xui setting -show)"
xport=$(printf '%s\n' "$show" | sed -n 's/^port: *//p')
base=$(printf '%s\n' "$show" | sed -n 's/^webBasePath: *//p' | sed 's#^/*##; s#/*$##')
if printf '%s\n' "$show" | grep -q '^hasDefaultCredential: true'; then
  [ "$install_xui" -eq 1 ] ||
    die "3x-ui still has its default admin login (admin/admin); change it first (x-ui setting -username NAME -password PASSWORD), or pass --install-xui to replace it with a random one"
  xui_login "rv$(rand_hex 5)" "$(rand_hex 16)" "$xport" "$base"
fi
if [ "$install_xui" -eq 1 ] && ! systemctl is-active --quiet x-ui; then
  systemctl enable --now x-ui >/dev/null 2>&1 || die "cannot start 3x-ui (systemctl start x-ui)"
  case "$xport" in ''|*[!0-9]*) sleep 5 ;; *) wait_panel "$xport" ;; esac
fi
if [ -z "$panel_url" ]; then
  case "$xport" in ''|*[!0-9]*) die "cannot detect the panel port; pass --panel-url http://127.0.0.1:PORT/PATH" ;; esac
  scheme=http
  if ! printf '%s\n' "$show" | grep -q 'not secure with SSL'; then
    # The panel has a certificate: HTTPS, for its domain.
    scheme=https
    [ -n "$panel_name" ] || die "the 3x-ui panel uses HTTPS: pass --panel-server-name with the domain of its certificate"
  fi
  panel_url="$scheme://127.0.0.1:$xport"
  [ -n "$base" ] && panel_url="$panel_url/$base"
fi
if [ ! -s "$ETC/xui-token" ]; then
  # A named token: running this again rotates it instead of piling up
  # admin tokens. The token goes straight into the file, never to the
  # terminal or a log.
  tmp=$(mktemp "$ETC/.xui-token.XXXXXX")
  "$xui" setting -getApiToken -tokenName routevpn-agent -tokenScope admin 2>/dev/null | sed -n 's/^apiToken: *//p' > "$tmp"
  if [ ! -s "$tmp" ]; then rm -f "$tmp"; die "3x-ui did not issue an API token"; fi
  chown "$USER_NAME:$USER_NAME" "$tmp" && chmod 0600 "$tmp" && mv -f "$tmp" "$ETC/xui-token"
  say "Created a 3x-ui API token for the Agent ($ETC/xui-token)."
fi

# 5. Configuration.
if [ -n "$ca_file" ]; then
  [ -f "$ca_file" ] || die "no such file: $ca_file"
  grep -q 'BEGIN CERTIFICATE' "$ca_file" || die "$ca_file is not a PEM certificate"
  install -m 0644 -o root -g root "$ca_file" "$ETC/core-ca.pem"
fi
[ -f "$ETC/core-ca.pem" ] || die "pass --ca-file with the Core's root CA certificate"
if [ -n "$panel_ca" ]; then
  [ -f "$panel_ca" ] || die "no such file: $panel_ca"
  grep -q 'BEGIN CERTIFICATE' "$panel_ca" || die "$panel_ca is not a PEM certificate"
  install -m 0644 -o root -g root "$panel_ca" "$ETC/panel-ca.pem"
fi
# The inbound created with --inbound is engine "default", whatever other
# AmneziaWG inbounds 3x-ui has.
conf_engines=$engines
[ -z "$conf_engines" ] && [ -n "$in_port" ] && conf_engines="default=$in_port"
write_conf() {
  say "# RouteVPN Agent configuration (docs/configuration.md)."
  say "CORE_ADDR=$core"
  [ -n "$server_name" ] && say "CORE_SERVER_NAME=$server_name"
  say "CORE_CA_FILE=$ETC/core-ca.pem"
  say "XUI_URL=$panel_url"
  say "XUI_TOKEN_FILE=$ETC/xui-token"
  [ -n "$panel_name" ] && say "XUI_SERVER_NAME=$panel_name"
  [ -f "$ETC/panel-ca.pem" ] && say "XUI_CA_FILE=$ETC/panel-ca.pem"
  [ -n "$conf_engines" ] && say "ENGINES=$conf_engines"
  say "STATE_DIR=$STATE"
}
if [ -f "$ETC/agent.conf" ] && [ "$reconfigure" -eq 0 ]; then
  if [ -n "$core$server_name$engines$panel_name$panel_ca" ]; then
    # The same options as before (the same command run again) are fine;
    # different ones need --reconfigure.
    conf_tmp=$(mktemp "$ETC/.agent.conf.XXXXXX")
    write_conf > "$conf_tmp"
    cmp -s "$conf_tmp" "$ETC/agent.conf" ||
      die "$ETC/agent.conf exists: add --reconfigure to apply --core, --server-name, --engines or the panel options"
    rm -f "$conf_tmp"; conf_tmp=
  fi
else
  [ -n "$core" ] || die "pass --core HOST[:PORT] (the Core's node gateway)"
  conf_tmp=$(mktemp "$ETC/.agent.conf.XXXXXX")
  write_conf > "$conf_tmp"
  chown "root:$USER_NAME" "$conf_tmp" && chmod 0640 "$conf_tmp" && mv -f "$conf_tmp" "$ETC/agent.conf"
  conf_tmp=
  say "Wrote $ETC/agent.conf"
fi

# 6. Optionally make the panel safe and create the inbound.
if [ "$secure" -eq 1 ]; then
  out=$(as_agent "$new" secure-panel --config "$ETC/agent.conf") || die "could not change the 3x-ui settings"
  printf '%s\n' "$out" | grep -v '^Restart 3x-ui'
  if printf '%s\n' "$out" | grep -q '^Changed:'; then
    systemctl restart x-ui
    pport=${panel_url#*://}; pport=${pport%%/*}
    case "$pport" in
      *:*) wait_panel "${pport##*:}" ;;
      *) sleep 10 ;;
    esac
  fi
fi
if [ -n "$inbound" ]; then
  as_agent "$new" create-inbound --config "$ETC/agent.conf" --port "$in_port" --subnet "$in_subnet" ||
    die "could not create the AmneziaWG inbound (see above); nothing was changed in 3x-ui"
fi

# 7. Check before enrolling: the panel must be safe to manage. Then, with
# --open-firewall, the inbound's UDP port in the host firewall.
if ! as_agent "$new" check --config "$ETC/agent.conf"; then
  die "fix the FAIL lines above, then run this script again"
fi
if [ "$open_firewall" -eq 1 ]; then
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow "$in_port/udp" >/dev/null || die "could not open UDP port $in_port in ufw"
    say "Opened UDP port $in_port in ufw."
  elif command -v firewall-cmd >/dev/null 2>&1 && [ "$(firewall-cmd --state 2>/dev/null)" = running ]; then
    firewall-cmd --permanent --add-port="$in_port/udp" >/dev/null 2>&1 || die "could not open UDP port $in_port in firewalld"
    firewall-cmd --reload >/dev/null || die "could not reload firewalld"
    say "Opened UDP port $in_port in firewalld."
  else
    say "No active host firewall (ufw or firewalld) found: nothing to open on this server."
  fi
  say "A cloud firewall or security group in front of this server must allow UDP port $in_port too."
fi

# 8. Enrol (once).
if [ ! -f "$STATE/node.json" ]; then
  if [ -n "$token_file" ]; then
    [ -r "$token_file" ] || die "cannot read $token_file"
    as_agent "$new" enroll --config "$ETC/agent.conf" < "$token_file"
  else
    [ -t 0 ] || die "no terminal to ask for the enrolment token: pass --token-file"
    printf 'Enrolment token (from the Core admin, starts with rvn_enrol_): '
    stty -echo
    IFS= read -r token || true
    stty echo
    printf '\n'
    printf '%s\n' "$token" | as_agent "$new" enroll --config "$ETC/agent.conf"
    token=
  fi
fi

# 9. Everything succeeded: put the binary and the service in place.
mv -f "$new" "$BIN"
say "Installed $("$BIN" version) to $BIN"
install -m 0644 "$work/routevpn-agent.service" "$UNIT"
systemctl daemon-reload
systemctl enable routevpn-agent >/dev/null 2>&1
systemctl restart routevpn-agent
sleep 2
if systemctl is-active --quiet routevpn-agent; then
  say "The RouteVPN Agent is running. Logs: journalctl -u routevpn-agent -f   Status: routevpn-agent status"
else
  journalctl -u routevpn-agent -n 20 --no-pager >&2 || true
  die "the service did not start (see the log above)"
fi
