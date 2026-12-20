#!/bin/sh
# routevpn-awg-helper: host networking for the RouteVPN AmneziaWG engines.
# Installed as /usr/local/libexec/routevpn/routevpn-awg-helper (root:root
# 0755) by `install.sh --engine awg`; called by the systemd units only.
#
#   netbase up      (root; routevpn-netbase.service ExecStart/ExecReload)
#                   render /etc/routevpn-agent/awg/netbase.nft from the
#                   configuration, `nft -c -f` it, then `nft -f` it. The file
#                   replaces the table `inet routevpn_awg` and nothing else.
#   netbase down    (root; operators) delete that table, only while no
#                   engine interface exists.
#   netbase check   (root) the loaded table is the one the configuration
#                   renders and has not been changed since it was loaded.
#   check IFACE     (root; ExecStartPre=+ of routevpn-awg@IFACE) see below.
#   exec IFACE      (engine user; ExecStart) bind the UAPI socket with mode
#                   0660, then become amneziawg-go in the same process.
#   ifup IFACE      (engine user with CAP_NET_ADMIN; ExecStartPost) see below.
#
# Configuration (docs/install.md), parsed strictly and never sourced:
#   /etc/routevpn-agent/awg/netbase.conf  UPLINK4, UPLINK6 (optional),
#                                         ICMP_ECHO=off|on (default off)
#   /etc/routevpn-agent/awg/IFACE.conf    LISTEN_PORT, IPV4_SUBNET,
#                                         IPV6_SUBNET (optional), MTU
#                                         (1280..1420, default 1420)
# Requirement IDs (N*, E*, U*, S*) are those of the Phase 1 contract and
# docs/security.md.
#
# This script never touches another nftables table, never flushes the
# ruleset, never reads or writes /etc/nftables.conf, /etc/sysctl.conf,
# /etc/sysctl.d, /etc/wireguard or /etc/amnezia, and never changes an
# interface whose name does not match ^rvawg[0-9]{1,2}$.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

CONF_DIR=/etc/routevpn-agent/awg
NETBASE_CONF=$CONF_DIR/netbase.conf
NFT_FILE=$CONF_DIR/netbase.nft
RUN_DIR=/run/routevpn-awg
SOCK_DIR=/run/amneziawg
TMPFILES=/usr/lib/tmpfiles.d/routevpn-awg.conf
ENGINE_BIN=/usr/local/libexec/routevpn/amneziawg-go
STATE_DIR=/var/lib/routevpn-agent
PREV=$STATE_DIR/awg-sysctl.prev
TABLE='inet routevpn_awg'
ENGINE_USER=routevpn-awg
UAPI_GROUP=routevpn-uapi

die() { printf 'routevpn-awg-helper: %s\n' "$*" >&2; exit 1; }
note() { printf 'routevpn-awg-helper: %s\n' "$*" >&2; }
need_root() { [ "$(id -u)" -eq 0 ] || die "$1 must run as root"; }

# valid_iface NAME: the engine interface names, ^rvawg[0-9]{1,2}$.
valid_iface() {
  case "$1" in
    rvawg[0-9] | rvawg[0-9][0-9]) ;;
    *) die "invalid engine interface name (must match ^rvawg[0-9]{1,2}\$)" ;;
  esac
}

# root_file FILE: a regular file (not a symlink) owned by root, not
# writable by group or others, at most 4 KiB. Configuration is trusted only
# from such files.
root_file() {
  [ -f "$1" ] && [ ! -L "$1" ] || die "$1 is missing or not a regular file"
  set -- "$1" "$(stat -c '%u %a %s' "$1")"
  # shellcheck disable=SC2086 # split "uid mode size"
  set -- "$1" $2
  [ "$2" -eq 0 ] || die "$1 must be owned by root"
  [ $((0$3 & 022)) -eq 0 ] || die "$1 must not be writable by group or others"
  [ "$4" -le 4096 ] || die "$1 is larger than 4 KiB"
}

# root_dir DIR: a real directory owned by root, not writable by others.
root_dir() {
  [ -d "$1" ] && [ ! -L "$1" ] || die "$1 is missing or not a directory"
  set -- "$1" "$(stat -c '%u %a' "$1")"
  # shellcheck disable=SC2086 # split "uid mode"
  set -- "$1" $2
  [ "$2" -eq 0 ] || die "$1 must be owned by root"
  [ $((0$3 & 022)) -eq 0 ] || die "$1 must not be writable by group or others"
}

# AWK_CONF validates netbase.conf and every engine configuration given as
# arguments (netbase.conf first), then, with mode=list, prints one record
# per line:
#   N UPLINK4 UPLINK6|- on|off
#   E IFACE PORT V4NET/LEN ADDR4/LEN V6NET/LEN|- ADDR6/LEN|- MTU
# and with mode=render the body of the nftables table. Values are checked
# character by character, so the records contain no spaces or quotes.
# Errors name the file, the line number and the key, never a value.
# shellcheck disable=SC2016 # an awk program
AWK_CONF='
function err(m) { printf "%s\n", m > "/dev/stderr"; bad = 1; exit 1 }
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
function str4(x) {
  return int(x / 16777216) "." int(x / 65536) % 256 "." int(x / 256) % 256 "." x % 256
}
function in4(net, len, base, blen) {
  return len >= blen && int(net / 2 ^ (32 - blen)) == int(ip4(base) / 2 ^ (32 - blen))
}
# cidr4 sets N4 and L4 or returns an error.
function cidr4(s,   p, len) {
  p = index(s, "/")
  if (p == 0) return "is not ADDRESS/LENGTH"
  N4 = ip4(substr(s, 1, p - 1)); len = substr(s, p + 1)
  if (N4 < 0) return "is not an IPv4 network"
  if (len !~ /^[1-9][0-9]$/ || len + 0 < 16 || len + 0 > 29) return "must be a /16 to /29"
  L4 = len + 0
  if (N4 % 2 ^ (32 - L4) != 0) return "has host bits set (give the network address)"
  # The Phase 1 fleet range, as the Agent requires (internal/config).
  if (!in4(N4, L4, "10.200.0.0", 16)) return "must lie inside the fleet range 10.200.0.0/16"
  return ""
}
function grp(g) {
  if (g !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return ""
  return substr("000" g, length(g), 4)
}
# hex6 returns the 32 hex digits of an IPv6 address, or "".
function hex6(s,   d, left, right, nl, nr, L, R, G, i, h, out) {
  if (s !~ /^[0-9a-f:]+$/) return ""
  d = index(s, "::")
  out = ""
  if (d) {
    if (index(substr(s, d + 2), "::")) return ""
    left = substr(s, 1, d - 1); right = substr(s, d + 2)
    nl = left == "" ? 0 : split(left, L, ":")
    nr = right == "" ? 0 : split(right, R, ":")
    if (nl + nr > 7) return ""
    for (i = 1; i <= nl; i++) { h = grp(L[i]); if (h == "") return ""; out = out h }
    for (i = 0; i < 8 - nl - nr; i++) out = out "0000"
    for (i = 1; i <= nr; i++) { h = grp(R[i]); if (h == "") return ""; out = out h }
  } else {
    if (split(s, G, ":") != 8) return ""
    for (i = 1; i <= 8; i++) { h = grp(G[i]); if (h == "") return ""; out = out h }
  }
  return out
}
function nib(h, i) { return index("0123456789abcdef", substr(h, i, 1)) - 1 }
function str6(h,   i, g, out) {
  out = ""
  for (i = 0; i < 8; i++) {
    g = substr(h, i * 4 + 1, 4); sub(/^0+/, "", g); if (g == "") g = "0"
    out = out (i ? ":" : "") g
  }
  return out
}
# cidr6 sets H6 and L6 or returns an error.
function cidr6(s,   p, len, full, rem, i) {
  p = index(s, "/")
  if (p == 0) return "is not ADDRESS/LENGTH"
  H6 = hex6(substr(s, 1, p - 1)); len = substr(s, p + 1)
  if (H6 == "") return "is not an IPv6 network"
  if (len !~ /^[1-9][0-9][0-9]?$/ || len + 0 < 64 || len + 0 > 120) return "must be a /64 to /120"
  L6 = len + 0
  if (substr(H6, 1, 2) != "fd") return "must lie inside fd00::/8"
  full = int(L6 / 4); rem = L6 % 4
  for (i = full + 1; i <= 32; i++)
    if (nib(H6, i) != 0 && !(i == full + 1 && rem && nib(H6, i) % 2 ^ (4 - rem) == 0))
      return "has host bits set (give the network address)"
  return ""
}
function over4(n1, l1, n2, l2,   m) {
  m = l1 < l2 ? l1 : l2
  return int(n1 / 2 ^ (32 - m)) == int(n2 / 2 ^ (32 - m))
}
function over6(h1, l1, h2, l2,   m, full, rem) {
  m = l1 < l2 ? l1 : l2; full = int(m / 4); rem = m % 4
  if (substr(h1, 1, full) != substr(h2, 1, full)) return 0
  return rem == 0 || int(nib(h1, full + 1) / 2 ^ (4 - rem)) == int(nib(h2, full + 1) / 2 ^ (4 - rem))
}
function ifname(s) {
  return s ~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ && length(s) <= 15 && s != "lo" && s !~ /^rvawg/
}
FNR == 1 { file = FILENAME; base = file; sub(/.*\//, "", base) }
/^#/ || /^[ \t]*$/ { next }
{
  eq = index($0, "=")
  k = substr($0, 1, eq - 1); v = substr($0, eq + 1)
  if (eq < 2 || k !~ /^[A-Z0-9_]+$/) err(file ":" FNR ": not KEY=value")
  if ((file, k) in val) err(file ":" FNR ": " k " is repeated")
  if (base == "netbase.conf") {
    if (k != "UPLINK4" && k != "UPLINK6" && k != "ICMP_ECHO") err(file ":" FNR ": unknown key " k)
  } else if (k != "LISTEN_PORT" && k != "IPV4_SUBNET" && k != "IPV6_SUBNET" && k != "MTU") {
    err(file ":" FNR ": unknown key " k)
  }
  val[file, k] = v
}
END {
  if (bad) exit 1
  nb = ARGV[1]
  if (!((nb, "UPLINK4") in val)) err(nb ": UPLINK4 is required")
  up4 = val[nb, "UPLINK4"]; up6 = val[nb, "UPLINK6"]; echo = val[nb, "ICMP_ECHO"]
  if (!ifname(up4)) err(nb ": UPLINK4 must be an interface name (not lo or rvawg*)")
  if (up6 != "" && !ifname(up6)) err(nb ": UPLINK6 must be an interface name (not lo or rvawg*)")
  if (echo == "") echo = "off"
  if (echo != "off" && echo != "on") err(nb ": ICMP_ECHO must be off or on")
  n = 0
  for (a = 2; a < ARGC; a++) {
    f = ARGV[a]; ifc = f; sub(/.*\//, "", ifc); sub(/\.conf$/, "", ifc)
    if (ifc !~ /^rvawg[0-9][0-9]?$/) err(f ": not an engine configuration name")
    port = val[f, "LISTEN_PORT"]
    if (port !~ /^[1-9][0-9]?[0-9]?[0-9]?[0-9]?$/ || port + 0 > 65535) err(f ": LISTEN_PORT must be 1 to 65535")
    e = cidr4(val[f, "IPV4_SUBNET"]); if (e != "") err(f ": IPV4_SUBNET " e)
    v6 = val[f, "IPV6_SUBNET"]; h6 = ""; l6 = 0
    if (v6 != "") { e = cidr6(v6); if (e != "") err(f ": IPV6_SUBNET " e); h6 = H6; l6 = L6 }
    mtu = val[f, "MTU"]; if (mtu == "") mtu = 1420
    if (mtu !~ /^[0-9][0-9][0-9][0-9]$/ || mtu + 0 < 1280 || mtu + 0 > 1420) err(f ": MTU must be 1280 to 1420")
    for (j = 1; j <= n; j++) {
      if (P[j] == port) err(f ": LISTEN_PORT is also used by " I[j])
      if (over4(N[j], L[j], N4, L4)) err(f ": IPV4_SUBNET overlaps that of " I[j])
      if (h6 != "" && HX[j] != "" && over6(HX[j], LX[j], h6, l6)) err(f ": IPV6_SUBNET overlaps that of " I[j])
    }
    if (h6 != "" && up6 == "") err(f ": IPV6_SUBNET needs UPLINK6 in " nb)
    n++; I[n] = ifc; P[n] = port; N[n] = N4; L[n] = L4; HX[n] = h6; LX[n] = l6; M[n] = mtu
  }
  if (mode == "list") {
    printf "N %s %s %s\n", up4, up6 == "" ? "-" : up6, echo
    for (j = 1; j <= n; j++)
      printf "E %s %s %s/%d %s/%d %s %s %s\n", I[j], P[j], str4(N[j]), L[j], str4(N[j] + 1), L[j], \
        HX[j] == "" ? "-" : str6(HX[j]) "/" LX[j], \
        HX[j] == "" ? "-" : str6(substr(HX[j], 1, 31) "1") "/" LX[j], M[j]
    exit 0
  }
  # mode == "render": the table body (N1-N4). Every verdict is scoped to
  # an engine interface or a fleet range; other traffic (wg0, Docker, the
  # host itself) passes through these chains untouched.
  el = ""; for (j = 1; j <= n; j++) el = el (j > 1 ? ", " : "") "\"" I[j] "\""
  set_("engines", "ifname", "", el)
  set_("uplinks", "ifname", "", "\"" up4 "\"" (up6 != "" && up6 != up4 ? ", \"" up6 "\"" : ""))
  el = ""; for (j = 1; j <= n; j++) el = el (j > 1 ? ", " : "") str4(N[j]) "/" L[j]
  set_("fleet4", "ipv4_addr", "interval", el)
  el = ""; for (j = 1; j <= n; j++) if (HX[j] != "") el = el (el != "" ? ", " : "") str6(HX[j]) "/" LX[j]
  set_("fleet6", "ipv6_addr", "interval", el)
  # Private (RFC 1918), CGNAT, link-local and the RFC 6890 special-purpose
  # ranges of ADR-0048, with the documentation ranges. 255.255.255.255 is
  # inside 240.0.0.0/4 (interval sets take no overlapping elements).
  set_("blocked4", "ipv4_addr", "interval", \
    "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, " \
    "192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, " \
    "203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4")
  # ULA (fc00::/7), link-local, multicast, and the RFC 6890 list of
  # ADR-0048 with Teredo (2001::/32) and the documentation ranges.
  set_("blocked6", "ipv6_addr", "interval", \
    "::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, " \
    "2001::/32, 2001:db8::/32, 2002::/16, 3fff::/20, fc00::/7, fe80::/10, ff00::/8")
  print "\tchain pre_raw {"
  print "\t\ttype filter hook prerouting priority raw; policy accept;"
  print "\t\tiifname != @engines iifname != \"lo\" ip daddr @fleet4 drop"
  print "\t\tiifname != @engines iifname != \"lo\" ip6 daddr @fleet6 drop"
  print "\t\tiifname @engines ip saddr != @fleet4 drop"
  print "\t\tiifname @engines ip6 saddr != @fleet6 drop"
  print "\t}"
  print ""
  print "\tchain input {"
  print "\t\ttype filter hook input priority filter; policy accept;"
  print "\t\tiifname @engines ct state established,related accept"
  if (echo == "on") {
    print "\t\tiifname @engines icmp type echo-request limit rate 10/second burst 20 packets accept"
    print "\t\tiifname @engines icmpv6 type echo-request limit rate 10/second burst 20 packets accept"
  }
  print "\t\tiifname @engines drop"
  print "\t}"
  print ""
  print "\tchain forward {"
  print "\t\ttype filter hook forward priority filter; policy accept;"
  print "\t\tiifname @engines oifname @engines drop"
  print "\t\tiifname @engines jump from_customer"
  print "\t\toifname @engines ct state established,related accept"
  print "\t\toifname @engines drop"
  print "\t\tip daddr @fleet4 drop"
  print "\t\tip6 daddr @fleet6 drop"
  print "\t\tiifname @uplinks oifname @uplinks drop"
  print "\t}"
  print ""
  print "\tchain from_customer {"
  print "\t\tct state invalid drop"
  print "\t\tip daddr @blocked4 drop"
  print "\t\tip6 daddr @blocked6 drop"
  print "\t\ttcp dport 25 drop"
  print "\t\tmeta nfproto ipv4 oifname \"" up4 "\" accept"
  if (up6 != "") print "\t\tmeta nfproto ipv6 oifname \"" up6 "\" accept"
  print "\t\tdrop"
  print "\t}"
  print ""
  print "\tchain postrouting {"
  print "\t\ttype nat hook postrouting priority srcnat; policy accept;"
  print "\t\tip saddr @fleet4 oifname \"" up4 "\" masquerade"
  if (up6 != "") print "\t\tip6 saddr @fleet6 oifname \"" up6 "\" masquerade"
  print "\t}"
}
function set_(name, type, flags, elements) {
  print "\tset " name " {"
  print "\t\ttype " type
  if (flags != "") print "\t\tflags " flags
  if (elements != "") print "\t\telements = { " elements " }"
  print "\t}"
  print ""
}
'

# conf MODE: runs AWK_CONF over netbase.conf and every engine configuration.
conf() {
  root_dir "$CONF_DIR"
  root_file "$NETBASE_CONF"
  set -- "$1" "$NETBASE_CONF"
  for f in "$CONF_DIR"/rvawg*.conf; do
    [ -e "$f" ] || continue
    root_file "$f"
    set -- "$@" "$f"
  done
  mode=$1; shift
  awk -v mode="$mode" "$AWK_CONF" "$@" || die "invalid configuration (see above)"
}

# render FILE: the complete nftables file. The table's comment carries the
# sha256 of the body, so `netbase check` can tell which configuration the
# loaded table came from.
render() {
  body=$(conf render)
  digest=$(printf '%s\n' "$body" | sha256sum | cut -c1-64)
  {
    printf '# Generated by routevpn-awg-helper from %s/*.conf: do not edit.\n' "$CONF_DIR"
    printf '# Load it with: systemctl reload routevpn-netbase\n'
    printf '# Replaces the table %s only; no other table is touched.\n' "$TABLE"
    printf 'table %s\n' "$TABLE"
    printf 'delete table %s\n' "$TABLE"
    printf 'table %s {\n' "$TABLE"
    printf '\tcomment "routevpn-netbase sha256=%s"\n\n' "$digest"
    printf '%s\n' "$body"
    printf '}\n'
  } > "$1"
}

run_dir() {
  [ ! -L "$RUN_DIR" ] || die "$RUN_DIR is a symlink"
  install -d -m 0755 -o root -g root "$RUN_DIR"
}

netbase_up() {
  need_root "netbase up"
  run_dir
  tmp=$(mktemp "$RUN_DIR/.netbase.nft.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  render "$tmp"
  nft -c -f "$tmp" || die "the rendered table does not pass nft -c (nothing was loaded)"
  # The file in /etc is written only when it changes (early in boot /etc
  # may still be read-only, and then it has not changed).
  if ! cmp -s "$tmp" "$NFT_FILE"; then
    install -m 0644 -o root -g root "$tmp" "$NFT_FILE.new"
    mv -f "$NFT_FILE.new" "$NFT_FILE"
  fi
  # Exactly the checked file is loaded: one transaction (N1).
  nft -f "$tmp" || die "nft -f failed (the previous table, if any, is unchanged)"
  # What was loaded, to detect a later change of the table (netbase check).
  listing=$(nft list table inet routevpn_awg) || die "the table did not load"
  printf '%s\n' "$listing" | sha256sum | cut -c1-64 > "$RUN_DIR/netbase.sha256"
  rm -f "$tmp"
  trap - EXIT
  note "loaded table $TABLE"
}

netbase_check() {
  need_root "netbase check"
  listing=$(nft list table inet routevpn_awg 2>/dev/null) || die "the nftables table $TABLE is not loaded (systemctl start routevpn-netbase)"
  body=$(conf render)
  digest=$(printf '%s\n' "$body" | sha256sum | cut -c1-64)
  printf '%s\n' "$listing" | grep -qF "comment \"routevpn-netbase sha256=$digest\"" ||
    die "the loaded table $TABLE does not match the configuration (systemctl reload routevpn-netbase)"
  [ -f "$RUN_DIR/netbase.sha256" ] || die "no record of the loaded table (systemctl reload routevpn-netbase)"
  [ "$(printf '%s\n' "$listing" | sha256sum | cut -c1-64)" = "$(cat "$RUN_DIR/netbase.sha256")" ] ||
    die "the table $TABLE was changed after it was loaded (systemctl reload routevpn-netbase)"
}

netbase_down() {
  need_root "netbase down"
  for d in /sys/class/net/rvawg*; do
    if [ -e "$d" ]; then die "engine interface ${d##*/} exists: stop routevpn-awg@${d##*/} first (N6)"; fi
  done
  if nft list table inet routevpn_awg >/dev/null 2>&1; then
    nft delete table inet routevpn_awg
    note "deleted table $TABLE"
  fi
  rm -f "$RUN_DIR/netbase.sha256"
}

# record KEY VALUE remembers the value a sysctl had before this helper first
# changed it, for install.sh --uninstall (S6). Only the first value of a
# key is kept. Keys are paths under /proc/sys.
PREV_LINE='^(net/ipv4/ip_forward=[01]|net/ipv6/conf/all/forwarding=[01]|net/ipv6/conf/[A-Za-z0-9_.-]+/accept_ra=[0-2])$'
record() {
  [ -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] || die "missing $STATE_DIR"
  old=''
  if [ -f "$PREV" ] && [ ! -L "$PREV" ] && [ "$(stat -c %u "$PREV")" -eq 0 ]; then
    old=$(grep -E "$PREV_LINE" "$PREV" || true)
  fi
  if printf '%s\n' "$old" | awk -F= -v k="$1" '$1 == k { f = 1 } END { exit !f }'; then
    return 0
  fi
  printf '%s=%s\n' "$1" "$2" | grep -qE "$PREV_LINE" || die "unexpected value of $1"
  t=$(mktemp "$STATE_DIR/.awg-sysctl.prev.XXXXXX")
  { [ -z "$old" ] || printf '%s\n' "$old"; printf '%s=%s\n' "$1" "$2"; } > "$t"
  chmod 0644 "$t"
  mv -f "$t" "$PREV"
}

# raise KEY VALUE sets /proc/sys/KEY to VALUE unless it already is.
raise() {
  p=/proc/sys/$1
  [ -f "$p" ] || die "missing $p"
  cur=$(cat "$p")
  [ "$cur" = "$2" ] && return 0
  record "$1" "$cur"
  printf '%s\n' "$2" > "$p" || die "cannot set $1"
  note "set $1=$2 (was $cur)"
}

# check IFACE runs as root before the engine starts (ExecStartPre=+).
check() {
  need_root "check"
  iface=$1
  rec=$(conf list)
  line=$(printf '%s\n' "$rec" | awk -v i="$iface" '$1 == "E" && $2 == i')
  [ -n "$line" ] || die "no configuration $CONF_DIR/$iface.conf"
  # shellcheck disable=SC2046,SC2086 # the records are space-separated and checked
  set -- $(printf '%s\n' "$rec" | awk '$1 == "N"') $line
  up6=$3 addr4=$9 addr6=${11} mtu=${12} has6=${10}
  [ "$up6" != - ] || up6=''

  # The engine user must not be in the socket group (U1).
  if id -nG "$ENGINE_USER" | tr ' ' '\n' | grep -qx "$UAPI_GROUP"; then
    die "$ENGINE_USER must not be a member of $UAPI_GROUP"
  fi
  # The socket directory, from tmpfiles (E9): a real directory, the engine
  # user's, group routevpn-uapi, mode 2750 and nothing else.
  [ ! -L "$SOCK_DIR" ] || die "$SOCK_DIR is a symlink"
  root_file "$TMPFILES"
  systemd-tmpfiles --create "$TMPFILES" || die "systemd-tmpfiles failed for $TMPFILES"
  [ -d "$SOCK_DIR" ] && [ ! -L "$SOCK_DIR" ] || die "$SOCK_DIR is not a directory"
  [ "$(stat -c '%U:%G %a' "$SOCK_DIR")" = "$ENGINE_USER:$UAPI_GROUP 2750" ] ||
    die "$SOCK_DIR must be $ENGINE_USER:$UAPI_GROUP mode 2750"

  # The engine opens /dev/net/tun as its own user (udev makes it 0666).
  [ -c /dev/net/tun ] || die "/dev/net/tun is missing (modprobe tun; /etc/modules-load.d/routevpn-awg.conf)"
  [ $((0$(stat -c %a /dev/net/tun) & 06)) -eq 6 ] || die "/dev/net/tun must be readable and writable by all users (mode 0666)"

  # An existing interface of this name must be a TUN (left by a previous
  # engine process); anything else is refused, never removed.
  if [ -e "/sys/class/net/$iface" ] && [ ! -e "/sys/class/net/$iface/tun_flags" ]; then
    die "interface $iface exists and is not a TUN device: not starting the engine"
  fi

  # The nftables table must be loaded and current (N6).
  netbase_check

  # Forwarding last, after the table (N7). IPv6 only with an IPv6 subnet:
  # accept_ra=2 on UPLINK6 first, so the uplink keeps its router
  # advertisements once forwarding is on (an accept_ra of 0 is the
  # operator's choice and is kept).
  if [ "$has6" != - ]; then
    ra=net/ipv6/conf/$up6/accept_ra
    [ -f "/proc/sys/$ra" ] || die "UPLINK6 $up6 does not exist"
    [ "$(cat "/proc/sys/$ra")" = 0 ] || raise "$ra" 2
    raise net/ipv6/conf/all/forwarding 1
  fi
  raise net/ipv4/ip_forward 1
  [ -d "/sys/class/net/$2" ] || note "UPLINK4 $2 does not exist: customers have no Internet access"

  # What ifup needs, where the engine user can read it but not change it.
  run_dir
  t=$(mktemp "$RUN_DIR/.$iface.XXXXXX")
  {
    printf 'ADDR4=%s\n' "$addr4"
    [ "$addr6" = - ] || printf 'ADDR6=%s\n' "$addr6"
    printf 'MTU=%s\n' "$mtu"
  } > "$t"
  chmod 0644 "$t"
  mv -f "$t" "$RUN_DIR/$iface.conf"
}

# PERL_LAUNCH SOCKET BINARY IFACE binds and listens on the UAPI socket with
# mode 0660 (umask 0117; the group comes from the setgid directory), puts
# it on file descriptor 3 and replaces itself with `amneziawg-go -f IFACE`,
# which takes it from WG_UAPI_FD=3 (main.go) instead of creating its own.
# Why: the engine creates its socket under umask 077 and then watches it
# with inotify IN_ATTRIB (ipc/uapi_linux.go); any later chmod, chown or ACL
# change of the socket makes it shut down. Because listen() happens in this
# process and exec keeps the PID and the user, SO_PEERCRED on the Agent's
# connections still names the engine's PID and the engine user (U4).
# perl-base is Essential on Debian. A live socket is never replaced.
# shellcheck disable=SC2016 # a perl program
PERL_LAUNCH='
use strict; use warnings;
use Socket qw(PF_UNIX SOCK_STREAM SOMAXCONN pack_sockaddr_un);
use POSIX ();
my ($path, $bin, $iface) = @ARGV;
if (-e $path || -l $path) {
  die "$path exists and is not a socket\n" if -l $path || !-S $path;
  socket(my $t, PF_UNIX, SOCK_STREAM, 0) or die "socket: $!\n";
  die "$path is in use by a running engine\n" if connect($t, pack_sockaddr_un($path));
  close $t;
  unlink $path or die "cannot remove the stale $path: $!\n";
}
$^F = 3;
socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die "socket: $!\n";
my $old = umask 0117;
bind($s, pack_sockaddr_un($path)) or die "bind $path: $!\n";
umask $old;
listen($s, SOMAXCONN) or die "listen: $!\n";
my @st = lstat $path or die "lstat $path: $!\n";
die "$path has mode " . sprintf("%o", $st[2] & 07777) . ", not 0660\n" unless ($st[2] & 07777) == 0660;
if (fileno($s) != 3) { defined POSIX::dup2(fileno($s), 3) or die "dup2: $!\n" }
$ENV{WG_UAPI_FD} = 3;
$ENV{WG_PROCESS_FOREGROUND} = 1;
exec { $bin } $bin, "-f", $iface or die "exec $bin: $!\n";
'

# engine_exec IFACE runs as the engine user (ExecStart).
engine_exec() {
  [ "$(id -u)" -ne 0 ] || die "exec must not run as root"
  [ -x "$ENGINE_BIN" ] || die "missing $ENGINE_BIN"
  exec perl -e "$PERL_LAUNCH" "$SOCK_DIR/$1.sock" "$ENGINE_BIN" "$1"
}

# ifup IFACE runs as the engine user with CAP_NET_ADMIN (ExecStartPost, E10).
ifup() {
  iface=$1
  f=$RUN_DIR/$iface.conf
  root_file "$f"
  vals=$(awk '
    /^ADDR4=[0-9.]+\/[0-9]+$/ && !a4++ { print "a4 " substr($0, 7); next }
    /^ADDR6=[0-9a-f:]+\/[0-9]+$/ && !a6++ { print "a6 " substr($0, 7); next }
    /^MTU=[0-9]+$/ && !m++ { print "m " substr($0, 5); next }
    { bad = 1 }
    END { exit bad || !a4 || !m }' "$f") || die "$f is malformed"
  addr4=$(printf '%s\n' "$vals" | awk '$1 == "a4" { print $2 }')
  addr6=$(printf '%s\n' "$vals" | awk '$1 == "a6" { print $2 }')
  mtu=$(printf '%s\n' "$vals" | awk '$1 == "m" { print $2 }')
  sock=$SOCK_DIR/$iface.sock

  i=0
  until [ -d "/sys/class/net/$iface" ] && [ -S "$sock" ]; do
    [ "$i" -lt 100 ] || die "the engine did not create $iface and $sock within 10 s"
    sleep 0.1
    i=$((i + 1))
  done
  ip -4 address replace "$addr4" dev "$iface"
  [ -z "$addr6" ] || ip -6 address replace "$addr6" dev "$iface" nodad
  ip link set dev "$iface" mtu "$mtu" up
  # The socket was bound 0660 by `exec`; only the routevpn-uapi group,
  # inherited from the setgid directory, may connect (U2). Checked with
  # stat only: changing it would stop the engine (see PERL_LAUNCH).
  [ -S "$sock" ] && [ ! -L "$sock" ] || die "$sock is not a socket"
  [ "$(stat -c '%U:%G %a' "$sock")" = "$ENGINE_USER:$UAPI_GROUP 660" ] ||
    die "$sock must be $ENGINE_USER:$UAPI_GROUP mode 0660"
}

case "${1:-} ${2:-}" in
  'netbase up') netbase_up ;;
  'netbase down') netbase_down ;;
  'netbase check') netbase_check; note "table $TABLE is loaded and current" ;;
  'check '?*) valid_iface "$2"; check "$2" ;;
  'exec '?*) valid_iface "$2"; engine_exec "$2" ;;
  'ifup '?*) valid_iface "$2"; ifup "$2" ;;
  *) die "usage: routevpn-awg-helper netbase up|down|check | check IFACE | exec IFACE | ifup IFACE" ;;
esac
