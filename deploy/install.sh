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
#                         /etc/routevpn-agent and /var/lib/routevpn-agent)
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

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

core='' ca_file='' server_name='' token_file='' engines='' panel_url='' panel_name='' panel_ca='' reconfigure=0 uninstall=0 secure=0
install_xui=0 inbound='' open_firewall=0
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
    --token|--token=*) die "the enrolment token is never taken on the command line; use --token-file or answer the prompt" ;;
    -h|--help) sed -n '2,/^set -eu$/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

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
work='' new="$BIN.new" staging='' conf_tmp='' cred_tmp=''
cleanup() {
  stty echo 2>/dev/null || true
  [ -n "$work" ] && rm -rf "$work"
  [ -n "$staging" ] && rm -rf "$staging"
  [ -n "$conf_tmp" ] && rm -f "$conf_tmp"
  [ -n "$cred_tmp" ] && rm -f "$cred_tmp"
  rm -f "$new"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$uninstall" -eq 1 ]; then
  systemctl disable --now routevpn-agent 2>/dev/null || true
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

# 2. User and directories.
if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$USER_NAME"
fi
install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE"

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
