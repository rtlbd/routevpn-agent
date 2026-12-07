#!/bin/sh
# Installs (or upgrades) the RouteVPN Agent on a node that runs 3x-ui v3.12.0.
#
#   sudo ./install.sh --core core.example.com:9443 --ca-file core-ca.pem
#
# Run it from the directory of a release (it holds routevpn-agent-linux-amd64,
# routevpn-agent-linux-arm64, routevpn-agent.service and SHA256SUMS; check
# SHA256SUMS first: docs/install.md). It:
#   1. copies the binary and the unit somewhere only root can write and
#      checks the copies against SHA256SUMS;
#   2. creates the routevpn-agent system user and its directories;
#   3. finds the local 3x-ui panel and creates an API token for the Agent
#      (stored in /etc/routevpn-agent/xui-token, readable by the Agent only);
#   4. writes /etc/routevpn-agent/agent.conf;
#   5. runs `routevpn-agent check` and stops if the panel is not safe;
#   6. enrols the node with an enrolment token from the Core's admin API
#      (asked for, or read from --token-file; never taken on the command line);
#   7. installs the binary and the systemd service and starts it. Nothing
#      is replaced before every earlier step succeeded.
# Running it again upgrades the binary and keeps the configuration, the
# panel token and the node's identity.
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
#   --reconfigure         rewrite agent.conf even if it exists
#   --uninstall           stop and remove the service and the binary (keeps
#                         /etc/routevpn-agent and /var/lib/routevpn-agent)
set -eu

BIN=/usr/local/bin/routevpn-agent
ETC=/etc/routevpn-agent
STATE=/var/lib/routevpn-agent
UNIT=/etc/systemd/system/routevpn-agent.service
USER_NAME=routevpn-agent

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

core='' ca_file='' server_name='' token_file='' engines='' panel_url='' panel_name='' panel_ca='' reconfigure=0 uninstall=0 secure=0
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
    --uninstall) uninstall=1; shift ;;
    --token|--token=*) die "the enrolment token is never taken on the command line; use --token-file or answer the prompt" ;;
    -h|--help) sed -n '2,/^set -eu$/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 ...)"
[ "$(uname -s)" = Linux ] || die "the Agent runs on Linux only"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
as_agent() { runuser -u "$USER_NAME" -- "$@"; }

# Cleanup on every exit: the terminal echo, the work directory, and a new
# binary that was never put in place.
work='' new="$BIN.new"
cleanup() {
  stty echo 2>/dev/null || true
  [ -n "$work" ] && rm -rf "$work"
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

# 3. The 3x-ui panel and its API token.
xui=
for c in /usr/local/x-ui/x-ui "$(command -v x-ui 2>/dev/null || true)"; do
  if [ -n "$c" ] && [ -x "$c" ] && "$c" -v 2>/dev/null | grep -q '^[0-9]'; then xui=$c; break; fi
done
[ -n "$xui" ] || die "3x-ui not found (expected /usr/local/x-ui/x-ui); install 3x-ui v3.12.0 first"
xui_version=$("$xui" -v 2>/dev/null)
[ "$xui_version" = 3.12.0 ] || die "3x-ui $xui_version is not supported: the Agent manages 3x-ui v3.12.0 only"
show=$("$xui" setting -show 2>/dev/null) || die "cannot read the 3x-ui settings ($xui setting -show)"
if printf '%s\n' "$show" | grep -q '^hasDefaultCredential: true'; then
  die "3x-ui still has its default admin login (admin/admin); change it first: x-ui setting -username NAME -password PASSWORD"
fi
if [ -z "$panel_url" ]; then
  port=$(printf '%s\n' "$show" | sed -n 's/^port: *//p')
  base=$(printf '%s\n' "$show" | sed -n 's/^webBasePath: *//p' | sed 's#^/*##; s#/*$##')
  case "$port" in ''|*[!0-9]*) die "cannot detect the panel port; pass --panel-url http://127.0.0.1:PORT/PATH" ;; esac
  scheme=http
  if ! printf '%s\n' "$show" | grep -q 'not secure with SSL'; then
    # The panel has a certificate: HTTPS, for its domain.
    scheme=https
    [ -n "$panel_name" ] || die "the 3x-ui panel uses HTTPS: pass --panel-server-name with the domain of its certificate"
  fi
  panel_url="$scheme://127.0.0.1:$port"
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

# 4. Configuration.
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
if [ -f "$ETC/agent.conf" ] && [ "$reconfigure" -eq 0 ] &&
  [ -n "$core$server_name$engines$panel_name$panel_ca" ]; then
  die "$ETC/agent.conf exists: add --reconfigure to apply --core, --server-name, --engines or the panel options"
fi
if [ ! -f "$ETC/agent.conf" ] || [ "$reconfigure" -eq 1 ]; then
  [ -n "$core" ] || die "pass --core HOST[:PORT] (the Core's node gateway)"
  tmp=$(mktemp "$ETC/.agent.conf.XXXXXX")
  {
    say "# RouteVPN Agent configuration (docs/configuration.md)."
    say "CORE_ADDR=$core"
    [ -n "$server_name" ] && say "CORE_SERVER_NAME=$server_name"
    say "CORE_CA_FILE=$ETC/core-ca.pem"
    say "XUI_URL=$panel_url"
    say "XUI_TOKEN_FILE=$ETC/xui-token"
    [ -n "$panel_name" ] && say "XUI_SERVER_NAME=$panel_name"
    [ -f "$ETC/panel-ca.pem" ] && say "XUI_CA_FILE=$ETC/panel-ca.pem"
    [ -n "$engines" ] && say "ENGINES=$engines"
    say "STATE_DIR=$STATE"
  } > "$tmp"
  chown "root:$USER_NAME" "$tmp" && chmod 0640 "$tmp" && mv -f "$tmp" "$ETC/agent.conf"
  say "Wrote $ETC/agent.conf"
fi

# 5. Optionally make the panel safe, then check before enrolling: the panel
# must be safe to manage.
if [ "$secure" -eq 1 ]; then
  out=$(as_agent "$new" secure-panel --config "$ETC/agent.conf") || die "could not change the 3x-ui settings"
  printf '%s\n' "$out" | grep -v '^Restart 3x-ui'
  if printf '%s\n' "$out" | grep -q '^Changed:'; then
    systemctl restart x-ui
    i=0
    until as_agent "$new" check --config "$ETC/agent.conf" >/dev/null 2>&1 || [ "$i" -ge 30 ]; do
      sleep 1; i=$((i + 1))
    done
  fi
fi
if ! as_agent "$new" check --config "$ETC/agent.conf"; then
  die "fix the FAIL lines above, then run this script again"
fi

# 6. Enrol (once).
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

# 7. Everything succeeded: put the binary and the service in place.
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
