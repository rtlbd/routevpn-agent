#!/bin/sh
# Installs (or upgrades) the RouteVPN Agent on a node that runs 3x-ui v3.10.0.
#
#   sudo ./install.sh --core core.example.com:9443 --ca-file core-ca.pem
#
# Run it from the directory of a release (it holds routevpn-agent-linux-amd64,
# routevpn-agent-linux-arm64, routevpn-agent.service and SHA256SUMS). It:
#   1. checks the binary against SHA256SUMS and installs it to /usr/local/bin;
#   2. creates the routevpn-agent system user and its directories;
#   3. finds the local 3x-ui panel and creates an API token for the Agent
#      (stored in /etc/routevpn-agent/xui-token, readable by the Agent only);
#   4. writes /etc/routevpn-agent/agent.conf;
#   5. runs `routevpn-agent check` and stops if the panel is not safe;
#   6. enrols the node with an enrolment token from the Core's admin API
#      (asked for, or read from --token-file; never taken on the command line);
#   7. installs and starts the systemd service.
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

core='' ca_file='' server_name='' token_file='' engines='' panel_url='' reconfigure=0 uninstall=0 secure=0
while [ $# -gt 0 ]; do
  case "$1" in
    --core) core=${2:?}; shift 2 ;;
    --ca-file) ca_file=${2:?}; shift 2 ;;
    --server-name) server_name=${2:?}; shift 2 ;;
    --token-file) token_file=${2:?}; shift 2 ;;
    --engines) engines=${2:?}; shift 2 ;;
    --panel-url) panel_url=${2:?}; shift 2 ;;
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

if [ "$uninstall" -eq 1 ]; then
  systemctl disable --now routevpn-agent 2>/dev/null || true
  rm -f "$UNIT" "$BIN"
  systemctl daemon-reload
  say "Removed the service and the binary. $ETC and $STATE are kept (delete them to forget this node)."
  exit 0
fi

# 1. The binary.
here=$(cd "$(dirname "$0")" && pwd)
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m) (amd64 and arm64 are)" ;;
esac
src="$here/routevpn-agent-linux-$arch"
[ -f "$src" ] || die "missing $src: run this script from the release directory"
[ -f "$here/routevpn-agent.service" ] || die "missing $here/routevpn-agent.service"
if [ -f "$here/SHA256SUMS" ]; then
  (cd "$here" && grep -E " (routevpn-agent-linux-$arch|routevpn-agent.service)\$" SHA256SUMS | sha256sum -c --quiet -) ||
    die "checksum mismatch: download the release again"
else
  die "missing $here/SHA256SUMS"
fi
install -m 0755 "$src" "$BIN.new" && mv -f "$BIN.new" "$BIN"
say "Installed $("$BIN" version) to $BIN"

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
[ -n "$xui" ] || die "3x-ui not found (expected /usr/local/x-ui/x-ui); install 3x-ui v3.10.0 first"
xui_version=$("$xui" -v 2>/dev/null)
[ "$xui_version" = 3.10.0 ] || die "3x-ui $xui_version is not supported: the Agent manages 3x-ui v3.10.0 only"
show=$("$xui" setting -show 2>/dev/null) || die "cannot read the 3x-ui settings ($xui setting -show)"
if printf '%s\n' "$show" | grep -q '^hasDefaultCredential: true'; then
  say "WARNING: 3x-ui still has its default admin credentials; change them (x-ui setting -username ... -password ...)."
fi
if [ -z "$panel_url" ]; then
  port=$(printf '%s\n' "$show" | sed -n 's/^port: *//p')
  base=$(printf '%s\n' "$show" | sed -n 's/^webBasePath: *//p' | sed 's#^/*##; s#/*$##')
  case "$port" in ''|*[!0-9]*) die "cannot detect the panel port; pass --panel-url http://127.0.0.1:PORT/PATH" ;; esac
  panel_url="http://127.0.0.1:$port"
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
    [ -n "$engines" ] && say "ENGINES=$engines"
    say "STATE_DIR=$STATE"
  } > "$tmp"
  chown "root:$USER_NAME" "$tmp" && chmod 0640 "$tmp" && mv -f "$tmp" "$ETC/agent.conf"
  say "Wrote $ETC/agent.conf"
fi

# 5. Optionally make the panel safe, then check before enrolling: the panel
# must be safe to manage.
if [ "$secure" -eq 1 ]; then
  out=$(as_agent "$BIN" secure-panel --config "$ETC/agent.conf") || die "could not change the 3x-ui settings"
  printf '%s\n' "$out" | grep -v '^Restart 3x-ui'
  if printf '%s\n' "$out" | grep -q '^Changed:'; then
    systemctl restart x-ui
    i=0
    until as_agent "$BIN" check --config "$ETC/agent.conf" >/dev/null 2>&1 || [ "$i" -ge 30 ]; do
      sleep 1; i=$((i + 1))
    done
  fi
fi
if ! as_agent "$BIN" check --config "$ETC/agent.conf"; then
  die "fix the FAIL lines above, then run this script again"
fi

# 6. Enrol (once).
if [ ! -f "$STATE/node.json" ]; then
  if [ -n "$token_file" ]; then
    [ -r "$token_file" ] || die "cannot read $token_file"
    as_agent "$BIN" enroll --config "$ETC/agent.conf" < "$token_file"
  else
    [ -t 0 ] || die "no terminal to ask for the enrolment token: pass --token-file"
    printf 'Enrolment token (from the Core admin, starts with rvn_enrol_): '
    trap 'stty echo 2>/dev/null' EXIT INT TERM
    stty -echo
    IFS= read -r token || true
    stty echo
    printf '\n'
    printf '%s\n' "$token" | as_agent "$BIN" enroll --config "$ETC/agent.conf"
    token=
  fi
fi

# 7. The service.
install -m 0644 "$here/routevpn-agent.service" "$UNIT"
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
