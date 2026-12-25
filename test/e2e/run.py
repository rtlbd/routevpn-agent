#!/usr/bin/env python3
"""End-to-end test: the real Agent with the real RouteVPN Core and a real
3x-ui v3.12.0 node, and real AmneziaWG clients: a second 3x-ui, and the
official Linux client (amneziawg-go with awg-quick) run on the configuration
the Core issues, as issued.

    test/e2e/run.sh          (sets up the environment and runs this)

Topology (Docker):
  rv-e2e-node    3x-ui (the VPN node), panel on loopback; networks: the
                 tunnel network (10.250.0.10) and the Core's agents network
  rv-e2e-agent   routevpn-agent in the node's network namespace (as on a
                 real node), talking to the panel on 127.0.0.1
  rv-e2e-client  3x-ui with an AmneziaWG outbound: the customer's device
  rv-e2e-awg     the official AmneziaWG client (10.250.0.40): a second device
  rv-e2e-sink    an HTTP server (10.250.0.30) reached through the tunnel; also
                 on rv-e2e-far, a network only the node reaches besides it

Steps: enrol the node with a token from the Core's admin API; a verified
customer with a subscription connects a device; the Agent creates the peer
in 3x-ui; the client handshakes and moves data through the tunnel; the Core
records the session and the usage; the official client brings the Core's
configuration up with awg-quick and moves data through the tunnel; drift (a client deleted by hand) and a
3x-ui restart are repaired by reconciliation; peer commands that arrive
together reach 3x-ui as one change; revoking a connection removes the peer.
Engine settings (the Core's ADR-0035): the Core takes the node's server key
over (adopted, or generated and pushed when settings exist); an
administrator changes the settings, the Agent applies them, the old
configuration stops working, the customer is e-mailed, and the configuration
the Core issues again (with the device key it keeps, ADR-0034) works through
the official client. Nothing here is mocked.

E2E_ENGINE=awg (Phase 1, main_awg): the node runs the direct AmneziaWG
engine instead: the pinned amneziawg-go as routevpn-awg under the deploy/
helper and its nftables baseline (test/awg/engine-image.sh, rv-supervise
standing in for systemd), and the Agent (ENGINE_BACKEND=awg) in the node's
network namespace as routevpn-agent, a member of routevpn-uapi. Enrolment,
the engine in sync with the Core's key and settings, the official client on
the configuration as issued (handshake and 2 MiB), a second device added and
revoked without disturbing the first device's session (no session reset, as
3x-ui has), drift, an engine restart (the Agent restores the peers), an
Agent restart that leaves the engine alone, revocation, a settings change,
and the logs. It passes only with the engine built into the Agent
(internal/engine/awg wired in cmd/routevpn-agent/awg.go).

E2E_ENGINE=awg2 (ADR-0048 Phase 2) is two_nodes.py: two awg nodes against one
Core on the revision sync path. It imports this module for the helpers
below and runs nothing of main() or main_awg().
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

API = os.environ["E2E_API"]            # the Core API through Nginx, e.g. http://127.0.0.1:18080
MAILPIT = os.environ["E2E_MAILPIT"]    # e.g. http://127.0.0.1:18025
PROJECT = os.environ["COMPOSE_PROJECT_NAME"]
CORE_DIR = os.environ["CORE_DIR"]
AGENT_IMAGE = os.environ["AGENT_IMAGE"]  # the Agent's release image (Dockerfile)
ENGINE = os.environ.get("E2E_ENGINE", "xui")
XUI_IMAGE = os.environ.get("XUI_IMAGE", "")  # E2E_ENGINE=xui
ENGINE_IMAGE = os.environ.get("ENGINE_IMAGE", "")  # E2E_ENGINE=awg, awg2: test/awg/engine-image.sh
AGENT_BIN = os.environ.get("AGENT_BIN", "")  # E2E_ENGINE=awg, awg2: this checkout's Agent binary
AWG_IMAGE = os.environ["AWG_IMAGE"]    # the official AmneziaWG client (test/awg/image.sh)
WORK = os.environ["E2E_WORK"]
CURL = "curlimages/curl:8.17.0"
# Container names and the tunnel network's /24 can be changed so that two
# runs on one Docker host (one from each repository's CI) do not collide.
PREFIX = os.environ.get("E2E_PREFIX", "rv-e2e")
NET_BASE = os.environ.get("E2E_NET", "10.250.0")  # the first three octets
if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", PREFIX) or not re.fullmatch(r"10\.\d{1,3}\.\d{1,3}", NET_BASE):
    raise SystemExit("e2e: E2E_PREFIX must be a short lowercase name and E2E_NET like 10.250.0")
NET = f"{PREFIX}-tun"
NODE, AGENT, CLIENT, SINK = f"{PREFIX}-node", f"{PREFIX}-agent", f"{PREFIX}-client", f"{PREFIX}-sink"
OFFICIAL, FAR = f"{PREFIX}-awg", f"{PREFIX}-far"
if (ENGINE not in ("xui", "awg", "awg2") or (ENGINE == "xui" and not XUI_IMAGE)
        or (ENGINE in ("awg", "awg2") and not (ENGINE_IMAGE and AGENT_BIN))):
    raise SystemExit("e2e: E2E_ENGINE must be xui (with XUI_IMAGE), awg or awg2 (with ENGINE_IMAGE and AGENT_BIN)")
NODE_IP, CLIENT_IP, SINK_IP, OFFICIAL_IP = f"{NET_BASE}.10", f"{NET_BASE}.20", f"{NET_BASE}.30", f"{NET_BASE}.40"
V4, V6 = "10.70.0.0/24", "fd70::/120"
PANEL = "http://127.0.0.1:2053/rve2e"
AGENT_UID = 64917  # the Agent's user in the test: unused on the host
# The Agent's configuration and state directories: that user's alone (0700).
AGENT_DIRS = (os.path.join(WORK, "agent"), os.path.join(WORK, "agent-state"))

results = []


def step(name):
    print(f"\n== {name}", flush=True)


def check(cond, what):
    results.append((what, bool(cond)))
    print(f"  {'ok  ' if cond else 'FAIL'} {what}", flush=True)
    if not cond:
        raise SystemExit(f"e2e: failed: {what}")


def sh(*args, input=None, check_rc=True, cwd=None):
    r = subprocess.run(args, input=input, capture_output=True, text=True, cwd=cwd)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])}...: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout


def as_root(*cmd):
    """Runs cmd as root in a container that has the work directory at the
    same path as here, so cmd names files as the test does.

    The test's caller need not be root on the host (a CI runner's user is
    not), and the Agent's directories are its uid's alone (AGENT_DIRS):
    handing them over, changing them afterwards and removing them take
    root. A container's root can do that on a bind mount, for any caller
    who may use Docker. The curl image is at hand and has the tools
    (busybox); the container needs no network.
    """
    sh("docker", "run", "--rm", "-u", "0", "--network", "none", "-v", f"{WORK}:{WORK}", "--entrypoint", cmd[0], CURL, *cmd[1:])


def wait(what, fn, timeout=90, every=1.0):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 - retried until the timeout
            last = e
        time.sleep(every)
    raise SystemExit(f"e2e: timed out waiting for {what} (last: {last})")


def wait_or_none(fn, timeout, every=1.0):
    """wait() that gives up quietly: fn's value, or None at the timeout."""
    end = time.time() + timeout
    while True:
        try:
            v = fn()
            if v:
                return v
        except Exception:  # noqa: BLE001 - retried until the timeout
            pass
        if time.time() >= end:
            return None
        time.sleep(every)


def check_revoked(probe, what, stop_within=10, still_after=20):
    """Checks that a revoked peer's tunnel stops passing traffic.

    3x-ui's API answers (and lists the client as gone) slightly before the
    running AmneziaWG interface drops the peer, so one probe right after the
    panel change can still get through. The tunnel must stop within
    stop_within seconds and still be closed still_after seconds after the
    revocation, past the session reset that every client change causes.
    """
    start = time.time()
    stopped = None
    while time.time() - start < stop_within:
        sent = time.time() - start
        if not probe(3).startswith("200 "):
            stopped = sent
            break
        time.sleep(1)
    if stopped is None:
        check(False, f"{what} (still passing after {stop_within} s)")
    time.sleep(max(0, still_after - (time.time() - start)))
    check(not probe(5).startswith("200 "), f"{what} (stopped after {stopped:.1f} s, still closed after {still_after} s)")


# --- Core API -----------------------------------------------------------------

def api(method, path, token=None, body=None, ok=(200, 201, 204)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    doc = json.loads(raw) if raw else {}
    if status not in ok:
        raise RuntimeError(f"{method} {path}: HTTP {status}: {raw[:300]!r}")
    return doc.get("data", doc)


def totp(secret, at=None):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", int((at or time.time()) // 30))
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def admin_session():
    email = f"e2e-agent-admin-{secrets.token_hex(3)}@example.com"
    password = secrets.token_hex(16)
    env = dict(os.environ)
    subprocess.run(["docker", "compose", "run", "--rm", "-T", "admin", "create-superadmin", "--email", email],
                   input=password, text=True, capture_output=True, cwd=CORE_DIR, env=env, check=True)
    login = api("POST", "/api/v1/auth/login", body={"email": email, "password": password})
    access = login["tokens"]["access_token"]
    secret = api("POST", "/api/v1/profile/2fa/setup", access)["secret"]
    api("POST", "/api/v1/profile/2fa/enable", access, {"password": password, "code": totp(secret)})
    return access


# The engine settings the test's node runs: the values its inbound is
# created with, then the values an administrator changes them to. S3/S4 = 0
# are written out, as a pasted configuration often has them.
BASE_PARAMS = [("Jc", "4"), ("Jmin", "40"), ("Jmax", "70"), ("S1", "20"), ("S2", "30"), ("S3", "0"), ("S4", "0"),
               ("H1", "1000"), ("H2", "2000"), ("H3", "3000"), ("H4", "4000")]
NEW_PARAMS = [("Jc", "5"), ("Jmin", "50"), ("Jmax", "90"), ("S1", "24"), ("S2", "36"), ("S3", "0"), ("S4", "0"),
              ("H1", "1100"), ("H2", "2200"), ("H3", "3300"), ("H4", "4400")]


def reported_form(pairs):
    """pairs as engines report them: S3/S4 = 0 is the same as absent."""
    return {k: v for k, v in pairs if not (k in ("S3", "S4") and v == "0")}


def param_list(pairs):
    return [{"key": k, "value": v} for k, v in pairs]


def vpn_settings(admin):
    return api("GET", "/api/v1/admin/vpn/settings", admin)


def save_settings(admin, pairs):
    """Saves engine settings as the dashboard does: a preview, then the save
    with the generation it was edited from and the count the preview showed.
    Returns the generation and the preview."""
    current = vpn_settings(admin)["settings"]
    impact = api("POST", "/api/v1/admin/vpn/settings/preview", admin, {"params": param_list(pairs)})
    if impact["unchanged"]:
        return current["generation"], impact
    saved = api("PUT", "/api/v1/admin/vpn/settings", admin, {
        "params": param_list(pairs), "base_generation": current["generation"] if current else 0,
        "confirm_affected_peers": impact["affected_peers"]})
    return saved["settings"]["generation"], impact


def engine_status(admin, node_id):
    return next((e for e in vpn_settings(admin)["engines"] if e["node_id"] == node_id and e["engine_id"] == "default"), None)


def mail_token(addr):
    def find():
        q = urllib.parse.quote("to:" + addr)
        with urllib.request.urlopen(f"{MAILPIT}/api/v1/search?query={q}", timeout=5) as r:
            for m in json.load(r).get("messages") or []:
                with urllib.request.urlopen(f"{MAILPIT}/api/v1/message/{m['ID']}", timeout=5) as r2:
                    g = re.search(r"token=([A-Za-z0-9_-]{43})", json.load(r2)["Text"])
                    if g:
                        return g.group(1)
        return None
    return wait("the verification e-mail", find, 60, 0.5)


def customer():
    email = f"e2e-agent-cust-{secrets.token_hex(4)}@example.com"
    password = secrets.token_urlsafe(18)
    api("POST", "/api/v1/auth/register", body={"email": email, "password": password}, ok=(202,))
    api("POST", "/api/v1/auth/verify-email", body={"token": mail_token(email)}, ok=(204,))
    login = api("POST", "/api/v1/auth/login", body={"email": email, "password": password})
    token = login["tokens"]["access_token"]
    return token, api("GET", "/api/v1/profile", token)["id"]


# --- 3x-ui panels (on loopback inside their containers) -----------------------

def panel(container, method, path, body=None, form=None):
    """Calls a panel from a curl container in its network namespace. The
    token is passed in a header file, never on a command line."""
    args = ["docker", "run", "--rm", "-i", "-u", "0", "--network", f"container:{container}", "-v", f"{WORK}:/w:ro", CURL,
            "-sS", "--max-time", "20", "-X", method, "-H", f"@/w/{container}.hdr"]
    if body is not None:
        args += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
        out = sh(*args, PANEL + path, input=json.dumps(body))
    elif form is not None:
        args += ["--data-urlencode", "xraySetting@-"]
        out = sh(*args, PANEL + path, input=form)
    else:
        out = sh(*args, PANEL + path)
    doc = json.loads(out)
    if not doc.get("success"):
        raise RuntimeError(f"{container} {path}: {doc.get('msg')}")
    return doc.get("obj")


def start_panel(name, ip, extra_net=None):
    sh("docker", "rm", "-f", name, check_rc=False)
    args = ["docker", "run", "-d", "--name", name, "--network", NET, "--ip", ip, "--cap-add", "NET_ADMIN",
            "--device", "/dev/net/tun", "--entrypoint", "sh", XUI_IMAGE, "-c",
            # Restarted when it exits, like the x-ui systemd service.
            "/usr/local/x-ui/x-ui setting -port 2053 -webBasePath rve2e -listenIP 127.0.0.1 >/dev/null 2>&1; "
            # The PID file lets the test signal 3x-ui from inside the container
            # (host PIDs mean nothing to a CI job in its own PID namespace).
            "trap 'exit 0' TERM; while :; do /usr/local/x-ui/x-ui run & echo $! > /run/xui.pid; wait $!; sleep 1; done"]
    sh(*args)
    if extra_net:
        sh("docker", "network", "connect", extra_net, name)
    wait(f"{name}'s panel", lambda: sh("docker", "exec", name, "/usr/local/x-ui/x-ui", "setting", "-show", check_rc=False), 30)
    time.sleep(3)
    tok = sh("docker", "exec", name, "/usr/local/x-ui/x-ui", "setting", "-getApiToken", "-tokenName", "e2e", "-tokenScope", "admin")
    tok = re.search(r"apiToken: (\S+)", tok).group(1)
    old = os.umask(0o077)
    try:
        with open(os.path.join(WORK, f"{name}.hdr"), "w") as f:
            f.write(f"Authorization: Bearer {tok}\n")
        with open(os.path.join(WORK, f"{name}.token"), "w") as f:
            f.write(tok + "\n")
    finally:
        os.umask(old)
    s = wait(f"{name}'s API", lambda: panel(name, "POST", "/panel/api/setting/all"), 30)
    s["subEnable"] = False
    panel(name, "POST", "/panel/api/setting/update", s)
    sh("docker", "restart", name)
    wait(f"{name} after restart", lambda: panel(name, "GET", "/panel/api/server/status"), 30)


def keypair():
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


def via_tunnel(path, max_time=10):
    return subprocess.run(["docker", "run", "--rm", "-u", "0", "--network", f"container:{CLIENT}", CURL, "-s", "--max-time", str(max_time),
                           "--socks5", "127.0.0.1:1080", "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                           f"http://{SINK_IP}:8000/{path}"], capture_output=True, text=True).stdout.strip()


def managed_clients():
    return {c["email"]: c for c in panel(NODE, "GET", "/panel/api/clients/list") or [] if c["email"].startswith("rv-")}


def inbound_server(inbound_id):
    """The node's inbound's server settings as 3x-ui stores them."""
    s = panel(NODE, "GET", f"/panel/api/inbounds/get/{inbound_id}")["settings"]
    return (json.loads(s) if isinstance(s, str) else s)["server"]


def srv_private_key(inbound_id):
    """The node's server private key (only to check that no log holds it)."""
    return inbound_server(inbound_id)["privateKey"]


def mail_subjects(addr):
    q = urllib.parse.quote("to:" + addr)
    with urllib.request.urlopen(f"{MAILPIT}/api/v1/search?query={q}", timeout=5) as r:
        return [m.get("Subject", "") for m in json.load(r).get("messages") or []]


def agent_log_lines():
    return agent_logs().splitlines()


def core_sql(q):
    """Reads the Core's database (test only: to tell which reconciliation ran)."""
    return sh("docker", "compose", "exec", "-T", "postgres", "sh", "-c",
              'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "$0"', q, cwd=CORE_DIR).strip()


def agent_logs():
    r = subprocess.run(["docker", "logs", AGENT], capture_output=True, text=True)
    return r.stdout + r.stderr


def xray_uptime():
    s = panel(NODE, "GET", "/panel/api/server/status")
    return s["appStats"]["uptime"] if s["xray"]["state"] == "running" else 0


def settle(node_id, changed_at, what):
    """Waits until 3x-ui has applied a client change made by changed_at
    (Unix seconds) and everything it caused is over. 3x-ui restarts Xray to
    apply a client change within its 30 s check (docs/3x-ui.md); the Agent
    reports each restart from its 30 s monitor and the Core reconciles. A
    later step then sees none of that."""
    wait(f"3x-ui to apply {what}", lambda: time.time() >= changed_at + 35, 60, 1)
    wait(f"the Agent to see the Xray restart for {what}", lambda: xray_uptime() >= 35, 90, 2)
    q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status IN ('pending', 'running') "
         f"AND payload->>'node_id' = '{node_id}'")
    wait("no reconciliation pending in the Core", lambda: core_sql(q) == "0", 90, 2)


def restart_reported(mark, after):
    """The Agent logged a restart since mark for an Xray started at or after
    `after` (Unix seconds)."""
    for line in agent_log_lines()[mark:]:
        m = re.search(r"xray_started=(\d+)", line)
        if "engine restarted" in line and m and int(m.group(1)) >= after:
            return True
    return False


def main():
    os.makedirs(WORK, exist_ok=True)
    step("setup: networks, the node's and the client's 3x-ui, the HTTP sink")
    for c in (AGENT, CLIENT, OFFICIAL, SINK, NODE):
        sh("docker", "rm", "-f", c, check_rc=False)
    for n in (NET, FAR):
        sh("docker", "network", "rm", n, check_rc=False)
    sh("docker", "network", "create", "--subnet", f"{NET_BASE}.0/24", NET)
    # Docker picks the far network's subnet, so parallel runs do not collide.
    sh("docker", "network", "create", "--internal", FAR)
    start_panel(NODE, NODE_IP, extra_net=f"{PROJECT}_agents")
    start_panel(CLIENT, CLIENT_IP)
    sh("docker", "rm", "-f", SINK, check_rc=False)
    os.makedirs(os.path.join(WORK, "www"), exist_ok=True)
    blob = os.urandom(2 * 1024 * 1024)
    with open(os.path.join(WORK, "www", "blob"), "wb") as f:
        f.write(blob)
    with open(os.path.join(WORK, "www", "hello.txt"), "w") as f:
        f.write("hello\n")
    sh("docker", "run", "-d", "--name", SINK, "--network", NET, "--ip", SINK_IP, "-v", f"{WORK}/www:/www:ro",
       "python:3.13-alpine", "python", "-m", "http.server", "8000", "-d", "/www")
    # On the far network the sink stands for the internet: the official
    # client's awg-quick keeps its local network (10.x.0.0/24) off the
    # tunnel, as WireGuard clients do, so only an address beyond it shows
    # that traffic goes through the tunnel.
    sh("docker", "network", "connect", FAR, SINK)
    sh("docker", "network", "connect", FAR, NODE)
    far_sink_ip = json.loads(sh("docker", "inspect", SINK))[0]["NetworkSettings"]["Networks"][FAR]["IPAddress"]
    inbound = panel(NODE, "POST", "/panel/api/inbounds/add", {
        "enable": True, "remark": "routevpn", "listen": "", "port": 51820, "protocol": "amneziawg",
        "settings": {"server": {"subnetIp": "10.70.0.0", "subnetCidr": 24, "ipv6Enabled": True, "ipv6Subnet": V6,
                                "jc": 4, "jmin": 40, "jmax": 70, "s1": 20, "s2": 30, "s3": 0, "s4": 0,
                                "h1": "1000", "h2": "2000", "h3": "3000", "h4": "4000", "primaryDns": "1.1.1.1", "secondaryDns": "",
                                "randomTrailers": False, "disableCookies": False}, "clients": []}})
    server_pub = inbound["settings"]["server"]["publicKey"]
    # Test only: let tunnel traffic reach the sink (the default template
    # blocks private destinations).
    tpl = json.loads(panel(NODE, "POST", "/panel/api/xray/"))["xraySetting"]
    sinks = [SINK_IP + "/32", far_sink_ip + "/32"]
    tpl["routing"]["rules"].insert(1, {"type": "field", "ip": sinks, "outboundTag": "direct"})
    for o in tpl["outbounds"]:
        if o.get("tag") == "direct" and "finalRules" in o.get("settings", {}):
            o["settings"]["finalRules"].insert(0, {"action": "allow", "ip": sinks})
    panel(NODE, "POST", "/panel/api/xray/update", form=json.dumps(tpl))

    step("Core: superadmin, node, IP pools, enrolment token")
    admin = admin_session()
    # The Core holds one set of engine settings (ADR-0035). Without one it
    # adopts the new node's server key; a stack an earlier run used has one,
    # and then the Core generates the node's key and pushes it with the
    # settings: the test's own, so the steps below see the same values.
    if vpn_settings(admin)["settings"] is None:
        key_source = "adopted"
    else:
        save_settings(admin, BASE_PARAMS)
        key_source = "generated"
    region = "sg-e2e" + secrets.token_hex(3)
    node = api("POST", "/api/v1/admin/nodes", admin, {"name": "agent-" + region, "country_code": "SG", "city": "Singapore",
               "region_code": region, "public_host": NODE_IP, "vpn_port": 51820, "max_peers": 100, "bandwidth_mbps": 1000})
    node_id = node["id"]
    api("PUT", f"/api/v1/admin/nodes/{node_id}/engines/default/ip-pools/ipv4", admin, {"cidr": V4})
    api("PUT", f"/api/v1/admin/nodes/{node_id}/engines/default/ip-pools/ipv6", admin, {"cidr": V6})
    token = api("POST", f"/api/v1/admin/nodes/{node_id}/enrolment-token", admin)["token"]

    step("Agent: check, enrol, run")
    # Laid out as docs/install.md#docker: the configuration read-only, the
    # state in its own volume at the default STATE_DIR.
    cfgdir, statedir = AGENT_DIRS
    # Secrets stay readable by the Agent's user only (a dedicated, unused
    # uid, not a shared one like nobody).
    old = os.umask(0o077)
    try:
        os.makedirs(cfgdir, exist_ok=True)
        os.makedirs(statedir, exist_ok=True)
        os.chmod(cfgdir, 0o700)
        os.chmod(statedir, 0o700)
        shutil.copy(os.path.join(CORE_DIR, "secrets/pki/root/root.crt"), os.path.join(cfgdir, "core-ca.pem"))
        shutil.copy(os.path.join(WORK, f"{NODE}.token"), os.path.join(cfgdir, "xui-token"))
    finally:
        os.umask(old)
    with open(os.path.join(cfgdir, "agent.conf"), "w") as f:
        f.write("CORE_ADDR=nodegw:9443\nCORE_CA_FILE=/etc/routevpn-agent/core-ca.pem\n"
                f"XUI_URL={PANEL}\nXUI_TOKEN_FILE=/etc/routevpn-agent/xui-token\n"
                "HANDSHAKE_INTERVAL=5s\nUSAGE_INTERVAL=10s\nDRIFT_INTERVAL=30s\nBATCH_WINDOW=3s\nLOG_LEVEL=info\n")
    old = os.umask(0o077)
    with open(os.path.join(cfgdir, "token"), "w") as f:
        f.write(token + "\n")
    os.umask(old)
    # The Agent runs unprivileged, as under systemd (User=routevpn-agent).
    # From here on the two directories are closed to a caller who is not
    # root: what the test still does in them goes through as_root.
    as_root("chown", "-R", f"{AGENT_UID}:{AGENT_UID}", cfgdir, statedir)
    volumes = ["-v", f"{cfgdir}:/etc/routevpn-agent:ro", "-v", f"{statedir}:/var/lib/routevpn-agent"]
    run = ["docker", "run", "--rm", "-u", f"{AGENT_UID}:{AGENT_UID}", "--network", f"container:{NODE}", "--cap-drop", "ALL",
           *volumes, AGENT_IMAGE]
    out = subprocess.run(run + ["check", "--config", "/etc/routevpn-agent/agent.conf"], capture_output=True, text=True).stdout
    print(out)
    check("reachable, version 3.12.0, settings safe" in out and 'engine "default": inbound port 51820, 10.70.0.0/24, fd70::/120' in out
          and "node gateway nodegw:9443: TLS 1.3" in out, "routevpn-agent check: panel, engine and gateway")
    out = subprocess.run(run + ["enroll", "--config", "/etc/routevpn-agent/agent.conf", "--token-file", "/etc/routevpn-agent/token"],
                         capture_output=True, text=True)
    if out.returncode != 0 or node_id not in out.stdout:
        print(out.stdout + out.stderr)
    check(out.returncode == 0 and node_id in out.stdout, f"enrolled as node {node_id}")
    as_root("rm", os.path.join(cfgdir, "token"))
    again = subprocess.run(run + ["enroll", "--config", "/etc/routevpn-agent/agent.conf", "--token-file", "/dev/null"], capture_output=True, text=True)
    check(again.returncode != 0 and "already enrolled" in again.stderr, "a second enrolment is refused without --force")
    sh("docker", "rm", "-f", AGENT, check_rc=False)
    sh("docker", "run", "-d", "--name", AGENT, "-u", f"{AGENT_UID}:{AGENT_UID}", "--network", f"container:{NODE}", "--cap-drop", "ALL",
       *volumes, AGENT_IMAGE, "run", "--config", "/etc/routevpn-agent/agent.conf")

    def healthy():
        n = api("GET", f"/api/v1/admin/nodes/{node_id}", admin)
        return n if n.get("health") == "healthy" and n.get("engine") else None
    n = wait("the node to become healthy with its engine reported", healthy, 60)
    eng = n["engine"]
    check(eng.get("ipv4_subnet") == V4 and eng.get("ipv6_subnet") == V6 and eng.get("listen_port") == 51820,
          f"the Core holds the engine as reported: {eng.get('ipv4_subnet')} {eng.get('ipv6_subnet')} port {eng.get('listen_port')}")

    step("the Core takes the node's server key over (ADR-0035)")
    def engine_in_sync(generation=None):
        e = engine_status(admin, node_id)
        if e and e["state"] == "in_sync" and (generation is None or e["applied_generation"] == generation):
            return e
        return None
    e = wait("the node's engine to be in sync with the Core", engine_in_sync, 90, 2)
    check(e["managed"] and e["connected"] and e["key_source"] == key_source,
          f"the engine is managed by the Core, its key {e['key_source']} (expected {key_source})")
    srv = inbound_server(inbound["id"])
    if key_source == "adopted":
        check(srv["publicKey"] == server_pub, "the node kept its own key: the Core adopted it (exported by the Agent)")
    else:
        check(srv["publicKey"] != server_pub and srv["jc"] == 4 and srv["h1"] == "1000",
              "the Agent put the key the Core generated and the Core's settings into 3x-ui")
        server_pub = srv["publicKey"]
    reported = {p["key"]: p["value"] for p in api("GET", f"/api/v1/admin/nodes/{node_id}", admin)["engine"]["params"]}
    check(reported == reported_form(BASE_PARAMS), f"the engine reports the test's parameters ({reported})")
    api("POST", f"/api/v1/admin/nodes/{node_id}/enable", admin)

    step("a customer connects a device")
    cust, cust_id = customer()
    plan = api("POST", "/api/v1/admin/plans", admin, {"code": "e2e-agent-" + secrets.token_hex(3), "name": "Agent e2e",
                                                     "duration_days": 30, "device_limit": 2})["id"]
    api("POST", "/api/v1/admin/subscriptions", admin, {"user_id": cust_id, "plan_id": plan})
    priv, pub = keypair()
    dev = api("POST", "/api/v1/devices", cust, {"name": "Laptop", "platform": "linux", "public_key": pub})["id"]
    conn = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust, {"device_id": dev, "region_code": region}), 60, 2)
    conn_id = conn["id"]
    view = wait("the connection to become active", lambda: (lambda v: v if v["status"] == "active" else None)(
        api("GET", f"/api/v1/vpn/connections/{conn_id}", cust)), 60)
    cfg = view["config"]
    check(cfg["address"] == "10.70.0.2/32, fd70::2/128" and cfg["endpoint"] == f"{NODE_IP}:51820" and cfg["server_public_key"] == server_pub
          and "PrivateKey" not in cfg["text"] and "Jc = 4" in cfg["text"], f"configuration: {cfg['address']} via {cfg['endpoint']}")
    clients = managed_clients()
    email = "rv-" + conn_id
    check(email in clients and clients[email]["allowedIPs"] == "10.70.0.2/32,fd70::2/128" and clients[email]["publicKey"] == pub
          and clients[email]["inboundIds"] == [inbound["id"]], "the Agent created the peer in 3x-ui exactly")

    step("the device's tunnel: handshake and data")
    params = {p["key"].lower(): p["value"] for p in cfg["obfuscation"]}
    for k in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4"):
        params[k] = int(params.get(k, 0))
    check(params["jc"] == 4 and params["h1"] == "1000", "the configuration carries the inbound's obfuscation parameters")
    ctpl = json.loads(panel(CLIENT, "POST", "/panel/api/xray/"))["xraySetting"]
    ctpl["inbounds"] = [i for i in ctpl["inbounds"] if i.get("tag") == "api"] + [
        {"tag": "socks", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}]
    awg = {"secretKey": priv, "address": [a.strip() for a in cfg["address"].split(",")], "mtu": 1280,
           "peers": [{"publicKey": cfg["server_public_key"], "allowedIPs": ["0.0.0.0/0", "::/0"], "endpoint": cfg["endpoint"], "keepAlive": 25}]}
    awg.update(params)
    ctpl["outbounds"] = [{"tag": "awg", "protocol": "amneziawg", "settings": awg}, {"tag": "direct", "protocol": "freedom", "settings": {}}]
    ctpl["routing"]["rules"] = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                                {"type": "field", "inboundTag": ["socks"], "outboundTag": "awg"}]
    panel(CLIENT, "POST", "/panel/api/xray/update", form=json.dumps(ctpl))
    sh("docker", "restart", CLIENT)
    r = wait("HTTP through the tunnel", lambda: (lambda s: s if s.startswith("200 ") else None)(via_tunnel("hello.txt")), 60, 2)
    check(r == "200 6", "HTTP through the AmneziaWG tunnel to the sink")
    r = via_tunnel("blob", 30)
    check(r == f"200 {len(blob)}", f"2 MiB downloaded through the tunnel ({r})")

    def session():
        s = api("GET", "/api/v1/vpn/sessions", cust)
        return s if isinstance(s, list) and s else None
    sessions = wait("the Core to record the session from the Agent's handshake report", session, 60, 2)
    check(len(sessions) >= 1, f"session recorded ({len(sessions)})")

    def usage_tx():
        return sum(d["tx_bytes"] for d in api("GET", "/api/v1/usage", cust).get("daily") or [])

    def usage():
        u = api("GET", "/api/v1/usage", cust)
        days = u.get("daily") or []
        tx = sum(d["tx_bytes"] for d in days)
        return u if tx >= len(blob) else None
    u = wait("the Core to account the downloaded bytes", usage, 90, 3)
    rx = sum(d["rx_bytes"] for d in u["daily"])
    tx = sum(d["tx_bytes"] for d in u["daily"])
    check(tx >= len(blob) and rx < tx, f"usage: tx {tx} bytes to the client (>= 2 MiB), rx {rx} from it: directions right")

    step("the official AmneziaWG client (amneziawg-go, awg-quick) on the Core's configuration as issued")
    priv2, pub2 = keypair()
    dev2 = api("POST", "/api/v1/devices", cust, {"name": "Desktop", "platform": "linux", "public_key": pub2})["id"]
    conn2 = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust, {"device_id": dev2, "region_code": region}), 60, 2)["id"]
    view2 = wait("the connection to become active", lambda: (lambda v: v if v["status"] == "active" else None)(
        api("GET", f"/api/v1/vpn/connections/{conn2}", cust)), 60)
    text = view2["config"]["text"]
    check(text.startswith("[Interface]\n") and "PrivateKey" not in text, "the Core's configuration file, without a private key")
    # What the customer's app does: put the device's private key in.
    conf = text.replace("[Interface]\n", f"[Interface]\nPrivateKey = {priv2}\n", 1)
    # A kernel booted without IPv6 (ipv6.disable=1) cannot take the IPv6
    # half: there, as a customer on such a system would have to, the test
    # drops it, and says so. Everywhere else the file is used as issued.
    ipv6 = os.path.exists("/proc/sys/net/ipv6")
    conf_dir = os.path.join(WORK, "awg")

    def official_up(conf, address):
        """Starts the official client's container and brings conf up with
        awg-quick, as a Linux customer would. Returns the addresses."""
        v4, v6 = [a.strip() for a in address.split(",")]
        if not ipv6:
            lines = conf.splitlines(keepends=True)
            conf = conf.replace(f"Address = {v4}, {v6}\n", f"Address = {v4}\n").replace("AllowedIPs = 0.0.0.0/0, ::/0\n", "AllowedIPs = 0.0.0.0/0\n")
            check(len(conf.splitlines()) == len(lines) and v6 not in conf and "::/0" not in conf,
                  "this kernel has no IPv6 (ipv6.disable=1): the configuration's IPv6 address and route are left out")
        sh("docker", "rm", "-f", OFFICIAL, check_rc=False)
        shutil.rmtree(conf_dir, ignore_errors=True)
        os.makedirs(conf_dir, mode=0o700)
        old = os.umask(0o077)
        try:
            with open(os.path.join(conf_dir, "awg0.conf"), "w") as f:
                f.write(conf)
        finally:
            os.umask(old)
        # awg-quick sets net.ipv4.conf.all.src_valid_mark (in the container's
        # own network namespace), so /proc/sys must be writable there; IPv6 is
        # turned on for the configuration's IPv6 address (Docker turns it off
        # in containers on IPv4-only networks).
        sh("docker", "run", "-d", "--name", OFFICIAL, "--network", NET, "--ip", OFFICIAL_IP, "--cap-add", "NET_ADMIN",
           "--device", "/dev/net/tun", "--security-opt", "systempaths=unconfined",
           *(["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"] if ipv6 else []),
           "-v", f"{conf_dir}:/etc/amnezia/amneziawg:ro", AWG_IMAGE,
           "sh", "-c", "awg-quick up awg0 && exec sleep infinity")
        return v4, v6

    def official(*cmd):
        return subprocess.run(["docker", "exec", OFFICIAL, *cmd], capture_output=True, text=True)
    v4, v6 = official_up(conf, view2["config"]["address"])
    up = wait("awg-quick to bring the interface up", lambda: official("awg", "show", "awg0", "public-key").returncode == 0 or None, 30)
    check(up and official("awg", "show", "awg0", "public-key").stdout.strip() == pub2, "awg-quick brought the configuration up (amneziawg-go)")
    addrs = official("ip", "-o", "addr", "show", "dev", "awg0").stdout
    check(f"inet {v4} " in addrs and (f"inet6 {v6} " in addrs or not ipv6),
          f"the interface has the configuration's addresses ({v4}{', ' + v6 if ipv6 else ''})")
    dns = official("cat", "/run/resolvconf-awg0").stdout
    check(all(f"nameserver {d}" in dns for d in view2["config"]["dns"]), "awg-quick handed the configuration's DNS servers to resolvconf")

    def far(path, max_time=10):
        return official("curl", "-s", "--max-time", str(max_time), "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                        f"http://{far_sink_ip}:8000/{path}").stdout.strip()
    r = wait("HTTP through the official client's tunnel", lambda: (lambda s: s if s.startswith("200 ") else None)(far("hello.txt")), 60, 2)
    check(r == "200 6", "HTTP through the official client's tunnel, to an address only the node reaches")
    hs = official("awg", "show", "awg0", "latest-handshakes").stdout.split()
    check(len(hs) == 2 and hs[0] == view2["config"]["server_public_key"] and int(hs[1]) > 0, "the official client completed a handshake with the node")
    r = far("blob", 30)
    rx = official("awg", "show", "awg0", "transfer").stdout.split()
    check(r == f"200 {len(blob)}" and len(rx) == 3 and int(rx[1]) >= len(blob),
          f"2 MiB downloaded through the official client's tunnel ({r}; received {rx[1] if len(rx) == 3 else '?'} bytes)")
    api("POST", f"/api/v1/admin/peers/{conn2}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn2}", cust)["status"] == "revoked", 60)
    check(f"rv-{conn2}" not in managed_clients(), "revoking it removed the official client's peer from 3x-ui")
    check_revoked(lambda t: far("hello.txt", t), "the official client's tunnel no longer passes traffic")
    sh("docker", "rm", "-f", OFFICIAL)
    shutil.rmtree(conf_dir)
    # The removal of the second peer resets the first device's session too.
    wait("the first device's tunnel after the change", lambda: via_tunnel("hello.txt").startswith("200 "), 60, 2)
    check(True, "the first device's tunnel recovers after the change")

    step("drift: a managed client deleted by hand comes back")
    other_pub = keypair()[1]
    panel(NODE, "POST", "/panel/api/clients/add", {"client": {"email": "operator-test", "publicKey": other_pub, "enable": True,
                                                              "allowedIPs": ["10.70.0.200/32"]}, "inboundIds": [inbound["id"]]})
    # That restarts Xray, which the Agent reports and the Core reconciles:
    # let it pass, so it cannot repair the deletion below first.
    settle(node_id, time.time(), "the operator's client")
    # The Core also reconciles every node once per 15-minute bucket (the
    # first soon after it connects). Let this bucket's run finish first, so
    # the repair below comes from the Agent's drift report.
    def periodic_done():
        if 900 - time.time() % 900 < 120:
            return None  # too close to the next bucket
        q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status = 'succeeded' AND payload->>'reason' = 'periodic' "
             f"AND payload->>'node_id' = '{node_id}' AND created_at >= date_bin('15 minutes', now(), 'epoch')")
        return int(core_sql(q)) > 0
    wait("this bucket's periodic reconciliation", periodic_done, 360, 3)
    mark = len(agent_log_lines())
    panel(NODE, "POST", f"/panel/api/clients/del/{email}")
    check(email not in managed_clients(), "client deleted by hand")
    wait("the Agent to report the drift", lambda: any("peers drifted" in l for l in agent_log_lines()[mark:]), 90, 2)
    check(True, "the Agent detected the drift and reported it")
    wait("a reconciliation to restore the client", lambda: email in managed_clients(), 90, 2)
    restored_at = time.time()
    check(managed_clients()[email]["allowedIPs"] == "10.70.0.2/32,fd70::2/128", "client restored with its addresses")
    wait("the tunnel after the repair", lambda: via_tunnel("hello.txt").startswith("200 "), 60, 2)
    check(True, "tunnel works again")

    step("the 3x-ui service restarts: the Agent reports it and the Core reconciles")
    # The repair restarts Xray too; only the service restart may count here.
    settle(node_id, restored_at, "the repair")
    tx_before = usage_tx()
    mark = len(agent_log_lines())
    since = core_sql("SELECT clock_timestamp()")
    alive = subprocess.run(["docker", "exec", NODE, "sh", "-c", 'kill -0 "$(cat /run/xui.pid)"'], capture_output=True)
    check(alive.returncode == 0, "found the 3x-ui process")
    killed_at = int(time.time())
    sh("docker", "exec", NODE, "sh", "-c", 'kill -TERM "$(cat /run/xui.pid)"')
    # The Agent's start time is rounded to seconds (restartSlack in agent.go).
    wait("the Agent to see the restart", lambda: restart_reported(mark, killed_at - 2), 120, 2)
    check(True, "the Agent detected the 3x-ui restart and reported it")
    q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status = 'succeeded' AND payload->>'reason' = 'engine_restarted' "
         f"AND payload->>'node_id' = '{node_id}' AND created_at >= '{since}'")
    wait("the Core's engine_restarted reconciliation", lambda: int(core_sql(q)) > 0, 60, 2)
    check(True, "the Core ran a reconciliation for the restart")
    check(email in managed_clients(), "the peer is still in place after the restart")
    clients = panel(NODE, "GET", "/panel/api/clients/list")
    check(any(c["email"] == "operator-test" for c in clients), "the operator's own client survived the reconciliations")
    wait("the tunnel after the 3x-ui restart", lambda: via_tunnel("hello.txt").startswith("200 "), 90, 2)
    check(True, "tunnel works again after the 3x-ui restart")
    time.sleep(25)  # two usage reports
    tx_after = usage_tx()
    check(tx_before <= tx_after < tx_before + 64 * 1024, f"usage after the restart is not counted twice (tx {tx_before} -> {tx_after})")

    step("the Agent restarts and keeps its state")
    sh("docker", "restart", AGENT)
    wait("the node to stay healthy", healthy, 60)
    wait("the tunnel after the Agent restart", lambda: via_tunnel("hello.txt").startswith("200 "), 60, 2)
    check(True, "Agent restart: stream reopened, tunnel unaffected")

    step("peer commands that arrive together reach 3x-ui as one change")
    # Every change of an inbound's clients resets all its sessions
    # (docs/3x-ui.md): two connects, then two revocations, made together.
    cust2, cust2_id = customer()
    api("POST", "/api/v1/admin/subscriptions", admin, {"user_id": cust2_id, "plan_id": plan})
    devs2 = [api("POST", "/api/v1/devices", cust2, {"name": f"Phone {i}", "platform": "android", "public_key": keypair()[1]})["id"]
             for i in (1, 2)]
    mark = len(agent_log_lines())
    conns2 = [api("POST", "/api/v1/vpn/connect", cust2, {"device_id": d, "region_code": region})["id"] for d in devs2]
    for c in conns2:
        wait("the connection to become active", lambda c=c: api("GET", f"/api/v1/vpn/connections/{c}", cust2)["status"] == "active", 60)
    together = [l for l in agent_log_lines()[mark:] if "peer commands applied together" in l]
    check(any("ensure=2" in l and "created=2" in l for l in together), f"two connects reached 3x-ui as one change ({together})")
    check(all(f"rv-{c}" in managed_clients() for c in conns2), "both peers are in 3x-ui")
    # The change resets the inbound's sessions (about 15 s): the first
    # device's tunnel comes back on its own.
    wait("the first device's tunnel after the change", lambda: via_tunnel("hello.txt").startswith("200 "), 60, 2)
    check(True, "the first device's tunnel recovers after the change")
    mark = len(agent_log_lines())
    for c in conns2:
        api("POST", f"/api/v1/admin/peers/{c}/revoke", admin)
    for c in conns2:
        wait("the connection to be revoked", lambda c=c: api("GET", f"/api/v1/vpn/connections/{c}", cust2)["status"] == "revoked", 60)
    together = [l for l in agent_log_lines()[mark:] if "peer commands applied together" in l]
    check(any("revoke=2" in l and "removed=2" in l for l in together), f"two revocations reached 3x-ui as one change ({together})")
    check(not any(f"rv-{c}" in managed_clients() for c in conns2), "both peers are gone from 3x-ui")

    step("revoking the connection removes the peer")
    api("POST", f"/api/v1/admin/peers/{conn_id}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn_id}", cust)["status"] == "revoked", 60)
    check(email not in managed_clients(), "the Agent removed the peer from 3x-ui")
    check_revoked(lambda t: via_tunnel("hello.txt", t), "the revoked device's tunnel no longer passes traffic")

    step("engine settings: a device with a Core-held key (ADR-0034) on the current settings")
    cust3, cust3_id = customer()
    cust3_email = api("GET", "/api/v1/profile", cust3)["email"]
    api("POST", "/api/v1/admin/subscriptions", admin, {"user_id": cust3_id, "plan_id": plan})
    dev3 = api("POST", "/api/v1/devices", cust3, {"name": "Phone", "platform": "android"})
    check(dev3.get("private_key_stored") is True, "a device registered without a public key: the Core generated and keeps its key")
    dev3 = dev3["id"]
    conn3 = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust3, {"device_id": dev3, "region_code": region}), 60, 2)["id"]
    view3 = wait("the connection to become active", lambda: (lambda v: v if v["status"] == "active" else None)(
        api("GET", f"/api/v1/vpn/connections/{conn3}", cust3)), 60)

    def device_config():
        return api("GET", f"/api/v1/devices/{dev3}/config", cust3)["text"]

    def private_key_line(conf):
        return next((l for l in conf.splitlines() if l.startswith("PrivateKey = ")), None)
    old_conf = device_config()
    priv3 = private_key_line(old_conf)
    check(priv3 is not None and "Jc = 4\n" in old_conf and "H1 = 1000\n" in old_conf and f"PublicKey = {server_pub}\n" in old_conf,
          "the device's complete configuration (with its private key) on the current settings")
    official_up(old_conf, view3["config"]["address"])
    r = wait("HTTP through the old configuration", lambda: (lambda s: s if s.startswith("200 ") else None)(far("hello.txt")), 60, 2)
    check(r == "200 6", "the configuration the Core issued works through the tunnel")

    step("engine settings: an administrator changes them, the node follows")
    impact = api("POST", "/api/v1/admin/vpn/settings/preview", admin, {"params": param_list(NEW_PARAMS)})
    check(not impact["unchanged"] and impact["affected_peers"] >= 1 and impact["affected_users"] >= 1 and impact["affected_engines"] >= 1,
          f"the preview counts the affected connections ({impact['affected_peers']}) and customers ({impact['affected_users']})")
    current = vpn_settings(admin)["settings"]
    base = current["generation"] if current else 0
    stale = api("PUT", "/api/v1/admin/vpn/settings", admin, {"params": param_list(NEW_PARAMS), "base_generation": base,
                "confirm_affected_peers": impact["affected_peers"] + 1}, ok=(409,))
    check(stale is not None and engine_in_sync(None) is not None, "a save with a wrong affected count is refused (409) and changes nothing")
    saved_at = time.time()
    generation, _ = save_settings(admin, NEW_PARAMS)
    check(generation == base + 1, f"settings saved as generation {generation}")
    e = wait("the node's engine to apply the new settings", lambda: engine_in_sync(generation), 120, 2)
    check(e["applied_generation"] == generation and e["key_source"] == key_source,
          f"the engine is in sync at generation {generation} ({time.time() - saved_at:.1f} s after the save)")
    srv = inbound_server(inbound["id"])
    check(srv["publicKey"] == server_pub and srv["jc"] == 5 and srv["jmin"] == 50 and srv["jmax"] == 90 and srv["s1"] == 24
          and srv["s2"] == 36 and srv["h1"] == "1100" and srv["h4"] == "4400",
          "3x-ui holds the new parameters with the same server key")
    reported = {p["key"]: p["value"] for p in api("GET", f"/api/v1/admin/nodes/{node_id}", admin)["engine"]["params"]}
    check(reported == reported_form(NEW_PARAMS), "the engine reports the new parameters to the Core")
    check(save_settings(admin, NEW_PARAMS)[1]["unchanged"], "saving the same values again changes nothing")
    check_revoked(lambda t: far("hello.txt", t), "the old configuration no longer passes traffic", stop_within=30)
    wait("the e-mail asking the customer to download the configuration again",
         lambda: "Download your RouteVPN configuration again" in mail_subjects(cust3_email), 60, 2)
    check(True, "the affected customer was e-mailed")

    step("engine settings: the configuration issued again works")
    new_conf = device_config()
    check(private_key_line(new_conf) == priv3 and "Jc = 5\n" in new_conf and "H1 = 1100\n" in new_conf and "H4 = 4400\n" in new_conf
          and f"PublicKey = {server_pub}\n" in new_conf, "the new configuration: the same device key, the new parameters")
    official_up(new_conf, view3["config"]["address"])
    r = wait("HTTP through the new configuration", lambda: (lambda s: s if s.startswith("200 ") else None)(far("hello.txt")), 60, 2)
    check(r == "200 6", "the new configuration works through the tunnel")
    r = far("blob", 30)
    check(r == f"200 {len(blob)}", f"2 MiB downloaded on the new configuration ({r})")
    api("POST", f"/api/v1/admin/peers/{conn3}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn3}", cust3)["status"] == "revoked", 60)
    sh("docker", "rm", "-f", OFFICIAL)
    shutil.rmtree(conf_dir)

    step("the Agent restarts on the new settings")
    sh("docker", "restart", AGENT)
    wait("the node to stay healthy", healthy, 60)
    time.sleep(35)  # one monitor round: a restore would happen now
    e = engine_in_sync(generation)
    check(e is not None and inbound_server(inbound["id"])["publicKey"] == server_pub, "after a restart the engine is still in sync")

    step("logs")
    logs = agent_logs()
    tok = open(os.path.join(WORK, f"{NODE}.token")).read().strip()
    check(tok not in logs and token not in logs and priv not in logs and priv2 not in logs
          and priv3.split(" = ", 1)[1] not in logs and srv_private_key(inbound["id"]) not in logs,
          "no panel token, enrolment token, device or server private key in the Agent's logs")
    errors = [l for l in logs.splitlines() if "level=ERROR" in l]
    check(not errors, f"no ERROR lines in the Agent's log ({len(errors)})")
    devices = [l for l in logs.splitlines() if "AmneziaWG device" in l]
    check(not devices, f"no AmneziaWG device failure reported ({len(devices)})")
    print("\n".join(l for l in logs.splitlines() if "level=WARN" in l)[:2000])

    print(f"\ne2e: {sum(1 for _, ok in results if ok)}/{len(results)} checks passed")


# --- E2E_ENGINE=awg: the direct AmneziaWG engine (Phase 1) -------------------

AWG_IFACE = "rvawg0"
# The engine's UDP port, in the node container's own network namespace (the
# host's UDP 51820 and its wg*/awg* interfaces are never touched).
AWG_PORT = 41820
AWG_V4 = "10.200.70.0/24"  # inside the Phase 1 fleet range 10.200.0.0/16
AWG_SOCK = f"/run/amneziawg/{AWG_IFACE}.sock"
AWG_HELPER = "/usr/local/libexec/routevpn/routevpn-awg-helper"
# The far network stands for the internet. The node's baseline (deploy/'s
# table inet routevpn_awg) drops tunnel traffic to private and special
# ranges, so it is a public range here: internal (Docker routes nothing out
# of it) and the test's own /24.
FAR_BASE = "11.251." + NET_BASE.split(".")[2]
FAR_NODE_IP, FAR_SINK_IP = f"{FAR_BASE}.10", f"{FAR_BASE}.30"
OFFICIAL2, OFFICIAL2_IP = f"{PREFIX}-awg2", f"{NET_BASE}.41"
# What one file system holds on a real node, as volumes the node's
# container (engine, helper) and the Agent's container share.
VOL_ETC, VOL_STATE, VOL_SOCK = f"{PREFIX}-etc", f"{PREFIX}-state", f"{PREFIX}-sock"
IPV6 = os.path.exists("/proc/sys/net/ipv6")


def in_node(*cmd, input=None, user="0", check_rc=True, node=None):
    """Runs cmd in the node's container (NODE unless node names another)."""
    return sh("docker", "exec", "-i", "-u", user, node or NODE, *cmd, input=input, check_rc=check_rc)


def node_put(path, content, mode, owner="root:root", node=None):
    """Writes a file in the node as install.sh does: whole, then renamed."""
    in_node("sh", "-c", 'umask 077; t=$(mktemp "$0.XXXXXX") && cat > "$t" && chown "$1" "$t" && chmod "$2" "$t" && mv -f "$t" "$0"',
            path, owner, mode, input=content, node=node)


# A UAPI client in perl (perl-base is in the node image: the helper needs
# it). The request comes on stdin; the reply ends with errno=N.
UAPI_PL = r'''use strict; use Socket qw(PF_UNIX SOCK_STREAM pack_sockaddr_un);
socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die "socket: $!\n";
connect($s, pack_sockaddr_un($ARGV[0])) or die "connect $ARGV[0]: $!\n";
my $req = do { local $/; <STDIN> };
while (length $req) { my $n = syswrite($s, $req); die "write: $!\n" unless defined $n; substr($req, 0, $n, ""); }
while (my $l = <$s>) { print $l; last if $l =~ /^errno=/; }
'''


def uapi(req, user="0", node=None):
    return in_node("perl", "-e", UAPI_PL, AWG_SOCK, input=req, user=user, node=node)


def b64_of_hex(h):
    return base64.b64encode(bytes.fromhex(h)).decode()


def engine_state(node=None):
    """The engine as `get` shows it. The private key is kept only to derive
    the public key and to look for it in the logs."""
    st = {"public_key": None, "private_hex": None, "listen_port": None, "params": {}, "peers": {}, "errno": None}
    peer = None
    for line in uapi("get=1\n\n", node=node).splitlines():
        k, _, v = line.partition("=")
        if k == "errno":
            st["errno"] = int(v)
        elif k == "public_key":
            peer = st["peers"].setdefault(b64_of_hex(v), {"allowed": [], "hs": 0, "rx": 0, "tx": 0})
        elif peer is not None:
            if k == "allowed_ip":
                peer["allowed"].append(v)
            elif k == "last_handshake_time_sec":
                peer["hs"] = int(v)
            elif k in ("rx_bytes", "tx_bytes"):
                peer[k[:2]] = int(v)
        elif k == "private_key":
            st["private_hex"] = v
            pub = X25519PrivateKey.from_private_bytes(bytes.fromhex(v)).public_key()
            st["public_key"] = base64.b64encode(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        elif k == "listen_port":
            st["listen_port"] = int(v)
        elif k:
            st["params"][k] = v
    if st["errno"] != 0:
        raise RuntimeError(f"get: errno={st['errno']}")
    return st


def engine_params_are(st, pairs):
    """The engine runs pairs (an absent parameter is 0)."""
    return all(st["params"].get(k.lower(), "0") == v for k, v in pairs)


def engine_pid(node=None):
    return in_node("pgrep", "-x", "amneziawg-go", node=node).strip()


def engine_in_sync_awg(admin, node_id, generation=None):
    e = engine_status(admin, node_id)
    if e and e["state"] == "in_sync" and (generation is None or e["applied_generation"] == generation):
        return e
    return None


def no_reconcile_pending(node_id):
    q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status IN ('pending', 'running') "
         f"AND payload->>'node_id' = '{node_id}'")
    wait("no reconciliation pending in the Core", lambda: core_sql(q) == "0", 90, 2)


def wait_periodic(node_id):
    """Lets this 15-minute bucket's periodic reconciliation finish first, so
    a repair after it comes from the Agent's drift report."""
    def done():
        if 900 - time.time() % 900 < 120:
            return None  # too close to the next bucket
        q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status = 'succeeded' AND payload->>'reason' = 'periodic' "
             f"AND payload->>'node_id' = '{node_id}' AND created_at >= date_bin('15 minutes', now(), 'epoch')")
        return int(core_sql(q)) > 0
    wait("this bucket's periodic reconciliation", done, 360, 3)


def official_up_awg(name, ip, conf):
    """The official client (amneziawg-go, awg-quick) in its own container on
    conf, as a Linux customer would bring it up."""
    if not IPV6 and "::/0" in conf:
        n = len(conf.splitlines())
        conf = conf.replace("AllowedIPs = 0.0.0.0/0, ::/0\n", "AllowedIPs = 0.0.0.0/0\n")
        check(len(conf.splitlines()) == n and "::/0" not in conf,
              "this kernel has no IPv6 (ipv6.disable=1): the configuration's IPv6 route is left out")
    conf_dir = os.path.join(WORK, name)
    sh("docker", "rm", "-f", name, check_rc=False)
    shutil.rmtree(conf_dir, ignore_errors=True)
    os.makedirs(conf_dir, mode=0o700)
    old = os.umask(0o077)
    try:
        with open(os.path.join(conf_dir, "awg0.conf"), "w") as f:
            f.write(conf)
    finally:
        os.umask(old)
    sh("docker", "run", "-d", "--name", name, "--network", NET, "--ip", ip, "--cap-add", "NET_ADMIN",
       "--device", "/dev/net/tun", "--security-opt", "systempaths=unconfined",
       *(["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"] if IPV6 else []),
       "-v", f"{conf_dir}:/etc/amnezia/amneziawg:ro", AWG_IMAGE,
       "sh", "-c", "awg-quick up awg0 && exec sleep infinity")
    wait(f"awg-quick in {name}", lambda: client_exec(name, "awg", "show", "awg0", "public-key").returncode == 0 or None, 30)


def client_exec(name, *cmd):
    return subprocess.run(["docker", "exec", name, *cmd], capture_output=True, text=True)


def far_via(name, path, max_time=10):
    return client_exec(name, "curl", "-s", "--max-time", str(max_time), "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                       f"http://{FAR_SINK_IP}:8000/{path}").stdout.strip()


def far_ok(name, path="hello.txt"):
    return (lambda s: s if s.startswith("200 ") else None)(far_via(name, path))


def client_handshake(name):
    hs = client_exec(name, "awg", "show", "awg0", "latest-handshakes").stdout.split()
    return int(hs[1]) if len(hs) == 2 else 0


def main_awg():
    os.makedirs(WORK, exist_ok=True)
    for f in ("deploy/routevpn-awg-helper.sh", "deploy/routevpn-awg.tmpfiles.conf"):
        if not os.path.isfile(f):
            raise SystemExit(f"e2e: E2E_ENGINE=awg needs {f} (the Phase 1 deploy files)")
    step("setup (awg): networks, the node with the pinned engine and its baseline, the HTTP sink")
    for c in (AGENT, OFFICIAL, OFFICIAL2, SINK, NODE):
        sh("docker", "rm", "-f", c, check_rc=False)
    for n in (NET, FAR):
        sh("docker", "network", "rm", n, check_rc=False)
    for v in (VOL_ETC, VOL_STATE, VOL_SOCK):
        sh("docker", "volume", "rm", "-f", v, check_rc=False)
    sh("docker", "network", "create", "--subnet", f"{NET_BASE}.0/24", NET)
    sh("docker", "network", "create", "--internal", "--subnet", f"{FAR_BASE}.0/24", FAR)
    os.makedirs(os.path.join(WORK, "www"), exist_ok=True)
    blob = os.urandom(2 * 1024 * 1024)
    with open(os.path.join(WORK, "www", "blob"), "wb") as f:
        f.write(blob)
    with open(os.path.join(WORK, "www", "hello.txt"), "w") as f:
        f.write("hello\n")
    sh("docker", "run", "-d", "--name", SINK, "--network", FAR, "--ip", FAR_SINK_IP, "-v", f"{WORK}/www:/www:ro",
       "python:3.13-alpine", "python", "-m", "http.server", "8000", "-d", "/www")
    # The node: rv-supervise runs the engine as routevpn-awg@rvawg0.service
    # does (helper check as root, the engine as routevpn-awg with
    # CAP_NET_ADMIN only, helper ifup), once the files below are in place.
    sh("docker", "run", "-d", "--name", NODE, "--network", NET, "--ip", NODE_IP, "--cap-add", "NET_ADMIN",
       "--device", "/dev/net/tun", "--security-opt", "systempaths=unconfined",
       "-v", f"{VOL_ETC}:/etc/routevpn-agent", "-v", f"{VOL_STATE}:/var/lib/routevpn-agent", "-v", f"{VOL_SOCK}:/run/amneziawg",
       "--entrypoint", "sh", ENGINE_IMAGE, "-c", f"while [ ! -e /run/rv-go ]; do sleep 0.2; done; exec rv-supervise {AWG_IFACE}")
    sh("docker", "network", "connect", f"{PROJECT}_agents", NODE)
    sh("docker", "network", "connect", "--ip", FAR_NODE_IP, FAR, NODE)
    # What install.sh --engine awg lays out (Debian makes /dev/net/tun 0666;
    # some Docker hosts pass it as 0600).
    in_node("chmod", "0666", "/dev/net/tun")
    sh("docker", "cp", "deploy/routevpn-awg-helper.sh", f"{NODE}:{AWG_HELPER}")
    sh("docker", "cp", "deploy/routevpn-awg.tmpfiles.conf", f"{NODE}:/usr/lib/tmpfiles.d/routevpn-awg.conf")
    in_node("sh", "-c", f"chown root:root {AWG_HELPER} /usr/lib/tmpfiles.d/routevpn-awg.conf && chmod 0755 {AWG_HELPER}"
            " && chmod 0644 /usr/lib/tmpfiles.d/routevpn-awg.conf"
            " && chown root:routevpn-agent /etc/routevpn-agent && chmod 0750 /etc/routevpn-agent"
            " && chown root:root /etc/routevpn-agent/awg && chmod 0755 /etc/routevpn-agent/awg"
            " && chown routevpn-agent:routevpn-agent /var/lib/routevpn-agent && chmod 0700 /var/lib/routevpn-agent")
    uplink = in_node("ip", "-o", "-4", "addr", "show", "to", f"{FAR_NODE_IP}/32").split()[1]
    node_put("/etc/routevpn-agent/awg/netbase.conf", f"UPLINK4={uplink}\n", "0644")
    node_put(f"/etc/routevpn-agent/awg/{AWG_IFACE}.conf", f"LISTEN_PORT={AWG_PORT}\nIPV4_SUBNET={AWG_V4}\nMTU=1420\n", "0644")
    in_node(AWG_HELPER, "netbase", "up")
    in_node("touch", "/run/rv-go")
    mode = wait("the engine's UAPI socket", lambda: in_node("sh", "-c", f'[ -S {AWG_SOCK} ] && stat -c "%U:%G %a" {AWG_SOCK}',
                                                           check_rc=False).strip() or None, 30, 0.5)
    check(mode == "routevpn-awg:routevpn-uapi 660", f"the engine runs, its socket {mode} (0660 routevpn-awg:routevpn-uapi)")
    check("chain from_customer" in in_node("nft", "list", "table", "inet", "routevpn_awg"), "the baseline table inet routevpn_awg is loaded")
    st = engine_state()
    check(st["private_hex"] is None and not st["peers"], "a new engine: no key and no peer until the Agent sets it up")

    step("Core: superadmin, engine settings, node, enrolment token")
    admin = admin_session()
    # The engine starts without a key and without settings; the Core's
    # settings are what it runs (ADR-0035). The test saves its own first, so
    # the Core generates the node's key and the Agent pushes both. (Adopting
    # an awg node's own key is not covered here.)
    save_settings(admin, BASE_PARAMS)
    key_source = "generated"
    region = "sg-e2e" + secrets.token_hex(3)
    node_id = api("POST", "/api/v1/admin/nodes", admin, {"name": "agent-awg-" + region, "country_code": "SG", "city": "Singapore",
                  "region_code": region, "public_host": NODE_IP, "vpn_port": AWG_PORT, "max_peers": 100,
                  "bandwidth_mbps": 1000})["id"]
    # No IP pool yet: AWG_V4 lies in the IPv4 fleet range 10.200.0.0/16, and
    # the Core accepts a pool there only for a node whose heartbeat reports
    # the awg engine backend (its ipam checkFleetPoolPrefix; a 422 on
    # "cidr" before). The pool follows the node's first heartbeat below.
    token = api("POST", f"/api/v1/admin/nodes/{node_id}/enrolment-token", admin)["token"]

    step("Agent (ENGINE_BACKEND=awg): check, enrol, run")
    # Laid out as install.sh --engine awg does: /etc/routevpn-agent
    # root:routevpn-agent 0750, agent.conf 0640, the state the Agent's own.
    with open(os.path.join(CORE_DIR, "secrets/pki/root/root.crt")) as f:
        node_put("/etc/routevpn-agent/core-ca.pem", f.read(), "0644")
    node_put("/etc/routevpn-agent/agent.conf", "CORE_ADDR=nodegw:9443\nCORE_CA_FILE=/etc/routevpn-agent/core-ca.pem\n"
             f"ENGINE_BACKEND=awg\nAWG_ENGINES=default={AWG_IFACE}\n"
             "HANDSHAKE_INTERVAL=5s\nUSAGE_INTERVAL=10s\nDRIFT_INTERVAL=30s\nLOG_LEVEL=info\n", "0640", "root:routevpn-agent")
    node_put("/etc/routevpn-agent/token", token + "\n", "0600", "routevpn-agent:routevpn-agent")
    # The Agent as under systemd: its own user, in routevpn-uapi (Docker
    # takes the supplementary groups from the image's /etc/group), no
    # capability, the sockets read-only (ProtectSystem=strict). nocopy:
    # Docker fills an empty volume from the image on every mount, owner and
    # mode included, which would undo the chown of the state directory.
    agent_args = ["-u", "routevpn-agent", "--network", f"container:{NODE}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                  "-v", f"{VOL_ETC}:/etc/routevpn-agent:ro,nocopy", "-v", f"{VOL_STATE}:/var/lib/routevpn-agent:nocopy",
                  "-v", f"{VOL_SOCK}:/run/amneziawg:ro,nocopy", "-v", f"{AGENT_BIN}:/usr/local/bin/routevpn-agent:ro",
                  "--entrypoint", "/usr/local/bin/routevpn-agent", ENGINE_IMAGE]
    run = ["docker", "run", "--rm", *agent_args]
    out = subprocess.run(run + ["check", "--config", "/etc/routevpn-agent/agent.conf"], capture_output=True, text=True)
    print(out.stdout + out.stderr)
    check("AmneziaWG engines" in out.stdout and "engine user routevpn-awg" in out.stdout
          and f'engine "default": {AWG_IFACE}, UDP port {AWG_PORT}, {AWG_V4}, no IPv6, MTU 1420' in out.stdout
          and "node gateway nodegw:9443: TLS 1.3" in out.stdout, "routevpn-agent check: engine, users, socket and gateway")
    out = subprocess.run(run + ["enroll", "--config", "/etc/routevpn-agent/agent.conf", "--token-file", "/etc/routevpn-agent/token"],
                         capture_output=True, text=True)
    if out.returncode != 0 or node_id not in out.stdout:
        print(out.stdout + out.stderr)
    check(out.returncode == 0 and node_id in out.stdout, f"enrolled as node {node_id}")
    in_node("rm", "/etc/routevpn-agent/token")
    again = subprocess.run(run + ["enroll", "--config", "/etc/routevpn-agent/agent.conf", "--token-file", "/dev/null"],
                           capture_output=True, text=True)
    check(again.returncode != 0 and "already enrolled" in again.stderr, "a second enrolment is refused without --force")
    sh("docker", "rm", "-f", AGENT, check_rc=False)
    sh("docker", "run", "-d", "--name", AGENT, *agent_args, "run", "--config", "/etc/routevpn-agent/agent.conf")

    # The pool once the Core has the node's engine backend (system.engine_backend,
    # written by every heartbeat): the Agent needs no pool to report or to
    # become healthy, and the Core places peers only once the pool equals
    # the engine's subnet.
    def reports_awg():
        return (api("GET", f"/api/v1/admin/nodes/{node_id}", admin).get("system") or {}).get("engine_backend") == "awg"
    wait("the node's first heartbeat to report the awg engine backend", reports_awg, 60)
    check(True, "the node's heartbeat reports engine_backend awg")
    api("PUT", f"/api/v1/admin/nodes/{node_id}/engines/default/ip-pools/ipv4", admin, {"cidr": AWG_V4})
    check(True, f"the Core accepts the IP pool {AWG_V4} (inside the fleet range) after that heartbeat")

    def healthy():
        n = api("GET", f"/api/v1/admin/nodes/{node_id}", admin)
        return n if n.get("health") == "healthy" and n.get("engine") else None
    n = wait("the node to become healthy with its engine reported", healthy, 60)
    eng = n["engine"]
    check(eng.get("ipv4_subnet") == AWG_V4 and not eng.get("ipv6_subnet") and eng.get("listen_port") == AWG_PORT,
          f"the Core holds the engine as reported: {eng.get('ipv4_subnet')} {eng.get('ipv6_subnet')} port {eng.get('listen_port')}")

    step("the engine runs the Core's key and settings")
    e = wait("the node's engine to be in sync with the Core", lambda: engine_in_sync_awg(admin, node_id), 90, 2)
    check(e["managed"] and e["connected"] and e["key_source"] == key_source,
          f"the engine is managed by the Core, its key {e['key_source']} (expected {key_source})")
    st = engine_state()
    server_pub = st["public_key"]
    check(server_pub is not None and engine_params_are(st, BASE_PARAMS), f"the Agent put a key and the Core's settings into the engine ({st['params']})")
    bound = in_node("sh", "-c", f"grep -ci ':{AWG_PORT:04X} ' /proc/net/udp /proc/net/udp6 2>/dev/null || true")
    print(f"  (the engine's get reports listen_port {st['listen_port']}; UDP {AWG_PORT} in /proc/net/udp*: {bound.split()})")
    reported = {p["key"]: p["value"] for p in api("GET", f"/api/v1/admin/nodes/{node_id}", admin)["engine"]["params"]}
    check(reported == reported_form(BASE_PARAMS), f"the engine reports the test's parameters ({reported})")
    api("POST", f"/api/v1/admin/nodes/{node_id}/enable", admin)

    # The path is what the node actually does, not what it can do: an Agent
    # with revision sync (peersync.v1, the Core's ADR-0048 Phase 2) joins it
    # only when the Core's gateway has NODE_SYNC_ENABLED on, and then has a
    # vpn_node_sync row. A sync node is reconciled by its Agent, not by the
    # Core (no periodic, peer_drift or engine_restarted reconciliation): the
    # steps below expect the same outcomes either way. CI runs this leg with
    # the switch off: the mailbox path, with a peersync.v1-capable Agent.
    def sync_rows():
        return core_sql(f"SELECT count(*) FROM vpn_node_sync WHERE node_id = '{node_id}'")
    capable = "peersync.v1" in (api("GET", f"/api/v1/admin/nodes/{node_id}", admin).get("capabilities") or [])
    # The gateway joins a node on the first sync_status of its stream, long
    # before the node is healthy and in sync; 15 s is ample.
    synced = capable and bool(wait_or_none(lambda: sync_rows() == "1", 15, 1))
    check(True, "the node is on revision sync" if synced else
          f"the node is on the mailbox path ({'peersync.v1-capable Agent, the Core did not join it' if capable else 'no peersync.v1'})")

    step("a customer connects a device; the official client on the configuration as issued")
    cust, cust_id = customer()
    plan = api("POST", "/api/v1/admin/plans", admin, {"code": "e2e-awg-" + secrets.token_hex(3), "name": "Agent awg e2e",
                                                     "duration_days": 30, "device_limit": 2})["id"]
    api("POST", "/api/v1/admin/subscriptions", admin, {"user_id": cust_id, "plan_id": plan})
    priv, pub = keypair()
    dev = api("POST", "/api/v1/devices", cust, {"name": "Laptop", "platform": "linux", "public_key": pub})["id"]
    conn_id = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust, {"device_id": dev, "region_code": region}), 60, 2)["id"]
    view = wait("the connection to become active", lambda: (lambda v: v if v["status"] == "active" else None)(
        api("GET", f"/api/v1/vpn/connections/{conn_id}", cust)), 60)
    cfg = view["config"]
    addr1 = AWG_V4.rsplit(".", 1)[0] + ".2/32"
    check(cfg["address"] == addr1 and cfg["endpoint"] == f"{NODE_IP}:{AWG_PORT}" and cfg["server_public_key"] == server_pub
          and "PrivateKey" not in cfg["text"] and "Jc = 4" in cfg["text"], f"configuration: {cfg['address']} via {cfg['endpoint']}")
    # Active means applied: the Agent answers after the engine's read-back.
    peers = engine_state()["peers"]
    check(set(peers) == {pub} and peers[pub]["allowed"] == [addr1], "the peer is in the engine exactly, when the Core says active")
    official_up_awg(OFFICIAL, OFFICIAL_IP, cfg["text"].replace("[Interface]\n", f"[Interface]\nPrivateKey = {priv}\n", 1))
    addrs = client_exec(OFFICIAL, "ip", "-o", "addr", "show", "dev", "awg0").stdout
    check(f"inet {addr1} " in addrs, f"awg-quick brought the configuration up with its address ({addr1})")
    dns = client_exec(OFFICIAL, "cat", "/run/resolvconf-awg0").stdout
    check(all(f"nameserver {d}" in dns for d in cfg["dns"]), "awg-quick handed the configuration's DNS servers to resolvconf")
    r = wait("HTTP through the official client's tunnel", lambda: far_ok(OFFICIAL), 60, 2)
    check(r == "200 6", "HTTP through the tunnel to an address beyond the node (NAT to its uplink)")
    check(client_handshake(OFFICIAL) > 0 and engine_state()["peers"][pub]["hs"] > 0, "the official client and the engine completed a handshake")
    r = far_via(OFFICIAL, "blob", 30)
    rx = client_exec(OFFICIAL, "awg", "show", "awg0", "transfer").stdout.split()
    check(r == f"200 {len(blob)}" and len(rx) == 3 and int(rx[1]) >= len(blob),
          f"2 MiB downloaded through the tunnel ({r}; received {rx[1] if len(rx) == 3 else '?'} bytes)")

    sessions = wait("the Core to record the session from the Agent's handshake report",
                    lambda: (lambda s: s if isinstance(s, list) and s else None)(api("GET", "/api/v1/vpn/sessions", cust)), 60, 2)
    check(len(sessions) >= 1, f"session recorded ({len(sessions)})")
    # to_jsonb: a Core without the column (before its ADR-0058) is not an error.
    origin = core_sql("SELECT CASE WHEN to_jsonb(s) ? 'first_ip' THEN coalesce(to_jsonb(s)->>'first_ip', 'none') ELSE 'no column' END "
                      f"FROM vpn_sessions s WHERE user_id = '{cust_id}' ORDER BY started_at LIMIT 1")
    if origin == "no column":
        print("  SKIP  the address the device connects from: this Core does not keep it yet (ADR-0058)", flush=True)
    else:
        check(origin == OFFICIAL_IP, f"the session has the address the client connects from ({origin})")

    def usage():
        u = api("GET", "/api/v1/usage", cust)
        return u if sum(d["tx_bytes"] for d in u.get("daily") or []) >= len(blob) else None
    u = wait("the Core to account the downloaded bytes", usage, 90, 3)
    rx_u, tx_u = sum(d["rx_bytes"] for d in u["daily"]), sum(d["tx_bytes"] for d in u["daily"])
    check(tx_u >= len(blob) and rx_u < tx_u, f"usage: tx {tx_u} bytes to the client (>= 2 MiB), rx {rx_u} from it: directions right")

    step("a second device connects and is revoked: the first device's session is not disturbed")
    # A fresh session first, so that the step ends well before the 120 s
    # rekey (a new handshake would then say nothing).
    official_up_awg(OFFICIAL, OFFICIAL_IP, cfg["text"].replace("[Interface]\n", f"[Interface]\nPrivateKey = {priv}\n", 1))
    wait("the first device's tunnel", lambda: far_ok(OFFICIAL), 60, 2)
    first = engine_state()["peers"][pub]
    t0, hs_client = time.time(), client_handshake(OFFICIAL)
    dev2 = api("POST", "/api/v1/devices", cust, {"name": "Phone", "platform": "android"})
    check(dev2.get("private_key_stored") is True, "a device registered without a public key: the Core generated and keeps its key (ADR-0034)")
    conn2 = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust, {"device_id": dev2["id"], "region_code": region}), 60, 2)["id"]
    wait("the second connection to become active", lambda: api("GET", f"/api/v1/vpn/connections/{conn2}", cust)["status"] == "active", 60, 0.5)
    conf2 = api("GET", f"/api/v1/devices/{dev2['id']}/config", cust)["text"]
    priv2 = next(line.split(" = ", 1)[1] for line in conf2.splitlines() if line.startswith("PrivateKey = "))
    pub2 = base64.b64encode(X25519PrivateKey.from_private_bytes(base64.b64decode(priv2)).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    addr2 = AWG_V4.rsplit(".", 1)[0] + ".3/32"
    peers = engine_state()["peers"]
    check(set(peers) == {pub, pub2} and peers[pub2]["allowed"] == [addr2], f"the second peer is in the engine when active ({addr2})")
    check(far_via(OFFICIAL, "hello.txt", 5) == "200 6", "the first device's tunnel passes traffic at once (no session reset)")
    official_up_awg(OFFICIAL2, OFFICIAL2_IP, conf2)
    r = wait("HTTP through the second device's tunnel", lambda: far_ok(OFFICIAL2), 60, 2)
    check(r == "200 6", "the second device's configuration (with its Core-held key) works")
    api("POST", f"/api/v1/admin/peers/{conn2}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn2}", cust)["status"] == "revoked", 60, 0.5)
    check(set(engine_state()["peers"]) == {pub}, "revoked: the second peer is gone from the engine")
    check_revoked(lambda t: far_via(OFFICIAL2, "hello.txt", t), "the second device's tunnel no longer passes traffic")
    now = engine_state()["peers"][pub]
    took = time.time() - t0
    check(took < 100, f"the step ended {took:.0f} s after the first device's handshake (< 100 s: before any rekey)")
    check(far_via(OFFICIAL, "hello.txt", 5) == "200 6" and now["hs"] == first["hs"] and client_handshake(OFFICIAL) == hs_client
          and now["rx"] >= first["rx"] and now["tx"] >= first["tx"],
          "the first device: the same session throughout (handshake unchanged on both ends, counters not reset)")
    sh("docker", "rm", "-f", OFFICIAL2)

    step("drift: a managed peer removed from the engine by hand comes back")
    no_reconcile_pending(node_id)
    if not synced:
        wait_periodic(node_id)
    mark = len(agent_log_lines())
    uapi(f"set=1\npublic_key={base64.b64decode(pub).hex()}\nremove=true\n\n")
    check(pub not in engine_state()["peers"], "peer removed by hand")
    wait("the Agent to report the drift", lambda: any("peers drifted" in line for line in agent_log_lines()[mark:]), 90, 2)
    check(True, "the Agent detected the drift and reported it")
    peer = wait("the peer to be restored", lambda: engine_state()["peers"].get(pub), 90, 2)
    check(peer["allowed"] == [addr1], "peer restored with its address")
    wait("the tunnel after the repair", lambda: far_ok(OFFICIAL), 60, 2)
    check(True, "tunnel works again")

    step("the engine is killed: it starts again empty and the Agent restores it")
    no_reconcile_pending(node_id)
    since = core_sql("SELECT clock_timestamp()")
    pid = engine_pid()
    in_node("pkill", "-KILL", "-x", "amneziawg-go")
    killed = time.time()
    st = wait("the engine to be restored", lambda: (lambda s: s if pid != engine_pid() and s["public_key"] == server_pub
                                                    and pub in s["peers"] else None)(engine_state()), 60, 0.2)
    check(engine_params_are(st, BASE_PARAMS) and st["peers"][pub]["allowed"] == [addr1] and set(st["peers"]) == {pub},
          f"a new engine process with the same key, settings and peer, {time.time() - killed:.1f} s after the kill")
    q = ("SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND status = 'succeeded' AND payload->>'reason' = 'engine_restarted' "
         f"AND payload->>'node_id' = '{node_id}' AND created_at >= '{since}'")
    if not synced:
        wait("the Core's engine_restarted reconciliation", lambda: int(core_sql(q)) > 0, 90, 2)
        check(True, "the Agent reported the restart and the Core reconciled")
    wait("the tunnel after the engine restart", lambda: far_ok(OFFICIAL), 60, 2)
    check(True, "tunnel works again after the engine restart")
    if synced:
        check(core_sql(q.replace("status = 'succeeded'", "true")) == "0",
              "revision sync: the Agent restored the engine from its store, without a Core reconciliation")

    step("the Agent restarts and leaves the engine alone")
    no_reconcile_pending(node_id)
    pid, before = engine_pid(), engine_state()["peers"][pub]
    sh("docker", "restart", AGENT)
    wait("the node to stay healthy", healthy, 60)
    wait("the engine to be in sync again", lambda: engine_in_sync_awg(admin, node_id), 90, 2)
    after = engine_state()["peers"][pub]
    check(engine_pid() == pid and after["rx"] >= before["rx"] and after["tx"] >= before["tx"],
          "the same engine process and the same peer (counters not reset) after the Agent restart")
    check(far_via(OFFICIAL, "hello.txt", 5) == "200 6", "the tunnel passes traffic at once")

    step("revoking the connection removes the peer")
    api("POST", f"/api/v1/admin/peers/{conn_id}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn_id}", cust)["status"] == "revoked", 60, 0.5)
    check(not engine_state()["peers"], "the peer is gone from the engine when the Core says revoked")
    check_revoked(lambda t: far_via(OFFICIAL, "hello.txt", t), "the revoked device's tunnel no longer passes traffic")
    sh("docker", "rm", "-f", OFFICIAL)

    step("engine settings: an administrator changes them, the engine follows")
    cust3, cust3_id = customer()
    cust3_email = api("GET", "/api/v1/profile", cust3)["email"]
    api("POST", "/api/v1/admin/subscriptions", admin, {"user_id": cust3_id, "plan_id": plan})
    dev3 = api("POST", "/api/v1/devices", cust3, {"name": "Phone", "platform": "android"})["id"]
    conn3 = wait("an eligible server", lambda: api("POST", "/api/v1/vpn/connect", cust3, {"device_id": dev3, "region_code": region}), 60, 2)["id"]
    wait("the connection to become active", lambda: api("GET", f"/api/v1/vpn/connections/{conn3}", cust3)["status"] == "active", 60)
    old_conf = api("GET", f"/api/v1/devices/{dev3}/config", cust3)["text"]
    priv3 = next((line for line in old_conf.splitlines() if line.startswith("PrivateKey = ")), None)
    check(priv3 is not None and "Jc = 4\n" in old_conf and f"PublicKey = {server_pub}\n" in old_conf,
          "the device's complete configuration on the current settings")
    official_up_awg(OFFICIAL, OFFICIAL_IP, old_conf)
    check(wait("HTTP through the old configuration", lambda: far_ok(OFFICIAL), 60, 2) == "200 6", "the old configuration works")
    impact = api("POST", "/api/v1/admin/vpn/settings/preview", admin, {"params": param_list(NEW_PARAMS)})
    check(not impact["unchanged"] and impact["affected_peers"] >= 1, f"the preview counts the affected connections ({impact['affected_peers']})")
    base = vpn_settings(admin)["settings"]["generation"]
    saved_at = time.time()
    generation, _ = save_settings(admin, NEW_PARAMS)
    check(generation == base + 1, f"settings saved as generation {generation}")
    e = wait("the engine to apply the new settings", lambda: engine_in_sync_awg(admin, node_id, generation), 120, 1)
    check(e["applied_generation"] == generation, f"the engine is in sync at generation {generation} ({time.time() - saved_at:.1f} s after the save)")
    st = engine_state()
    check(st["public_key"] == server_pub and engine_params_are(st, NEW_PARAMS), f"the engine runs the new parameters with the same key ({st['params']})")
    reported = {p["key"]: p["value"] for p in api("GET", f"/api/v1/admin/nodes/{node_id}", admin)["engine"]["params"]}
    check(reported == reported_form(NEW_PARAMS), "the engine reports the new parameters to the Core")
    check_revoked(lambda t: far_via(OFFICIAL, "hello.txt", t), "the old configuration no longer passes traffic", stop_within=30)
    wait("the e-mail asking the customer to download the configuration again",
         lambda: "Download your RouteVPN configuration again" in mail_subjects(cust3_email), 60, 2)
    check(True, "the affected customer was e-mailed")
    new_conf = api("GET", f"/api/v1/devices/{dev3}/config", cust3)["text"]
    check(priv3 in new_conf.splitlines() and "Jc = 5\n" in new_conf and "H4 = 4400\n" in new_conf and f"PublicKey = {server_pub}\n" in new_conf,
          "the new configuration: the same device key, the new parameters")
    official_up_awg(OFFICIAL, OFFICIAL_IP, new_conf)
    check(wait("HTTP through the new configuration", lambda: far_ok(OFFICIAL), 60, 2) == "200 6", "the new configuration works")
    r = far_via(OFFICIAL, "blob", 30)
    check(r == f"200 {len(blob)}", f"2 MiB downloaded on the new configuration ({r})")
    api("POST", f"/api/v1/admin/peers/{conn3}/revoke", admin)
    wait("the connection to be revoked", lambda: api("GET", f"/api/v1/vpn/connections/{conn3}", cust3)["status"] == "revoked", 60)
    sh("docker", "rm", "-f", OFFICIAL)

    step("logs")
    check(sync_rows() == ("1" if synced else "0"),
          f"the node stayed on the {'revision sync' if synced else 'mailbox'} path throughout")
    logs = agent_logs()
    r = subprocess.run(["docker", "logs", NODE], capture_output=True, text=True)
    node_logs = r.stdout + r.stderr
    server_hex = engine_state()["private_hex"]
    keys = [priv, priv2, priv3.split(" = ", 1)[1], b64_of_hex(server_hex)]
    forms = [token] + keys + [base64.b64decode(k).hex() for k in keys]
    check(not any(s in logs or s in node_logs for s in forms),
          "no enrolment token, device or server private key (base64 or hex) in the Agent's or the engine's logs")
    check(OFFICIAL_IP not in logs, "the address the client connects from is not in the Agent's log")
    errors = [line for line in logs.splitlines() if "level=ERROR" in line]
    check(not errors, f"no ERROR lines in the Agent's log ({len(errors)})")
    print("\n".join(line for line in logs.splitlines() if "level=WARN" in line)[:2000])

    print(f"\ne2e (awg): {sum(1 for _, ok in results if ok)}/{len(results)} checks passed")


if __name__ == "__main__":
    if ENGINE == "awg2":
        raise SystemExit("e2e: E2E_ENGINE=awg2 is test/e2e/two_nodes.py (run.sh starts it)")
    try:
        main_awg() if ENGINE == "awg" else main()
    except BaseException:
        # The containers are removed below: show the Agent's log first.
        r = subprocess.run(["docker", "logs", "--tail", "80", AGENT], capture_output=True, text=True)
        print(f"\n--- the Agent's last log lines ({AGENT}) ---\n{r.stdout}{r.stderr}", flush=True)
        if ENGINE == "awg":
            r = subprocess.run(["docker", "logs", "--tail", "40", NODE], capture_output=True, text=True)
            print(f"\n--- the node's last log lines ({NODE}: rv-supervise, helper, engine) ---\n{r.stdout}{r.stderr}", flush=True)
        raise
    finally:
        if os.environ.get("E2E_KEEP") != "1":
            for c in (AGENT, CLIENT, OFFICIAL, OFFICIAL2, SINK, NODE):
                subprocess.run(["docker", "rm", "-f", c], capture_output=True)
            for n in (NET, FAR):
                subprocess.run(["docker", "network", "rm", n], capture_output=True)
            if ENGINE == "awg":
                for v in (VOL_ETC, VOL_STATE, VOL_SOCK):
                    subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True)
        # run.sh removes the work directory next, as the caller, who cannot
        # remove the Agent's directories (as_root). They go with E2E_KEEP=1
        # too, like the rest of the work directory.
        if any(os.path.lexists(d) for d in AGENT_DIRS):
            as_root("rm", "-rf", *AGENT_DIRS)
