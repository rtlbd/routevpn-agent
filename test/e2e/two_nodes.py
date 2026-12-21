#!/usr/bin/env python3
"""End-to-end test of the Core's revision sync (ADR-0048 Phase 2) with two
real Agents on the direct AmneziaWG engine, in two regions, against one
Core (E2E_ENGINE=awg2; test/e2e/run.sh starts it).

    E2E_ENGINE=awg2 make test-e2e

Topology (Docker), per node X in a, b:
  <prefix>-X-node    the engine image (test/awg/engine-image.sh) with the
                     deploy/ helper and baseline, rv-supervise standing in for
                     systemd; on the test network (<E2E_NET>.10 and .11) and
                     the Core's agents network
  <prefix>-X-agent   this checkout's Agent (ENGINE_BACKEND=awg) in the node's
                     network namespace, as routevpn-agent in routevpn-uapi,
                     as in main_awg (run.py)
  volumes <prefix>-X-etc, -X-state, -X-sock

What it proves, reading the engines through UAPI and the Core's database:
  * both nodes advertise peersync.v1 and are on the sync path: a
    vpn_node_sync row each, durable_revision catching up with
    desired_revision, sealed priority-1 removes in vpn_node_changes, and no
    peer or reconcile command through the mailbox after the join, so the
    test cannot pass on the legacy path;
  * (i) one customer with a device on each node is suspended: both keys are
    gone from both engines within 15 s of the API's answer, and the Core's
    vpn_peers.revoked_at is within 15 s of the suspension's commit (ADR-0048
    owner decision 8); revoked_at - revoke_requested_at is recorded;
  * (ii) a burst: E2E_BURST_DEVICES (default 1000) devices, alternately on
    A and B, then all of their accounts suspended at once, the same
    objective for every account;
  * (iii) each node's permanent probe peer (ADR-0039) stays in the engine
    through the deltas, an Agent restart (which resumes from its cursor, no
    snapshot), a store restored from an old copy (a cursor_regressed
    snapshot, which must not leave revoked keys in the engine) and a deleted
    agent.db (a new store: a full snapshot, no revoked key comes back);
  * engine drift on a sync node is repaired by the Agent itself within
    120 s (DRIFT_INTERVAL=30s): a key added by hand goes, a probe peer
    removed by hand comes back;
  * with E2E_FLEET=1 (CI's awg2 leg; ADR-0048 Phase 3), two more awg nodes c
    and d (<E2E_NET>.12 and .13, two more regions) whose one engine
    "default" is the fleet range 10.200.0.0/16: they advertise
    fleet_address.v1, have no IP pool and their probe peers get
    10.200.255.254; opted in by the admin API, they become usable once
    they have been in revision sync for the Core's FleetSyncHold (10 min,
    waited for, never backdated). A device's first connect in c's region
    allocates its fleet address and is installed on both nodes; a connect
    in d's region and again in c's region returns the same address and the
    installation on that node (two fleet rows, no session row); the
    profile (GET /devices/{id}/network) lists both servers; a renewal
    (subscription extended) moves generation and not_after on both nodes
    while the key never leaves either engine; a device deleted and an
    account suspended leave both engines within 15 s; node d opted out
    loses its installations (node_drained) while node c keeps them. The
    nodes are then decommissioned, before the rollback.
  * with E2E_SYNC_ROLLBACK=1 (CI's awg2 leg), the rollback switch: the
    Core's nodegw recreated with NODE_SYNC_ENABLED=false, both nodes leave
    revision sync and are reconciled through the mailbox, a device is
    provisioned and revoked through the mailbox, nothing else is in the
    engines; nodegw is recreated with its former value afterwards.

The IP pools of nodes a and b (inside the fleet range) are set after each
node's first heartbeat: the Core accepts a pool that overlaps 10.200.0.0/16
only for a node that reports the awg engine backend.

The Core's node gateway must run with NODE_SYNC_ENABLED=true (the rollout
switch, off by default; the Core's .env has false, so export it before
starting the Core stack): the test checks this first. E2E_FLEET=1 also
needs the Core's api and worker with VPN_FLEET_MODE=all (checked too).

The Core's limits are kept, not lifted: an account may register 10 devices
an hour (devices.register.user) and a plan allows at most 100
(plans_device_limit_range), so the burst uses accounts of 10 devices each,
created by the admin API with a password and a free plan; every request
goes through Nginx at most E2E_API_RATE (default 15) per second, and a 429
is retried after its Retry-After.

The Core's worker must have a probe URL (NODE_PROBE_URL or PUBLIC_URL), or
it never makes a probe peer; the probe itself cannot complete here (the
worker cannot reach the nodes), which does not matter: the peer is
installed before the handshake. It passes only once the Core's gateway and
the Agent speak revision sync (ADR-0048 tasks 2.4 and 2.5).
"""
import concurrent.futures
import ipaddress
import json
import math
import os
import secrets
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# python3 -I leaves the script's directory off sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run as e2e  # noqa: E402  (the shared helpers; run.py's main() does not run)
from run import check, core_sql, keypair, sh, step, wait  # noqa: E402

PREFIX, NET_BASE, NET = e2e.PREFIX, e2e.NET_BASE, e2e.NET
IFACE, PORT, SOCK, HELPER = e2e.AWG_IFACE, e2e.AWG_PORT, e2e.AWG_SOCK, e2e.AWG_HELPER
BURST = int(os.environ.get("E2E_BURST_DEVICES", "1000"))
SYNC_ROLLBACK = os.environ.get("E2E_SYNC_ROLLBACK") == "1"
FLEET = os.environ.get("E2E_FLEET") == "1"
# The Core's IPv4 fleet range (migration 00050: fixed), the probe address
# of a fleet engine (ipam.ProbeAddress, provisioning/probepeers.go) and
# FleetSyncHold (provisioning/fleetnodes.go), in seconds.
FLEET_V4, FLEET_PROBE, FLEET_SYNC_HOLD = "10.200.0.0/16", "10.200.255.254/32", 600
LIVE = ("provisioning", "active")
PARSE_TRUE = {"1", "t", "T", "TRUE", "true", "True"}  # Go's strconv.ParseBool, as the Core's config reads it
PER_USER = 10  # devices.register.user: 10 devices an hour per account
OBJECTIVE = 15.0  # ADR-0048 owner decision 8, seconds
STATE = "/var/lib/routevpn-agent"
OLD_DB = f"{STATE}/agent.db.e2e-old"
RESULTS = os.path.join(".e2e-work", "awg2-results.json")
measured = {}

if BURST < 2:
    raise SystemExit("e2e: E2E_BURST_DEVICES must be at least 2 (one device on each node)")


class Node:
    def __init__(self, tag, ip, subnet, country, city):
        self.tag, self.ip, self.subnet, self.country, self.city = tag, ip, subnet, country, city
        self.name, self.agent = f"{PREFIX}-{tag}-node", f"{PREFIX}-{tag}-agent"
        self.vols = (f"{PREFIX}-{tag}-etc", f"{PREFIX}-{tag}-state", f"{PREFIX}-{tag}-sock")
        self.region = f"{country.lower()}-e2e{tag}{secrets.token_hex(3)}"
        self.id = self.joined_at = self.probe_id = self.probe_pub = None
        # A fleet node: its one engine is the fleet range; no IP pool.
        self.fleet = subnet == FLEET_V4

    def x(self, *cmd, **kw):
        return e2e.in_node(*cmd, node=self.name, **kw)

    def put(self, path, content, mode, owner="root:root"):
        e2e.node_put(path, content, mode, owner, node=self.name)

    def state(self):
        return e2e.engine_state(self.name)

    def peers(self):
        return set(self.state()["peers"])

    def logs(self, container=None):
        r = subprocess.run(["docker", "logs", container or self.agent], capture_output=True, text=True)
        return r.stdout + r.stderr


# Two /22s in the fleet range: room for the burst's half and the probe
# address on each node.
A = Node("a", f"{NET_BASE}.10", "10.200.72.0/22", "SG", "Singapore")
B = Node("b", f"{NET_BASE}.11", "10.200.76.0/22", "DE", "Frankfurt")
NODES = (A, B)
# E2E_FLEET=1: two fleet nodes, the whole fleet range on their one engine
# "default" (the Agent advertises fleet_address.v1 only so).
C = Node("c", f"{NET_BASE}.12", FLEET_V4, "NL", "Amsterdam")
D = Node("d", f"{NET_BASE}.13", FLEET_V4, "JP", "Tokyo")
FLEET_NODES = (C, D) if FLEET else ()
ALL = NODES + FLEET_NODES


# --- the Core API, paced under Nginx's limits ----------------------------------

class Pacer:
    """A token bucket under configs/nginx's api_per_ip (20 r/s, burst 40)."""

    def __init__(self, rate, burst):
        self.rate, self.cap, self.tokens, self.t = rate, burst, burst, time.monotonic()
        self.lock = threading.Lock()

    def take(self):
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
                self.t = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                delay = (1 - self.tokens) / self.rate
            time.sleep(delay)


PACE = Pacer(float(os.environ.get("E2E_API_RATE", "15")), 20)
limited = [0]


def call(method, path, token=None, body=None, ok=(200, 201, 204), pace=None, tries=40):
    """e2e.api, paced, with a 429 (Nginx's or the Core's limiter) retried
    after its Retry-After: a refused request changed nothing."""
    return request(method, path, token, body, ok, pace, tries)[1]


def request(method, path, token=None, body=None, ok=(200, 201, 204), pace=None, tries=40):
    """call, returning the HTTP status with the data."""
    data = json.dumps(body).encode() if body is not None else None
    for _ in range(tries):
        (pace or PACE).take()
        req = urllib.request.Request(e2e.API + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        retry = None
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, status, retry = e.read(), e.code, e.headers.get("Retry-After")
        if status == 429:
            limited[0] += 1
            try:
                delay = float(retry or 1)
            except ValueError:
                delay = 1.0
            time.sleep(min(max(delay, 0.5), 65))
            continue
        doc = json.loads(raw) if raw else {}
        if status not in ok:
            raise RuntimeError(f"{method} {path}: HTTP {status}: {raw[:300]!r}")
        return status, doc.get("data", doc)
    raise RuntimeError(f"{method} {path}: still rate limited after {tries} tries")


class Admin:
    """A superadmin with TOTP (as run.py's admin_session, through call), made
    again before its 15-minute access token runs out."""

    def __init__(self):
        self.token, self.at = None, 0.0

    @property
    def t(self):
        if time.time() - self.at > 600:
            email = f"e2e-awg2-admin-{secrets.token_hex(3)}@example.com"
            password = secrets.token_hex(16)
            subprocess.run(["docker", "compose", "run", "--rm", "-T", "admin", "create-superadmin", "--email", email],
                           input=password, text=True, capture_output=True, cwd=e2e.CORE_DIR, check=True)
            access = call("POST", "/api/v1/auth/login", body={"email": email, "password": password})["tokens"]["access_token"]
            secret = call("POST", "/api/v1/profile/2fa/setup", access)["secret"]
            call("POST", "/api/v1/profile/2fa/enable", access, {"password": password, "code": e2e.totp(secret)})
            self.token, self.at = access, time.time()
        return self.token


def make_customer(admin, plan_id, tag):
    """An account with a password and the plan (free), made by the admin API
    (no registration e-mail; auth.register.ip allows 10 an hour), signed in."""
    email = f"e2e-awg2-{tag}-{secrets.token_hex(4)}@example.com"
    password = secrets.token_urlsafe(18)
    body = {"email": email, "password": password, "plan": {"plan_id": plan_id, "sale": "free"}}
    uid = call("POST", "/api/v1/admin/users", admin.t, body, ok=(201,))["id"]
    token = call("POST", "/api/v1/auth/login", body={"email": email, "password": password})["tokens"]["access_token"]
    return token, uid


# --- the Core's database (test only) ---------------------------------------------

def sql_json(q):
    out = core_sql(q)
    return json.loads(out) if out else None


def db_now():
    return float(core_sql("SELECT extract(epoch FROM clock_timestamp())"))


def sync_row(n):
    return sql_json(f"""SELECT json_build_object('desired', desired_revision, 'sent', sent_revision, 'durable', durable_revision,
        'snapshot', snapshot_revision, 'reason', last_full_reason, 'full_at', extract(epoch FROM last_full_at),
        'store_id', store_id, 'requested', full_requested_reason, 'created_at', created_at,
        'pending', (SELECT count(*) FROM vpn_node_changes c WHERE c.node_id = s.node_id AND c.revision IS NULL))
        FROM vpn_node_sync s WHERE node_id = '{n.id}'""")


def caught_up(n, what, at_least=1, timeout=90):
    """Waits until the node's Agent has durably stored every sealed revision
    and nothing is left to seal."""
    def done():
        r = sync_row(n)
        return r if r and r["durable"] == r["desired"] >= at_least and r["pending"] == 0 else None
    r = wait(f"node {n.tag}'s durable_revision to catch up ({what})", done, timeout, 0.5)
    check(True, f"node {n.tag}: durable_revision {r['durable']} = desired_revision ({what})")
    return r


def ids_sql(ids):
    return ", ".join(f"'{i}'" for i in ids)


def revocation_times(user_ids, col="user_id"):
    """Per revoked peer: revoked_at - revoke_requested_at, and revoked_at -
    the suspension's commit (the revocation job's requested_at, written in
    the suspending transaction: ADR-0048 decision 8's starting point).
    col: the target of the vpn.revoke_peers job (user_id or device_id)."""
    rows = sql_json(f"""SELECT coalesce(json_agg(json_build_object('node', p.node_id, 'status', p.status,
          'rr', extract(epoch FROM p.revoked_at - p.revoke_requested_at),
          'rc', extract(epoch FROM p.revoked_at - (j.payload->>'requested_at')::timestamptz))), '[]')
        FROM vpn_peers p
        LEFT JOIN LATERAL (SELECT payload FROM jobs WHERE kind = 'vpn.revoke_peers' AND payload->>'{col}' = p.{col}::text
                           ORDER BY created_at DESC LIMIT 1) j ON true
        WHERE p.{col} IN ({ids_sql(user_ids)})""")
    return rows


def summary(xs):
    xs = sorted(xs)
    if not xs:
        return {}
    return {"n": len(xs), "min": round(xs[0], 3), "median": round(statistics.median(xs), 3),
            "p95": round(xs[min(len(xs) - 1, math.ceil(0.95 * len(xs)) - 1)], 3), "max": round(xs[-1], 3)}


def record_sql(label, user_ids, count, col="user_id", cause="suspension"):
    """Waits until the Core records every peer of the targets (col: user_id
    or device_id) revoked, and checks the objective from the commit of the
    change that caused it (cause: its name in the messages)."""
    q = f"SELECT count(*) FROM vpn_peers WHERE {col} IN ({ids_sql(user_ids)}) AND status <> 'revoked'"
    wait(f"the Core to record every revocation ({label})", lambda: core_sql(q) == "0", 120, 1)
    rows = revocation_times(user_ids, col)
    check(len(rows) == count and all(r["status"] == "revoked" for r in rows), f"{label}: all {count} peers revoked in the Core")
    rr, rc = summary([r["rr"] for r in rows]), summary([r["rc"] for r in rows if r["rc"] is not None])
    measured[label] = dict(measured.get(label, {}), revoked_minus_revoke_requested_s=rr, revoked_minus_commit_s=rc)
    print(f"  revoked_at - revoke_requested_at: {rr}")
    print(f"  revoked_at - the {cause}'s commit: {rc}")
    check(rc and rc["n"] == count and rc["max"] <= OBJECTIVE,
          f"{label}: every peer's revoked_at within {OBJECTIVE:.0f} s of its {cause}'s commit (max {rc.get('max')} s)")
    missing = core_sql(f"""SELECT count(*) FROM vpn_peers p WHERE p.{col} IN ({ids_sql(user_ids)}) AND NOT EXISTS (
        SELECT 1 FROM vpn_node_changes c WHERE c.node_id = p.node_id AND c.peer_id = p.id AND c.kind = 'remove'
        AND c.priority = 1 AND c.revision IS NOT NULL)""")
    check(missing == "0", f"{label}: every removal went through the change log (a sealed priority-1 remove; {missing} without)")


# --- the engines -----------------------------------------------------------------

def watch_gone(keys, started, until_done=None, timeout=120, nodes=NODES):
    """Reads the engines of nodes (a and b) until no key of keys (public
    key -> node) is in any and until_done() (if given) is true. Returns, per
    key, the end of the first read after which the key was no longer seen:
    an upper bound of when the engine dropped it. A key still present at
    the timeout gets None."""
    seen_last, gone = {}, {}
    while True:
        t_read = time.time()
        held = set().union(*(n.peers() for n in nodes))
        t_end = time.time()
        for k in keys:
            if k in held:
                seen_last[k] = t_read
                gone.pop(k, None)
            elif k not in gone:
                gone[k] = t_end
        if len(gone) == len(keys) and (until_done is None or until_done()):
            return gone
        if t_end - started > timeout:
            return {k: gone.get(k) for k in keys}
        time.sleep(0.05)


def stays(n, expected, what, seconds=10):
    """The node's engine holds exactly expected for seconds."""
    end = time.time() + seconds
    while time.time() < end:
        held = n.peers()
        if held != expected:
            extra, lacking = held - expected, expected - held
            check(False, f"node {n.tag}: {what} (extra {len(extra)}, missing {len(lacking)})")
        time.sleep(0.5)
    check(True, f"node {n.tag}: {what} (checked for {seconds} s)")


def agent_args(n):
    etc, state, sock = n.vols
    return ["-u", "routevpn-agent", "--network", f"container:{n.name}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-v", f"{etc}:/etc/routevpn-agent:ro,nocopy", "-v", f"{state}:{STATE}:nocopy",
            "-v", f"{sock}:/run/amneziawg:ro,nocopy", "-v", f"{e2e.AGENT_BIN}:/usr/local/bin/routevpn-agent:ro",
            "--entrypoint", "/usr/local/bin/routevpn-agent", e2e.ENGINE_IMAGE]


def start_node(n):
    """The node as in main_awg: the engine under rv-supervise once the helper,
    its baseline and the interface's configuration are in place."""
    etc, state, sock = n.vols
    sh("docker", "run", "-d", "--name", n.name, "--network", NET, "--ip", n.ip, "--cap-add", "NET_ADMIN",
       "--device", "/dev/net/tun", "--security-opt", "systempaths=unconfined",
       "-v", f"{etc}:/etc/routevpn-agent", "-v", f"{state}:{STATE}", "-v", f"{sock}:/run/amneziawg",
       "--entrypoint", "sh", e2e.ENGINE_IMAGE, "-c", f"while [ ! -e /run/rv-go ]; do sleep 0.2; done; exec rv-supervise {IFACE}")
    sh("docker", "network", "connect", f"{e2e.PROJECT}_agents", n.name)
    n.x("chmod", "0666", "/dev/net/tun")
    sh("docker", "cp", "deploy/routevpn-awg-helper.sh", f"{n.name}:{HELPER}")
    sh("docker", "cp", "deploy/routevpn-awg.tmpfiles.conf", f"{n.name}:/usr/lib/tmpfiles.d/routevpn-awg.conf")
    n.x("sh", "-c", f"chown root:root {HELPER} /usr/lib/tmpfiles.d/routevpn-awg.conf && chmod 0755 {HELPER}"
        " && chmod 0644 /usr/lib/tmpfiles.d/routevpn-awg.conf"
        " && chown root:routevpn-agent /etc/routevpn-agent && chmod 0750 /etc/routevpn-agent"
        " && chown root:root /etc/routevpn-agent/awg && chmod 0755 /etc/routevpn-agent/awg"
        f" && chown routevpn-agent:routevpn-agent {STATE} && chmod 0700 {STATE}")
    # The test network is the node's uplink (no traffic leaves the node here).
    uplink = n.x("ip", "-o", "-4", "addr", "show", "to", f"{n.ip}/32").split()[1]
    n.put("/etc/routevpn-agent/awg/netbase.conf", f"UPLINK4={uplink}\n", "0644")
    n.put(f"/etc/routevpn-agent/awg/{IFACE}.conf", f"LISTEN_PORT={PORT}\nIPV4_SUBNET={n.subnet}\nMTU=1420\n", "0644")
    n.x(HELPER, "netbase", "up")
    n.x("touch", "/run/rv-go")
    probe = f'[ -S {SOCK} ] && stat -c "%U:%G %a" {SOCK}'
    mode = wait(f"node {n.tag}'s UAPI socket", lambda: n.x("sh", "-c", probe, check_rc=False).strip() or None, 30, 0.5)
    check(mode == "routevpn-awg:routevpn-uapi 660", f"node {n.tag}: the engine runs ({n.subnet}), its socket {mode}")


def enrol(n, token):
    with open(os.path.join(e2e.CORE_DIR, "secrets/pki/root/root.crt")) as f:
        n.put("/etc/routevpn-agent/core-ca.pem", f.read(), "0644")
    n.put("/etc/routevpn-agent/agent.conf", "CORE_ADDR=nodegw:9443\nCORE_CA_FILE=/etc/routevpn-agent/core-ca.pem\n"
          f"ENGINE_BACKEND=awg\nAWG_ENGINES=default={IFACE}\n"
          "HANDSHAKE_INTERVAL=5s\nUSAGE_INTERVAL=10s\nDRIFT_INTERVAL=30s\nLOG_LEVEL=info\n", "0640", "root:routevpn-agent")
    n.put("/etc/routevpn-agent/token", token + "\n", "0600", "routevpn-agent:routevpn-agent")
    out = subprocess.run(["docker", "run", "--rm", *agent_args(n), "enroll", "--config", "/etc/routevpn-agent/agent.conf",
                          "--token-file", "/etc/routevpn-agent/token"], capture_output=True, text=True)
    if out.returncode != 0 or n.id not in out.stdout:
        print(out.stdout + out.stderr)
    check(out.returncode == 0 and n.id in out.stdout, f"node {n.tag}: enrolled as {n.id}")
    n.x("rm", "/etc/routevpn-agent/token")
    sh("docker", "rm", "-f", n.agent, check_rc=False)
    sh("docker", "run", "-d", "--name", n.agent, *agent_args(n), "run", "--config", "/etc/routevpn-agent/agent.conf")


def healthy(admin, n):
    v = call("GET", f"/api/v1/admin/nodes/{n.id}", admin.t)
    return v if v.get("health") == "healthy" and v.get("engine") else None


def reports_awg(admin, n):
    """The node's admin view once a heartbeat has reported the awg engine
    backend (system.engine_backend; only heartbeats write it)."""
    v = call("GET", f"/api/v1/admin/nodes/{n.id}", admin.t)
    return v if (v.get("system") or {}).get("engine_backend") == "awg" else None


def restart_agent(n, admin, between=None):
    """Stops the Agent, runs between() (on its state, the Agent stopped),
    starts it again; returns the database's and this host's time just
    before the start."""
    sh("docker", "stop", "-t", "30", n.agent)
    if between:
        between()
    since, started = db_now(), time.time()
    sh("docker", "start", n.agent)
    wait(f"node {n.tag} to be healthy again", lambda: healthy(admin, n), 90, 1)
    return since, started


# --- the Core's node gateway and its rollout switch (NODE_SYNC_ENABLED) --------------

def nodegw():
    """The Core's running nodegw container: its ID, image and environment."""
    ids = sh("docker", "compose", "ps", "-q", "nodegw", cwd=e2e.CORE_DIR).split()
    if len(ids) != 1:
        raise SystemExit(f"e2e: expected one running nodegw in the Core's Compose project {e2e.PROJECT} (found {len(ids)})")
    doc = json.loads(sh("docker", "inspect", ids[0]))[0]
    env = dict(e.split("=", 1) for e in doc["Config"]["Env"] if "=" in e)
    return ids[0], doc["Config"]["Image"], env


def set_sync_switch(value):
    """Recreates the Core's nodegw, and nothing else, with NODE_SYNC_ENABLED
    set to value and the image it runs, and waits until it is healthy.
    Returns the new container's ID."""
    _, image, _ = nodegw()
    env = dict(os.environ, NODE_SYNC_ENABLED=value, ROUTEVPN_IMAGE=image)
    r = subprocess.run(["docker", "compose", "up", "-d", "--no-deps", "--no-build", "--wait", "--wait-timeout", "120", "nodegw"],
                       cwd=e2e.CORE_DIR, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"recreating nodegw with NODE_SYNC_ENABLED={value}: {(r.stderr or r.stdout).strip()[-400:]}")
    cid, _, now = nodegw()
    check(now.get("NODE_SYNC_ENABLED") == value, f"the Core's nodegw recreated with NODE_SYNC_ENABLED={value}")
    return cid


def completed_commands(n, kind, since):
    return int(core_sql(f"""SELECT count(*) FROM agent_commands WHERE node_id = '{n.id}' AND kind = '{kind}'
        AND status = 'completed' AND result_status = 'ok' AND created_at > to_timestamp({since})"""))


def rollback(admin, plan):
    """The rollout switch turned off (ADR-0048, docs/operations/deployment.md
    of the Core): every node leaves revision sync on its next stream and is
    reconciled through the mailbox, which then provisions and revokes."""
    step("rollback: the Core's nodegw recreated with NODE_SYNC_ENABLED=false; both nodes go back to the mailbox")
    former = nodegw()[2].get("NODE_SYNC_ENABLED", "")
    since = db_now()
    rb = measured["rollback"] = {}
    try:
        t0 = time.time()
        cid = set_sync_switch("false")
        rb["nodegw_recreated_s"] = round(time.time() - t0, 1)
        for n in NODES:
            wait(f"node {n.tag} to leave revision sync (its vpn_node_sync row deleted)", lambda n=n: sync_row(n) is None, 120, 1)
            check(True, f"node {n.tag}: left revision sync (no vpn_node_sync row)")
            wait(f"node {n.tag} to be healthy again", lambda n=n: healthy(admin, n), 120, 1)
            wait(f"node {n.tag}: a mailbox Reconcile completed", lambda n=n: completed_commands(n, "reconcile", since) > 0, 120, 1)
            check(True, f"node {n.tag}: a Reconcile command went through the mailbox and the Agent applied it")
            wait(f"node {n.tag}'s engine to be in sync with the Core", lambda n=n: e2e.engine_in_sync_awg(admin.t, n.id), 90, 2)
        r = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
        gw_logs = r.stdout + r.stderr
        for n in NODES:
            left = [line for line in gw_logs.splitlines() if "node left revision sync" in line and n.id in line]
            check(left, f"node {n.tag}: the gateway logged that it left revision sync")
            # Seconds from the switch (the database's clock before nodegw was
            # recreated): the leave (the gateway's log time) and the first
            # mailbox Reconcile the Agent completed.
            try:
                t_left = core_sql(f"SELECT extract(epoch FROM '{json.loads(left[0])['time']}'::timestamptz)")
                rb[f"{n.tag}_left_s"] = round(float(t_left) - since, 2)
            except (ValueError, KeyError, IndexError):
                pass
            done = core_sql(f"""SELECT extract(epoch FROM min(completed_at)) FROM agent_commands WHERE node_id = '{n.id}'
                AND kind = 'reconcile' AND result_status = 'ok' AND created_at > to_timestamp({since})""")
            rb[f"{n.tag}_mailbox_reconcile_done_s"] = round(float(done) - since, 2)
            check(n.probe_pub in n.peers(), f"node {n.tag}: the probe peer is in the engine after the mailbox Reconcile")

        token, _ = make_customer(admin, plan, "rollback")
        pub = keypair()[1]
        dev = call("POST", "/api/v1/devices", token, {"name": "Rollback", "platform": "linux", "public_key": pub})["id"]
        conn = call("POST", "/api/v1/vpn/connect", token, {"device_id": dev, "region_code": A.region})["id"]
        wait("the connection to become active", lambda: call("GET", f"/api/v1/vpn/connections/{conn}", token)["status"] == "active", 60, 0.5)
        check(pub in A.peers() and pub not in B.peers(), "node a: a new device's key is in its engine (only)")
        check(completed_commands(A, "ensure_peer", since) > 0, "node a: the device came as an EnsurePeer through the mailbox")
        call("POST", f"/api/v1/admin/peers/{conn}/revoke", admin.t)
        t0 = time.time()
        wait("node a: the revoked key to leave the engine", lambda: pub not in A.peers(), 60, 0.2)
        took = time.time() - t0
        rb["mailbox_revoke_api_answer_to_key_gone_s"] = round(took, 3)
        check(True, f"node a: the revoked key is gone from the engine {took:.2f} s after the API answered")
        wait("node a: the RevokePeer to complete", lambda: completed_commands(A, "revoke_peer", since) > 0, 30, 0.5)
        check(True, "node a: the revocation came as a RevokePeer through the mailbox")
        for n in NODES:
            stays(n, {n.probe_pub}, "on the mailbox path the engine holds the probe peer and nothing else", 5)
            check(sync_row(n) is None, f"node {n.tag}: it did not join revision sync again with the switch off")
            errors = [line for line in n.logs().splitlines() if "level=ERROR" in line]
            check(not errors, f"node {n.tag}: no ERROR lines in the Agent's log ({len(errors)}){': ' + errors[0] if errors else ''}")
        # With the peers settled, no reconciliation may keep queueing itself:
        # snapshot_superseded is due only when the desired set changed while
        # a reconciliation ran, and nothing changes in this window.
        quiet = db_now()
        time.sleep(25)
        for n in NODES:
            again = core_sql(f"""SELECT count(*) FROM jobs WHERE kind = 'vpn.reconcile_node' AND payload->>'node_id' = '{n.id}'
                AND payload->>'reason' = 'snapshot_superseded' AND created_at > to_timestamp({quiet})""")
            check(again == "0", f"node {n.tag}: no snapshot_superseded reconciliation queued in 25 s with nothing changing ({again})")
    finally:
        # Put the gateway back as it was (a local stack stays usable for
        # another run); CI throws the stack away anyway.
        try:
            set_sync_switch(former)
        except Exception as exc:  # noqa: BLE001  (reported, never hides the test's own result)
            print(f"  warning: nodegw not recreated with NODE_SYNC_ENABLED={former!r}: {exc}", flush=True)


# --- fleet nodes (E2E_FLEET=1; ADR-0048 Phase 3) -------------------------------------

def compose_env(service):
    """The environments of the Core's running containers of service."""
    out = []
    for cid in sh("docker", "compose", "ps", "-q", service, cwd=e2e.CORE_DIR).split():
        doc = json.loads(sh("docker", "inspect", cid))[0]
        out.append(dict(e.split("=", 1) for e in doc["Config"]["Env"] if "=" in e))
    return out


def fleet_preflight(admin):
    """The Core's api and worker run VPN_FLEET_MODE=all (both read it; the
    worker reconciles, renews and revokes installations) and the api holds
    the IPv4 fleet pool (migration 00050 seeds it)."""
    ov = call("GET", "/api/v1/admin/vpn/fleet", admin.t)
    workers = [e.get("VPN_FLEET_MODE", "").lower() for e in compose_env("worker")]
    if ov.get("mode") != "all" or not workers or any(m != "all" for m in workers):
        raise SystemExit(f"e2e: E2E_FLEET=1 needs the Core's api and worker with VPN_FLEET_MODE=all (api {ov.get('mode')!r}, "
                         f"worker {workers}): export VPN_FLEET_MODE=all before starting the Core stack "
                         "(docs/testing.md, E2E_ENGINE=awg2)")
    pools = [(p.get("family"), p.get("cidr")) for p in ov.get("pools") or []]
    check((4, FLEET_V4) in pools, f"the Core runs VPN_FLEET_MODE=all with the IPv4 fleet pool {FLEET_V4} ({pools})")
    # A fleet node of an earlier run that failed before retire_fleet_nodes
    # stays eligible in the Core (its sync row and opt-in remain, and health
    # does not gate installations), so devices of this run would be
    # installed on it too.
    check(ov.get("eligible_nodes") == 0,
          f"no fleet-eligible node before this run's ({ov.get('eligible_nodes')}; "
          "after a failed fleet run, recreate the Core stack: docker compose down -v)")


def node_fleet(admin, n):
    """The node's admin view; its fleet object is there while the mode is on."""
    v = call("GET", f"/api/v1/admin/nodes/{n.id}", admin.t)
    return v, (v.get("fleet") or {})


def fleet_opt_in(admin):
    step("fleet nodes c and d: not fleet-eligible until an operator opts them in, then eligible")
    for n in FLEET_NODES:
        _, f = node_fleet(admin, n)
        check(f.get("eligible") is False and f.get("reason") == "not_enabled",
              f"node {n.tag}: enabled, not fleet-eligible before the opt-in (reason {f.get('reason')!r})")
        v = call("PUT", f"/api/v1/admin/nodes/{n.id}/fleet", admin.t, {"enabled": True})
        check(v.get("fleet_enabled") is True, f"node {n.tag}: opted into the fleet (fleet_enabled)")
    for n in FLEET_NODES:
        def eligible(n=n):
            _, f = node_fleet(admin, n)
            return f if f.get("eligible") is True and f.get("reason") is None else None
        f = wait(f"node {n.tag} to be fleet-eligible", eligible, 60, 2)
        check(f.get("installations") == 0 and f.get("provisioning") == 0,
              f"node {n.tag}: fleet-eligible, no installation (its sync hold runs {FLEET_SYNC_HOLD} s from the join)")


def fleet_rows(dev):
    """The device's fleet installations, every status, oldest first; at_end:
    not_after equals the account's active subscription's ends_at."""
    return sql_json(f"""SELECT coalesce(json_agg(json_build_object('id', p.id, 'node', p.node_id, 'status', p.status,
          'address', host(p.address), 'gen', p.generation, 'applied', p.applied_generation,
          'at_end', p.not_after = (SELECT s.ends_at FROM subscriptions s WHERE s.user_id = p.user_id AND s.status = 'active'
                                   ORDER BY s.ends_at DESC LIMIT 1),
          'reason', p.revoke_reason, 'error', p.last_apply_error) ORDER BY p.created_at, p.id), '[]')
        FROM vpn_peers p WHERE p.device_id = '{dev}' AND p.scope = 'fleet'""")


def live_on(rows, n):
    return [r for r in rows if r["node"] == n.id and r["status"] in LIVE]


def session_rows(dev):
    return int(core_sql(f"SELECT count(*) FROM vpn_peers WHERE device_id = '{dev}' AND scope = 'session'"))


def device_address(dev):
    return sql_json(f"""SELECT coalesce(json_agg(json_build_object('address', host(address), 'pool', pool_id,
          'allocated_at', allocated_at, 'released_at', released_at, 'reclaim', reclaim_requested_at)), '[]')
        FROM device_addresses WHERE device_id = '{dev}' AND family = 4""")


def on_both(dev, pub, addr):
    """The device's installation on each fleet node is active and applied at
    its generation, and each engine holds the key with exactly the fleet
    address addr: the rows by node tag, or None."""
    rows = fleet_rows(dev)
    out = {}
    for n in FLEET_NODES:
        live = live_on(rows, n)
        if len(live) != 1 or live[0]["status"] != "active" or live[0]["applied"] != live[0]["gen"]:
            return None
        if n.state()["peers"].get(pub, {}).get("allowed") != [addr]:
            return None
        out[n.tag] = live[0]
    return out


def gone_from_fleet(pub, what):
    """Watches both fleet engines from the API's answer until pub is gone
    from both; checks the 15 s objective and returns the time."""
    t0 = time.time()
    gone = watch_gone({pub: None}, t0, nodes=FLEET_NODES)
    took = (gone[pub] - t0) if gone[pub] else float("inf")
    check(took <= OBJECTIVE, f"{what}: the key gone from both fleet engines {took:.2f} s after the API answered (<= {OBJECTIVE:.0f} s)")
    return round(took, 3)


def fleet_leg(admin, plan):
    fl = measured["fleet"] = {}
    step("fleet: nodes c and d usable once past their sync hold; two accounts with three devices")
    # FleetSyncHold from vpn_node_sync.created_at, and a first snapshot,
    # before the Core creates anything on the node or offers it to a
    # client (provisioning/fleet.go FleetUsableNodes). Waited for, not
    # backdated; the nodes joined at the start, so most of it has passed.
    started = time.time()
    deadline = started + 720
    for n in FLEET_NODES:
        def usable(n=n):
            v, f = node_fleet(admin, n)
            if not (f.get("eligible") and v.get("health") == "healthy" and v.get("admin_state") == "enabled"):
                return None
            q = (f"SELECT count(*) FROM vpn_node_sync WHERE node_id = '{n.id}' AND snapshot_revision > 0 "
                 f"AND created_at <= now() - make_interval(secs => {FLEET_SYNC_HOLD})")
            return v if core_sql(q) == "1" else None
        wait(f"node {n.tag} to be usable by clients (enabled, healthy, fleet-eligible, a first snapshot, {FLEET_SYNC_HOLD} s "
             "in revision sync)", usable, max(1.0, deadline - time.time()), 5)
        r = sync_row(n)
        check(r and r["created_at"] == n.joined_at,
              f"node {n.tag}: usable, in the revision sync membership it joined at {n.joined_at} (the hold was not restarted)")
        fl[f"{n.tag}_in_sync_when_usable_s"] = round(float(core_sql(
            f"SELECT extract(epoch FROM now() - created_at) FROM vpn_node_sync WHERE node_id = '{n.id}'")), 1)
    fl["sync_hold_wait_s"] = round(time.time() - started, 1)
    print(f"  waited {fl['sync_hold_wait_s']} s for the sync hold")
    # The accounts after the wait: their access tokens (15 min) must last
    # the rest of the leg.
    tok1, uid1 = make_customer(admin, plan, "fleet1")
    tok2, uid2 = make_customer(admin, plan, "fleet2")
    devs = []  # (token, device, public key)
    for tok, name in ((tok1, "Fleet 1"), (tok1, "Fleet 2"), (tok2, "Fleet 3")):
        pub = keypair()[1]
        devs.append((tok, call("POST", "/api/v1/devices", tok, {"name": name, "platform": "android", "public_key": pub})["id"], pub))
    (_, d1, pub1), (_, d2, pub2), (_, d3, pub3) = devs
    st, _ = request("GET", f"/api/v1/devices/{d1}/network", tok1, ok=(200, 404))
    check(st == 404, f"the device's network profile is 404 before its first connect (no fleet address yet; HTTP {st})")

    step("fleet: the first connect in node c's region allocates the fleet address and installs it on both nodes")
    st, p_c = request("POST", "/api/v1/vpn/connect", tok1, {"device_id": d1, "region_code": C.region})
    t_ans = time.time()
    addr = p_c.get("address") or ""
    try:
        net = ipaddress.ip_network(addr)
    except ValueError:
        net = None
    check(st == 201 and net is not None and net.prefixlen == 32 and net.subnet_of(ipaddress.ip_network(FLEET_V4))
          and addr not in ("10.200.0.1/32", FLEET_PROBE),
          f"connect in node c's region: 201, a new connection with a fleet address ({addr}, HTTP {st})")
    row = next((r for r in fleet_rows(d1) if r["id"] == p_c["id"]), None)
    check(row is not None and row["node"] == C.id and row["address"] + "/32" == addr,
          "the connection is the device's fleet installation on node c")
    queued = core_sql(f"""SELECT count(*) FROM jobs WHERE kind = 'vpn.fleet_reconcile_device' AND payload->>'device_id' = '{d1}'
        AND payload->>'reason' = 'connect'""")
    check(queued != "0", "the connect queued a vpn.fleet_reconcile_device job (connect) for the other fleet nodes")
    addr_row = device_address(d1)
    check(len(addr_row) == 1 and addr_row[0]["released_at"] is None and addr_row[0]["address"] + "/32" == addr,
          f"one live device_addresses row (IPv4) holds {addr}")
    both = wait("the device's installation active on nodes c and d, its key in both engines with only its fleet address",
                lambda: on_both(d1, pub1, addr), 120, 0.5)
    took = time.time() - t_ans
    fl["first_connect_answer_to_both_nodes_s"] = round(took, 2)
    check(True, f"the device is installed on both fleet nodes {took:.1f} s after the connect's answer, {addr} in both engines")
    p_d = both["d"]

    step("fleet: a region switch: connects in node d's and node c's regions keep the address")
    st, v = request("POST", "/api/v1/vpn/connect", tok1, {"device_id": d1, "region_code": D.region})
    check(st == 200 and v.get("id") == p_d["id"] and v.get("address") == addr,
          f"connect in node d's region: 200, node d's installation, the same address (HTTP {st}, {v.get('address')})")
    st, v = request("POST", "/api/v1/vpn/connect", tok1, {"device_id": d1, "region_code": C.region})
    check(st == 200 and v.get("id") == p_c["id"] and v.get("address") == addr,
          f"connect in node c's region again: 200, the first installation {p_c['id']} (HTTP {st})")
    rows = fleet_rows(d1)
    check(len(rows) == 2 and {r["node"] for r in rows} == {C.id, D.id}
          and all(r["status"] == "active" and r["address"] + "/32" == addr for r in rows) and session_rows(d1) == 0,
          "the device has exactly two fleet rows (one per node, active, one address) and no session row")
    check(device_address(d1) == addr_row, "the device's fleet address row is unchanged by the region switch")
    st, prof = request("GET", f"/api/v1/devices/{d1}/network", tok1)
    servers = prof.get("servers") or []
    got = {s.get("region_code"): (s.get("endpoint"), s.get("server_public_key")) for s in servers}
    want = {n.region: (f"{n.ip}:{PORT}", n.state()["public_key"]) for n in FLEET_NODES}
    check(st == 200 and prof.get("address") == addr and len(servers) == 2 and got == want,
          f"the network profile: {prof.get('address')}, servers {sorted(got)} with the nodes' endpoints and engine keys")

    step("fleet: two more devices, one of another account, on both nodes")
    addrs = {d1: addr}
    for tok, dev, _ in devs[1:]:
        st, v = request("POST", "/api/v1/vpn/connect", tok, {"device_id": dev, "region_code": C.region})
        check(st == 201, f"connect in node c's region: 201 ({v.get('address')})")
        addrs[dev] = v.get("address")
    for _, dev, pub in devs[1:]:
        wait("the device's installation active on both fleet nodes", lambda dev=dev, pub=pub: on_both(dev, pub, addrs[dev]), 120, 0.5)
        check(session_rows(dev) == 0, f"the device {addrs[dev]} is installed on both fleet nodes, no session row")
    check(len(set(addrs.values())) == 3, f"three devices, three fleet addresses ({sorted(addrs.values())})")
    for n in FLEET_NODES:
        caught_up(n, "the fleet installations")
        stays(n, {n.probe_pub, pub1, pub2, pub3}, "the engine holds the probe peer and the three installations, nothing else", 5)
    ov = call("GET", "/api/v1/admin/vpn/fleet", admin.t)
    fl["overview"] = {k: ov.get(k) for k in ("eligible_nodes", "installations", "missing", "coverage_gap")}
    check(ov.get("eligible_nodes", 0) >= 2 and (ov.get("installations") or {}).get("active", 0) >= 6,
          f"GET /admin/vpn/fleet: {fl['overview']}")

    step("fleet: a renewal (the subscription extended) reaches both nodes; the keys never leave the engines")
    sub1 = core_sql(f"SELECT id FROM subscriptions WHERE user_id = '{uid1}' AND status = 'active'")
    before = {r["id"]: r for dev in (d1, d2) for r in fleet_rows(dev) if r["status"] == "active"}
    check(len(before) == 4 and all(r["at_end"] for r in before.values()),
          "the account's 4 installations carry the subscription's end as not_after")
    others = {r["id"]: r["gen"] for r in fleet_rows(d3) if r["status"] == "active"}
    watched = {pub1: addrs[d1], pub2: addrs[d2]}
    misses, errs, reads = [], [], {n.tag: 0 for n in FLEET_NODES}
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            for n in FLEET_NODES:
                try:
                    peers = n.state()["peers"]
                except Exception as exc:  # noqa: BLE001  (counted; the check below needs reads)
                    errs.append(f"node {n.tag}: {exc}")
                    continue
                reads[n.tag] += 1
                misses.extend((n.tag, k[:8], peers.get(k)) for k, a in watched.items() if peers.get(k, {}).get("allowed") != [a])
            time.sleep(0.1)
    since = db_now()
    watcher = threading.Thread(target=sample)
    watcher.start()
    try:
        wait("a first read of both fleet engines", lambda: all(reads.values()), 30, 0.1)
        ext = call("POST", f"/api/v1/admin/subscriptions/{sub1}/extend", admin.t, {"days": 30, "reason": "e2e: fleet renewal"})
        t0 = time.time()

        def renewed():
            now = {r["id"]: r for dev in (d1, d2) for r in fleet_rows(dev) if r["id"] in before}
            ok = len(now) == 4 and all(r["status"] == "active" and r["gen"] == before[i]["gen"] + 1 and r["applied"] == r["gen"]
                                       and r["at_end"] for i, r in now.items())
            return now if ok else None
        after = wait("both nodes to apply the renewal (generation + 1, applied, not_after = the new end)", renewed, 120, 0.5)
        took = time.time() - t0
        time.sleep(5)  # more reads after the last apply
    finally:
        stop.set()
        watcher.join()
    fl["renewal"] = {"extend_answer_to_applied_on_both_s": round(took, 2), "engine_reads": dict(reads), "read_errors": len(errs)}
    check(True, f"the renewal applied on both nodes {took:.1f} s after the API's answer (ends_at {ext.get('ends_at')})")
    jobs = core_sql(f"""SELECT count(*) FROM jobs WHERE kind = 'vpn.fleet_reconcile_device' AND payload->>'user_id' = '{uid1}'
        AND payload->>'reason' = 'renewed' AND created_at > to_timestamp({since})""")
    check(jobs != "0", "the extension queued a vpn.fleet_reconcile_device job (renewed)")
    check(all(x >= 3 for x in reads.values()) and not misses,
          f"both keys stayed in both engines with their fleet address at every read during the renewal "
          f"({reads} reads, {len(errs)} failed; {len(misses)} misses{': ' + str(misses[:3]) if misses else ''})")
    unsealed = core_sql(f"""SELECT count(*) FROM vpn_peers p WHERE p.id IN ({ids_sql(after)}) AND NOT EXISTS (
        SELECT 1 FROM vpn_node_changes c WHERE c.node_id = p.node_id AND c.peer_id = p.id AND c.kind = 'upsert'
        AND c.generation = p.generation AND c.revision IS NOT NULL)""")
    check(unsealed == "0", "every renewal reached its node as a sealed upsert at the new generation")
    check({r["id"]: r["gen"] for r in fleet_rows(d3) if r["status"] == "active"} == others,
          "the other account's installations were not renewed")
    st, prof = request("GET", f"/api/v1/devices/{d1}/network", tok1)
    same = core_sql(f"SELECT ends_at = '{prof.get('expires_at')}'::timestamptz FROM subscriptions WHERE id = '{sub1}'")
    check(st == 200 and same == "t", f"the network profile's expires_at is the new end ({prof.get('expires_at')})")
    for n in FLEET_NODES:
        caught_up(n, "the renewal")

    step("fleet: a device deleted by its owner leaves both engines (device_revoked, a priority-1 remove)")
    call("DELETE", f"/api/v1/devices/{d1}", tok1, ok=(204,))
    fl["device_deleted_api_answer_to_both_engines_s"] = gone_from_fleet(pub1, "the deleted device")
    record_sql("fleet_device_deleted", [d1], 2, col="device_id", cause="deletion")
    reasons = {r["reason"] for r in fleet_rows(d1)}
    check(reasons == {"device_revoked"}, f"the deleted device's installations: revoke_reason {reasons}")
    for n in FLEET_NODES:
        check({pub2, pub3} <= n.peers(), f"node {n.tag}: the other devices' installations stay")

    step("fleet: an account suspended leaves both engines (account_suspended)")
    call("POST", f"/api/v1/admin/users/{uid2}/suspend", admin.t, {"reason": "e2e: fleet revocation"})
    fl["suspension_api_answer_to_both_engines_s"] = gone_from_fleet(pub3, "the suspended account's device")
    record_sql("fleet_account_suspended", [uid2], 2)
    reasons = {r["reason"] for r in fleet_rows(d3)}
    check(reasons == {"account_suspended"}, f"the suspended account's installations: revoke_reason {reasons}")
    for n in FLEET_NODES:
        check(pub2 in n.peers(), f"node {n.tag}: the remaining device's installation stays")

    step("fleet: node d opted out: its installation goes (node_drained), node c keeps its own")
    rows = fleet_rows(d2)
    live_c, live_d = live_on(rows, C), live_on(rows, D)
    check(len(live_c) == 1 and len(live_d) == 1, "the remaining device has one live installation on each fleet node")
    v = call("PUT", f"/api/v1/admin/nodes/{D.id}/fleet", admin.t, {"enabled": False})
    check(v.get("fleet_enabled") is False, "node d: opted out of the fleet (fleet_enabled false)")
    t0 = time.time()
    wait("node d: the device's key to leave its engine (the worker's vpn_fleet_reconcile runs every 60 s)",
         lambda: pub2 not in D.peers(), 180, 0.5)
    took = time.time() - t0
    fl["opt_out_answer_to_key_gone_from_d_s"] = round(took, 1)
    check(True, f"node d: the device's key gone from its engine {took:.1f} s after the opt-out's answer")

    def drained():
        r = next((x for x in fleet_rows(d2) if x["id"] == live_d[0]["id"]), None)
        return r if r and r["status"] == "revoked" else None
    r = wait("the Core to record node d's installation revoked", drained, 60, 1)
    check(r["reason"] == "node_drained", f"node d's installation: revoked, revoke_reason {r['reason']!r}")
    sealed = core_sql(f"""SELECT count(*) FROM vpn_node_changes WHERE node_id = '{D.id}' AND peer_id = '{r['id']}'
        AND kind = 'remove' AND priority = 0 AND revision IS NOT NULL""")
    check(sealed != "0", "node d: the removal came as a sealed priority-0 remove (node_drained is not enforcement)")
    rc = next((x for x in fleet_rows(d2) if x["id"] == live_c[0]["id"]), None)
    check(rc and rc["status"] == "active" and rc["gen"] == live_c[0]["gen"]
          and C.state()["peers"].get(pub2, {}).get("allowed") == [addrs[d2]],
          "node c: its installation of the device is untouched (active, the same generation, the key in the engine)")
    _, f = node_fleet(admin, D)
    check(f.get("eligible") is False and f.get("reason") == "not_enabled" and f.get("installations") == 0
          and f.get("provisioning") == 0 and f.get("revoking") == 0,
          f"node d: not fleet-eligible (reason {f.get('reason')!r}), no live installation")
    st, prof = request("GET", f"/api/v1/devices/{d2}/network", tok1)
    regions = [s.get("region_code") for s in prof.get("servers") or []]
    check(st == 200 and regions == [C.region], f"the network profile lists node c only ({regions})")
    for n in FLEET_NODES:
        caught_up(n, "after the opt-out")
    stays(D, {D.probe_pub}, "after the opt-out the engine holds the probe peer and nothing else", 5)
    stays(C, {C.probe_pub, pub2}, "the engine holds the probe peer and the remaining installation", 5)
    print(f"  {json.dumps(fl)}")


def retire_fleet_nodes(admin):
    """Nodes c and d leave the Core before the rollback, which recreates
    nodegw and covers nodes a and b only: their Agents are stopped, then the
    nodes disabled and decommissioned (a local stack used again keeps no
    fleet node of this run)."""
    step("fleet nodes c and d retired: Agents stopped, the nodes disabled and decommissioned")
    for n in FLEET_NODES:
        sh("docker", "stop", "-t", "30", n.agent)
        call("POST", f"/api/v1/admin/nodes/{n.id}/disable", admin.t, {"reason": "e2e: the fleet leg is over"})
        v = call("POST", f"/api/v1/admin/nodes/{n.id}/decommission", admin.t, {"reason": "e2e: the fleet leg is over"})
        check(v.get("decommissioned_at"), f"node {n.tag}: decommissioned")


# --- the test ----------------------------------------------------------------------

def main():
    os.makedirs(e2e.WORK, exist_ok=True)
    for f in ("deploy/routevpn-awg-helper.sh", "deploy/routevpn-awg.tmpfiles.conf"):
        if not os.path.isfile(f):
            raise SystemExit(f"e2e: E2E_ENGINE=awg2 needs {f} (the Phase 1 deploy files)")
    switch = nodegw()[2].get("NODE_SYNC_ENABLED")
    if switch not in PARSE_TRUE:
        raise SystemExit(f"e2e: E2E_ENGINE=awg2 needs the Core's nodegw with NODE_SYNC_ENABLED=true (it has {switch!r}): "
                         "export NODE_SYNC_ENABLED=true before starting the Core stack, whose .env has false "
                         "(docs/testing.md, E2E_ENGINE=awg2)")
    step(f"setup (awg2): the test network and {len(ALL)} nodes with the pinned engine and its baseline")
    cleanup()
    sh("docker", "network", "create", "--subnet", f"{NET_BASE}.0/24", NET)
    # E2E_FLEET: nodes c and d start here, so that their FleetSyncHold runs
    # out while nodes a and b are tested.
    for n in ALL:
        start_node(n)

    step(f"Core: engine settings, a node in each of {len(ALL)} regions, enrolment, the Agents; "
         "each IP pool after the node's first heartbeat")
    admin = Admin()
    if FLEET:
        fleet_preflight(admin)
    e2e.save_settings(admin.t, e2e.BASE_PARAMS)
    for n in ALL:
        n.id = call("POST", "/api/v1/admin/nodes", admin.t, {
            "name": f"agent-{n.region}", "country_code": n.country, "city": n.city, "region_code": n.region,
            "public_host": n.ip, "vpn_port": PORT, "max_peers": 2000, "bandwidth_mbps": 1000})["id"]
        enrol(n, call("POST", f"/api/v1/admin/nodes/{n.id}/enrolment-token", admin.t)["token"])
    for n in ALL:
        # The Core accepts a pool overlapping its IPv4 fleet range
        # 10.200.0.0/16 only for a node whose heartbeat reported the awg
        # backend (ipam checkFleetPoolPrefix; a 422 on "cidr" before), and
        # only the heartbeat writes it. A fleet node gets no pool at all.
        wait(f"node {n.tag}'s first heartbeat to report the awg engine backend", lambda n=n: reports_awg(admin, n), 90, 1)
        check(True, f"node {n.tag}: its heartbeat reports engine_backend awg")
        if not n.fleet:
            call("PUT", f"/api/v1/admin/nodes/{n.id}/engines/default/ip-pools/ipv4", admin.t, {"cidr": n.subnet})
            check(True, f"node {n.tag}: the Core accepts the IP pool {n.subnet} (inside the fleet range) after that heartbeat")
    for n in ALL:
        v = wait(f"node {n.tag} to become healthy with its engine reported", lambda n=n: healthy(admin, n), 90, 1)
        check(v["engine"].get("ipv4_subnet") == n.subnet and v["engine"].get("listen_port") == PORT,
              f"node {n.tag}: the Core holds the engine as reported ({n.subnet}, UDP {PORT})")
        wait(f"node {n.tag}'s engine to be in sync with the Core", lambda n=n: e2e.engine_in_sync_awg(admin.t, n.id), 90, 2)
        call("POST", f"/api/v1/admin/nodes/{n.id}/enable", admin.t)

    step(f"{'all' if FLEET else 'both'} nodes are on the revision sync path (peersync.v1), not the mailbox")
    for n in ALL:
        def reports_sync(n=n):
            doc = call("GET", f"/api/v1/admin/nodes/{n.id}", admin.t)
            return doc if "peersync.v1" in (doc.get("capabilities") or []) else None
        v = wait(f"node {n.tag} to report peersync.v1", reports_sync, 60, 2)
        check(True, f"node {n.tag} reports peersync.v1 ({', '.join(v['capabilities'])})")
        if FLEET:
            check(("fleet_address.v1" in v["capabilities"]) == n.fleet,
                  f"node {n.tag}: fleet_address.v1 {'reported' if n.fleet else 'not reported'} ({n.subnet})")
        backend = core_sql(f"SELECT coalesce(engine_backend, '') FROM vpn_node_status WHERE node_id = '{n.id}'")
        check(backend == "awg", f"node {n.tag}: the Core records engine_backend awg ({backend!r})")
        row = wait(f"node {n.tag} to join revision sync (a vpn_node_sync row)", lambda n=n: sync_row(n), 60, 1)
        n.joined_at = row["created_at"]
        check(row["store_id"] is not None, f"node {n.tag}: joined at {n.joined_at}, store_id {row['store_id']} recorded")
    if FLEET:
        fleet_opt_in(admin)

    step("(iii) each node's permanent probe peer")
    for n in ALL:
        call("POST", f"/api/v1/admin/nodes/{n.id}/probe", admin.t, ok=(202,))
    for n in ALL:
        def installed(n=n):
            p = sql_json(f"""SELECT json_build_object('id', id, 'pub', encode(public_key, 'base64'), 'installed', installed_at IS NOT NULL)
                FROM vpn_probe_peers WHERE node_id = '{n.id}' AND engine_id = 'default'""")
            if p and p["installed"]:
                return p
            err = core_sql(f"SELECT coalesce(last_probe_error, '') FROM vpn_node_status WHERE node_id = '{n.id}'")
            if "is not configured" in err:
                raise SystemExit("e2e: the Core's worker has no probe URL: start the Core stack with NODE_PROBE_URL "
                                 "(or PUBLIC_URL) set (docs/testing.md, E2E_ENGINE=awg2)")
            return None
        p = wait(f"node {n.tag}'s probe peer to be installed", installed, 180, 2)
        n.probe_id, n.probe_pub = p["id"], p["pub"].replace("\n", "")
        check(n.probe_pub in n.peers(), f"node {n.tag}: the probe peer {n.probe_id} is in the engine")
        if n.fleet:
            # No pool: the Core gives a fleet engine's probe peer the fleet
            # probe address (provisioning/probepeers.go ProbeRanges).
            allowed = n.state()["peers"][n.probe_pub]["allowed"]
            check(allowed == [FLEET_PROBE], f"node {n.tag}: the probe peer has the fleet probe address {FLEET_PROBE} ({allowed})")
    for n in ALL:
        caught_up(n, "the probe peers")

    step("(i) one customer with a device on each node is suspended")
    plan = call("POST", "/api/v1/admin/plans", admin.t, {"code": "e2e-awg2-" + secrets.token_hex(3), "name": "Agent two-node e2e",
                                                         "duration_days": 30, "device_limit": PER_USER})["id"]
    token, uid = make_customer(admin, plan, "one")
    devices = []
    for n in NODES:
        pub = keypair()[1]
        dev = call("POST", "/api/v1/devices", token, {"name": f"Device {n.tag}", "platform": "linux", "public_key": pub})["id"]
        body = {"device_id": dev, "region_code": n.region}
        conn = wait("an eligible server", lambda body=body: call("POST", "/api/v1/vpn/connect", token, body), 60, 2)["id"]
        devices.append((n, pub, conn))
    for n, pub, conn in devices:
        wait("the connection to become active", lambda conn=conn: call("GET", f"/api/v1/vpn/connections/{conn}", token)["status"] == "active", 60, 0.5)
        other = B if n is A else A
        check(pub in n.peers() and pub not in other.peers(), f"the device in region {n.region} is in node {n.tag}'s engine only")
    before = {n.tag: caught_up(n, "the two devices")["durable"] for n in NODES}
    keys = {pub: n for n, pub, _ in devices}
    call("POST", f"/api/v1/admin/users/{uid}/suspend", admin.t, {"reason": "e2e: the revocation objective"})
    t0 = time.time()
    gone = watch_gone(keys, t0)
    took = max((g - t0) if g else float("inf") for g in gone.values())
    measured["one_customer"] = {"api_answer_to_both_engines_s": round(took, 3)}
    check(took <= OBJECTIVE, f"both keys gone from both engines {took:.2f} s after the API answered (<= {OBJECTIVE:.0f} s)")
    record_sql("one_customer", [uid], 2)
    for n in NODES:
        r = caught_up(n, "the removal")
        check(r["durable"] > before[n.tag], f"node {n.tag}: the removal came as a new revision ({before[n.tag]} -> {r['durable']})")
        check(n.probe_pub in n.peers(), f"node {n.tag}: the probe peer is still in the engine after the deltas")

    step(f"(ii) burst: {BURST} devices alternately on A and B")
    users = []  # (user id, [public keys])
    burst_keys = {}  # public key -> node
    started = time.time()
    for u in range(math.ceil(BURST / PER_USER)):
        tok, buid = make_customer(admin, plan, f"burst{u}")
        mine = []
        for k in range(u * PER_USER, min(BURST, (u + 1) * PER_USER)):
            n = NODES[k % 2]
            pub = keypair()[1]
            dev = call("POST", "/api/v1/devices", tok, {"name": f"Burst {k}", "platform": "android", "public_key": pub})["id"]
            call("POST", "/api/v1/vpn/connect", tok, {"device_id": dev, "region_code": n.region})
            mine.append(pub)
            burst_keys[pub] = n
        users.append((buid, mine))
        if (u + 1) % 10 == 0:
            print(f"  {len(burst_keys)} devices connected, {time.time() - started:.0f} s, {limited[0]} requests answered 429 and retried",
                  flush=True)
    uids = [u for u, _ in users]
    q = f"SELECT count(*) FROM vpn_peers WHERE user_id IN ({ids_sql(uids)}) AND status = 'active'"
    wait(f"all {BURST} connections to become active", lambda: core_sql(q) == str(BURST), 600, 2)
    measured["burst"] = {"devices": BURST, "accounts": len(users), "setup_s": round(time.time() - started, 1), "retried_429": limited[0]}
    check(True, f"{BURST} connections active ({len(users)} accounts, {time.time() - started:.0f} s, {limited[0]} answers 429 retried)")
    for n in NODES:
        mine = {k for k, m in burst_keys.items() if m is n}
        held = n.peers()
        check(mine <= held and not (held & {k for k, m in burst_keys.items() if m is not n}),
              f"node {n.tag}'s engine holds its {len(mine)} burst peers and none of the other node's")
        caught_up(n, "the burst's upserts", timeout=180)

    step("(iii) an Agent restart resumes from its cursor; node a's store is copied while the Agent is stopped")
    rows = {n.tag: sync_row(n) for n in NODES}
    restart_agent(A, admin, lambda: A.x("cp", "-p", f"{STATE}/agent.db", OLD_DB))
    restart_agent(B, admin)
    for n in NODES:
        r = caught_up(n, "after the Agent restart")
        check(r["full_at"] == rows[n.tag]["full_at"] and r["store_id"] == rows[n.tag]["store_id"],
              f"node {n.tag}: the restarted Agent resumed by delta (no new snapshot, the same store_id)")
        mine = {k for k, m in burst_keys.items() if m is n}
        held = n.peers()
        check(mine <= held and n.probe_pub in held, f"node {n.tag}: the burst's peers and the probe peer are in the engine after the restart")

    step(f"(ii) burst: all {len(users)} accounts ({BURST} devices) suspended at once")
    adm = admin.t
    answered = {}
    # Nginx's own limits (20 r/s, burst 40), not the test's pace.
    fast = Pacer(19, 35)

    def suspend(u):
        call("POST", f"/api/v1/admin/users/{u}/suspend", adm, {"reason": "e2e: burst revocation"}, pace=fast)
        answered[u] = time.time()
    first = time.time()
    pool = concurrent.futures.ThreadPoolExecutor(8)
    futures = [pool.submit(suspend, u) for u in uids]
    gone = watch_gone(burst_keys, first, until_done=lambda: all(f.done() for f in futures), timeout=180)
    pool.shutdown()
    for f in futures:
        f.result()
    last = max(answered.values())
    still = [k for k, g in gone.items() if g is None]
    check(not still, f"no burst key left in an engine ({len(still)} left)")
    per_user = {u: max(gone[k] for k in keys_u) - answered[u] for u, keys_u in users}
    worst = max(per_user.values())
    measured["burst"].update({
        "suspensions_answered_within_s": round(last - first, 3),
        "per_account_api_answer_to_engines_s": summary(per_user.values()),
        "first_suspension_to_last_key_gone_s": round(max(gone.values()) - first, 3),
        "last_answer_to_last_key_gone_s": round(max(gone.values()) - last, 3)})
    print(f"  {json.dumps(measured['burst'])}")
    check(worst <= OBJECTIVE, f"every account's keys gone from both engines within {OBJECTIVE:.0f} s of its suspension's answer "
                              f"(worst {worst:.2f} s; all {BURST} gone {max(gone.values()) - last:.2f} s after the last answer)")
    record_sql("burst", uids, BURST)
    for n in NODES:
        caught_up(n, "the burst's removes", timeout=180)
        stays(n, {n.probe_pub}, "the engine holds the probe peer and nothing else after the burst's deltas", 5)

    revoked = set(burst_keys) | set(keys)
    step("(iii) node a's store restored from the old copy: a cursor_regressed snapshot, no revoked key stays")
    row0 = sync_row(A)
    exposure = {"first": None, "last": None}
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            t = time.time()
            if A.peers() & revoked:
                # From the start of the first read that saw one to the end
                # of the last: an upper bound.
                exposure["first"] = exposure["first"] or t
                exposure["last"] = time.time()
            time.sleep(0.1)
    watcher = threading.Thread(target=sample)
    watcher.start()
    try:
        since, started = restart_agent(A, admin, lambda: A.x("cp", "-p", OLD_DB, f"{STATE}/agent.db"))

        def regressed():
            r = sync_row(A)
            return r if r and r["full_at"] and r["full_at"] > since and r["reason"] == "cursor_regressed" else None
        r = wait("node a's cursor_regressed snapshot", regressed, 90, 0.5)
        check(r["store_id"] == row0["store_id"], "node a: a full snapshot, reason cursor_regressed (the same store_id, an older cursor)")
        caught_up(A, "after the cursor_regressed snapshot")
        stays(A, {A.probe_pub}, "after the snapshot the engine holds the probe peer and no revoked key")
    finally:
        stop.set()
        watcher.join()
    window = (exposure["last"] - started) if exposure["last"] else 0.0  # started: set by restart_agent above
    measured["restored_store"] = {"revoked_keys_seen": exposure["first"] is not None, "seen_until_s_after_start": round(window, 3)}
    print("  revoked keys back in the engine after the start of the Agent on the old store: "
          + (f"until {window:.2f} s" if exposure["first"] else "never seen"))
    check(window <= OBJECTIVE, f"node a: no revoked key in the engine later than {OBJECTIVE:.0f} s after the Agent started on the old store")

    step("(iii) node b's agent.db deleted: a new store, a full snapshot, no revoked key comes back")
    row0 = sync_row(B)
    seen = []
    stop.clear()

    def sample_b():
        while not stop.is_set():
            if B.peers() & revoked:
                seen.append(time.time())
            time.sleep(0.1)
    watcher = threading.Thread(target=sample_b)
    watcher.start()
    try:
        since, _ = restart_agent(B, admin, lambda: B.x("rm", "-f", f"{STATE}/agent.db"))

        def new_store():
            r = sync_row(B)
            return r if r and r["full_at"] and r["full_at"] > since and r["store_id"] != row0["store_id"] else None
        r = wait("node b's full snapshot for its new store", new_store, 90, 0.5)
        check(r["reason"] in ("cursor_unknown", "cursor_regressed"),
              f"node b: a new store_id and a full snapshot ({r['reason']})")
        caught_up(B, "after the new store's snapshot")
        stays(B, {B.probe_pub}, "after the snapshot the engine holds the probe peer and no revoked key")
    finally:
        stop.set()
        watcher.join()
    check(not seen, f"node b: no revoked key appeared in the engine at any time ({len(seen)} reads saw one)")
    for n in NODES:
        wait(f"node {n.tag}'s engine to be in sync with the Core again", lambda n=n: e2e.engine_in_sync_awg(admin.t, n.id), 90, 2)

    step("engine drift on a sync node: a key added by hand goes, a peer removed by hand comes back")
    # ADR-0048 decision 2: no public key outside the desired set may remain
    # in the engine. The Core no longer reconciles a sync node on drift (the
    # digest compares the Core with the Agent's store, not with the engine).
    stray = keypair()[1]
    stray_ip = A.subnet.split("/")[0].rsplit(".", 1)[0] + ".200/32"
    hexkey = e2e.base64.b64decode(stray).hex()
    e2e.uapi(f"set=1\npublic_key={hexkey}\nallowed_ip={stray_ip}\n\n", node=A.name)
    check(stray in A.peers(), "node a: a key the Core never sent added to the engine by hand")
    t0 = time.time()
    wait("node a: the key added by hand to be removed", lambda: stray not in A.peers(), 120, 1)
    stray_s = time.time() - t0
    check(True, f"node a: the key added by hand is gone from the engine after {stray_s:.1f} s")
    e2e.uapi(f"set=1\npublic_key={e2e.base64.b64decode(B.probe_pub).hex()}\nremove=true\n\n", node=B.name)
    check(B.probe_pub not in B.peers(), "node b: the probe peer removed from the engine by hand")
    t0 = time.time()
    wait("node b: the probe peer to come back", lambda: B.probe_pub in B.peers(), 120, 1)
    back_s = time.time() - t0
    check(True, f"node b: the probe peer is back in the engine after {back_s:.1f} s")
    measured["drift"] = {"stray_key_removed_s": round(stray_s, 1), "probe_peer_back_s": round(back_s, 1), "poll_s": 1}

    if FLEET:
        fleet_leg(admin, plan)

    step("the legacy path was not used, and the logs")
    for n in ALL:
        cmds = sql_json(f"""SELECT coalesce(json_agg(json_build_object('kind', kind, 'status', status, 'created_at', created_at)), '[]')
            FROM agent_commands WHERE node_id = '{n.id}' AND kind IN ('ensure_peer', 'revoke_peer', 'reconcile')
            AND created_at > '{n.joined_at}'""")
        check(not cmds, f"node {n.tag}: no peer or reconcile command through the mailbox after the join ({cmds[:5]})")
        r = sync_row(n)
        check(r["durable"] == r["desired"] > 0, f"node {n.tag}: durable_revision {r['durable']} = desired_revision {r['desired']}")
        logs = n.logs()
        node_logs = n.logs(n.name)
        hexkey = n.state()["private_hex"]
        forms = [hexkey, e2e.b64_of_hex(hexkey)] if hexkey else []
        check(not any(s in logs or s in node_logs for s in forms), f"node {n.tag}: no server private key in the Agent's or the engine's logs")
        errors = [line for line in logs.splitlines() if "level=ERROR" in line]
        check(not errors, f"node {n.tag}: no ERROR lines in the Agent's log ({len(errors)}){': ' + errors[0] if errors else ''}")

    if FLEET:
        retire_fleet_nodes(admin)
    if SYNC_ROLLBACK:
        rollback(admin, plan)
    else:
        print("\n(the rollback step runs with E2E_SYNC_ROLLBACK=1)")

    print(f"\nmeasurements: {json.dumps(measured, indent=2)}")
    print(f"\ne2e (awg2): {sum(1 for _, ok in e2e.results if ok)}/{len(e2e.results)} checks passed")


def cleanup():
    # Nodes c and d too, with E2E_FLEET unset: an earlier run may have left them.
    for n in (A, B, C, D):
        for c in (n.agent, n.name):
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    subprocess.run(["docker", "network", "rm", NET], capture_output=True)
    for n in (A, B, C, D):
        for v in n.vols:
            subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True)


if __name__ == "__main__":
    error = None
    try:
        main()
    except BaseException as exc:
        error = str(exc) or type(exc).__name__
        for n in ALL:
            for c, lines in ((n.agent, 80), (n.name, 30)):
                r = subprocess.run(["docker", "logs", "--tail", str(lines), c], capture_output=True, text=True)
                print(f"\n--- the last log lines of {c} ---\n{r.stdout}{r.stderr}", flush=True)
        raise
    finally:
        os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
        with open(RESULTS, "w") as f:
            json.dump({"error": error, "checks": [{"check": w, "ok": ok} for w, ok in e2e.results], "measured": measured}, f, indent=2)
        if os.environ.get("E2E_KEEP") != "1":
            cleanup()
