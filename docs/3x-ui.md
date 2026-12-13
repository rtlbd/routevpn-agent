# 3x-ui: what the Agent relies on

The Agent manages **3x-ui v3.12.0 only** (`xui.SupportedVersion`). Every
behaviour below was observed on the official v3.12.0 release
(`x-ui-linux-amd64.tar.gz`, sha256 `1ec662ba…416bafd2`, the same file
`test/xui/run.sh` downloads) and most of it is exercised by `make test-xui`
and `make test-e2e`. Most of it was first observed on v3.10.0, which the
Agent managed before; where v3.12.0 differs, this page says so. Another
version is refused until it has been verified the same way.

The Agent never upgrades 3x-ui. `install.sh --install-xui` (used by the
Core's one-command setup, [install.md](install.md#one-command-setup-from-the-core))
installs it on a server that has none: exactly this release, downloaded from
GitHub and checked against sha256 values pinned in `install.sh`:

| File | sha256 |
|---|---|
| `x-ui-linux-amd64.tar.gz` | `1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2` |
| `x-ui-linux-arm64.tar.gz` | `0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3` |

The amd64 value is the one the tests have used since v3.12.0 was adopted.
The arm64 value was computed from the GitHub download on 2026-12-10; the
arm64 release has not run in our tests. Both equal the `.sha256` files
published with the release, as fetched that day. The installer does what
3x-ui's own `install.sh` does for a systemd distribution (files in
`/usr/local/x-ui`, `x-ui.sh` as `/usr/bin/x-ui`, the release's
`x-ui.service.debian`, `.rhel` or `.arch` by the distribution's `ID`, and
the same `x-ui.service.d/10-xui-sandbox.conf` drop-in), with these
differences: files are owned by root (the archive says uid 1001); `x-ui.sh`
comes from the checked archive (identical to the tag's copy); the panel is
bound to 127.0.0.1 before its first start; no SSL certificate, PostgreSQL,
fail2ban or extra packages are set up, and `x-ui migrate` is not run (a new
database needs none). The random login is set with `x-ui setting -username
-password -port -webBasePath -listenIP`, and each change must report success
(the CLI can print an error and exit 0).

## What the Agent refuses (nothing is applied, status DOWN)

| Finding | Why | Fix |
|---|---|---|
| version ≠ 3.12.0 | unverified API behaviour | install 3x-ui v3.12.0 |
| panel listens on a non-loopback address (`webListen` empty = all interfaces) | the API holds admin power | `x-ui setting -listenIP 127.0.0.1` (or `install.sh --secure-panel`) |
| subscription server enabled on a non-loopback address | it publishes client configurations, which RouteVPN delivers itself | Panel Settings → Subscription off (or `--secure-panel`); it is **on, on all interfaces, by default** |
| LDAP sync with auto-delete | it may delete RouteVPN's clients | turn auto-delete off |
| the panel manages other 3x-ui nodes (3x-ui's multi-node mode, Nodes page) | a second manager: a managing panel pushes its own clients to its nodes | one standalone 3x-ui per node; remove the nodes |
| an enabled API token with scope `node-sync` or `node-admin` | it lets another 3x-ui manage this one as a node, and undo or delete RouteVPN's clients | delete the token (Settings → Security → API Token) |
| Xray routing that could deliver tunnel traffic to 127.0.0.1 or ::1 | VPN clients would reach the panel and Xray's API | keep the default rule sending `geoip:private` to the blackhole outbound (or the direct outbound's `finalRules` block) before any rule that could match |
| the panel's socket is not owned by root | another program holds the port; the token is not sent | find it (`ss -ltnp`) and restart 3x-ui |
| `XUI_URL` not on loopback | — | the Agent's configuration check |

## Engines

An engine is one AmneziaWG inbound of this panel (an inbound with a
`nodeId` runs on another server and is never one). It is left out (the
others keep working; the reason is in the heartbeat message and in
`check`) when it is disabled, it runs in **kernel mode** (v3.11.0 and
later: the AmneziaWG kernel module instead of the panel's embedded device;
its traffic is then routed by the host and bypasses Xray's routing rules,
which keep VPN clients away from the panel and private addresses), its
server key is invalid, its IPv4 subnet is not /8–/30 or has
host bits set, its IPv6 subnet is not /64–/120, it uses an external
interface, its parameters break the Core's rules (the AmneziaWG 3.1
options — header protection, content padding, timing ranges, random
trailers, disable cookies — are reported like the others, and checked by
the same rules as the Core's), or its subnets overlap another engine's.

## Engine settings

The Core sets each engine's server key and parameters
([architecture.md](architecture.md#engine-settings)). What the Agent
relies on, from v3.12.0's source (`internal/web/service/inbound.go`,
`inbound_amneziawg.go`):

- `/panel/api/inbounds/get/:id` returns the whole inbound, the server's
  `privateKey` included; `/panel/api/inbounds/update/:id` takes a whole
  inbound back. The update keeps the stored clients and enable flag
  whatever the body says, and takes the other fields from the body, so the
  Agent sends back what it read with only the server fields changed.
- With `privateKey` set, the panel keeps the `publicKey` it is sent (it
  derives one only when that is empty), so the Agent sends both.
- Blank `h1`–`h4` fall back to the engine defaults, blank `i1`–`i5` and
  3.1 fields are off; the panel validates the set as the Core does.
- After saving, the panel reconfigures the running device in place
  (`amneziawgnet`: amneziawg-go's `IpcSet` with the keys and every
  obfuscation field; no new "started embedded interface" line). Clients
  with the old key or parameters stop working from then on: they need the
  configuration the Core issues for the new settings.

The Agent reads the inbound back after the update; a set the panel did not
store as sent is reported as a failure. `TestRealPanelEngineSettings`
(`make test-xui`) writes a set with every 3.1 field and then a plain one to
a real inbound with a client, and checks the stored values, the client,
the key read back, and that the device logs no failure in the 25 s after
the change. The end-to-end test ([testing.md](testing.md#end-to-end-test),
step 11) changes the settings through the Core and moves traffic with the
official client on the configuration issued again; the old configuration
stops passing traffic once the Agent has applied them. Those values leave
out `S3`/`S4` = 0, as the Agent reports them (the Core's canonical form
does the same).

## Clients

- The Agent owns clients whose e-mail is `rv-<peer UUID>` and nothing else.
  Clients created by hand are never read for usage, changed or deleted.
- Each client has the device's public key (never a private key: the panel
  field stays empty), the addresses the Core allocated, `enable=true`, no
  quota, no expiry and no IP limit; quotas and expiry are the Core's job.
- Every change is read back (`clients/get`): 3x-ui **silently** replaces an
  address outside the inbound's subnets. A change that does not read back
  exactly is undone (a just-created client is deleted) and reported as
  failed.
- `clients/update` keeps every field it is not sent and clears one sent
  empty or zero (v3.12.0; v3.10.0 replaced the whole client). The Agent
  sends every field it relies on, with its value.
- Fields the Agent never sets are checked too: a preshared key, forwarded
  ports (`forwardedPorts`) and extra WireGuard devices (`wireguardDevices`;
  v3.12.0 refuses to add devices to an AmneziaWG client). One of them on a
  managed client was added by hand. An update would keep a preshared key,
  so such a client is deleted and created again, and drift is reported.
- `clients/bulkCreate` skips the subnet check, so the Agent checks placement
  itself before every bulk call. Bulk calls are used in chunks of 500
  (2 000 peers reconcile in about 2 s on the test machine).
- A missing client is `success:false` with "record not found"; that is the
  only "not found" the Agent accepts as already removed.
- **Every change of an inbound's clients resets all its sessions.** 3x-ui
  replaces the inbound's whole peer set (`replace_peers`), so every
  connected client loses its session and recovers only after WireGuard's own
  timers: 10 s keepalive and a 5 s rekey timeout. Measured with a real
  tunnel, an HTTP request every 0.3 s, and the tunnel stable for 50 s before
  each change:

  | Change | v3.10.0 | v3.12.0 |
  |---|---|---|
  | `clients/add` (one) | 15 s | 15 s |
  | `clients/bulkCreate` (ten) | 16 s | 16 s |
  | `clients/del` (one) | 15 s | 15 s |
  | `clients/bulkDel` (ten) | 15 s | 15 s |

  v3.12.0's release notes say a WireGuard client change no longer cuts the
  others. That is plain WireGuard only: on AmneziaWG v3.12.0 behaves as
  v3.10.0 did.

  A bulk call costs one reset however many clients it carries. The Agent
  therefore applies the peer commands that arrive within `BATCH_WINDOW`
  with one bulk delete and one bulk create ([architecture.md](architecture.md#commands)),
  and the Core keeps a device's peer across disconnects (its ADR-0028). The
  Xray restart that 3x-ui does within 30 s of each change caused no
  further gap.

## Runtime facts

- A deleted client is gone from `/panel/api/clients/list` as soon as the API
  answers, but the running AmneziaWG interface can still pass its traffic
  for a moment after that: in CI a request through a just-revoked peer got
  through about 1 s after the Agent's change. The e2e test therefore
  requires a revoked tunnel to stop within 10 s and to still be closed 20 s
  after the revocation ([testing.md](testing.md)).
- AmneziaWG runs **inside the panel process** (`amneziawgnet`); Xray carries
  the tunnel traffic onwards. An AmneziaWG interface runs only while its
  inbound has at least one enabled client, so "not running" is normal on an
  idle node and is not used as a health signal.
- AmneziaWG traffic enters Xray through a SOCKS inbound tagged like the
  AmneziaWG inbound, so the Xray template's routing rules apply to it. The
  default template blocks private destinations twice: a routing rule to the
  blackhole outbound and the direct outbound's `finalRules`.
- With a domain set (`webDomain`), 3x-ui answers an empty 403 to any other
  Host header; with a certificate it serves HTTPS for that domain. The
  Agent then sends `XUI_SERVER_NAME` as the Host and TLS name while it
  connects to 127.0.0.1.
- `appStats.uptime` in `/panel/api/server/status` is **Xray's** uptime. Xray
  restarts with the panel service, and 3x-ui also restarts it to apply a
  client or inbound change: on an AmneziaWG inbound, adding or deleting a
  client restarts Xray within 3x-ui's 30-second check (deleting the last
  client did not). The status holds nothing that tells the two apart.
  On a later Xray start time the Agent first checks for drift (and
  reports the peers that differ, so a change by hand is reported as
  drift), then sends `EngineRestarted`, and the Core reconciles; the
  reconciliation is idempotent, so the restarts that follow the Agent's
  own changes cost one reconciliation each and change nothing.
  `restartPanel` in the UI only restarts the web server (SIGHUP) and does not
  touch the data plane, so it is correctly not reported.
- Traffic: a client's `traffic.up` is what the panel received **from** the
  client (the Core's `rx_bytes`), `traffic.down` what it sent to it
  (`tx_bytes`). Verified end to end with a 2 MiB download. Counters live in
  the panel database and survive restarts; if one ever goes down, the Agent
  starts a new usage epoch so the Core never double counts.
- Handshakes come from `server/amneziawglogs`, which also returns the
  panel's newest log lines about AmneziaWG (`events`).
- **Device failures.** 3x-ui's AmneziaWG job reconciles every inbound's
  device every 10 s. When it cannot bring a device up or apply the
  inbound's clients to it, it logs `amneziawgnet: reconcile failed for
  inbound N: …` on every run and keeps the device as it was, so new
  clients do not reach it. A successful run logs nothing; a start logs
  `started embedded interface awgN for inbound N`. The Agent reads these
  lines at every handshake interval: an engine whose inbound logged a
  **new** failure line within the last `HANDSHAKE_INTERVAL` + 30 s counts
  as failing (lines from before the Agent started are ignored). Every
  engine failing makes the node **DOWN**, some of them **DEGRADED**: in
  both cases the Core stops placing new devices on the node, and it
  reconciles the node once it is healthy again. Checked against a real
  panel (`TestRealPanelDeviceDown`) with a client whose key 3x-ui stores
  but cannot apply (`invalid public key`).
- **Known gap: a taken port.** On v3.12.0, when an inbound's UDP port is
  already in use at the moment its first client is added, the device
  sometimes starts without logging any failure and without listening on
  that port (three of our four test runs); clients then cannot
  connect and nothing in the API shows it. The Agent cannot detect this.
  Keep the AmneziaWG ports free of other services, and check with
  `ss -ulpn` on the node after adding an engine.
- `x-ui setting -getApiToken -tokenName routevpn-agent -tokenScope admin`
  rotates the named token (older ones with that name stop working), so
  running the installer twice never piles up admin tokens.
- `setting/all` returns secrets (bot tokens, LDAP and SMTP passwords, the
  2FA secret) redacted: empty, with a `has…` flag. `setting/update` keeps a
  secret it is sent empty, so `secure-panel`, which sends the settings back
  with only the listen and subscription settings changed, keeps them
  (checked by `make test-xui`).
- A fresh v3.12.0 panel, like v3.10.0, has the default admin login (the
  installer refuses it, or replaces it with `--install-xui`) and its
  subscription server on, on all interfaces.
- `inbounds/add` with the body `create-inbound` sends (the shape of
  `test/e2e/run.py`, plus `kernelMode: false`) creates the inbound with a
  generated key pair and answers with it (checked by
  `TestRealPanelCreateInbound`). Because a device may silently fail to
  listen on a UDP port another program holds ("a taken port" above),
  `create-inbound` first checks `/proc/net/udp{,6}` itself.
- The default Xray template blocks private destinations; tunnel traffic to
  the public internet is unaffected.
