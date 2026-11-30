# 3x-ui: what the Agent relies on

The Agent manages **3x-ui v3.10.0 only** (`xui.SupportedVersion`). Every
behaviour below was observed on the official v3.10.0 release (sha256
`b647a3e7…ca40d`, the same file `test/xui/run.sh` downloads) and most of it
is exercised by `make test-xui` and `make test-e2e`. Another version is
refused until it has been verified the same way.

## What the Agent refuses (nothing is applied, status DOWN)

| Finding | Why | Fix |
|---|---|---|
| version ≠ 3.10.0 | unverified API behaviour | install 3x-ui v3.10.0 |
| panel listens on a non-loopback address (`webListen` empty = all interfaces) | the API holds admin power | `x-ui setting -listenIP 127.0.0.1` (or `install.sh --secure-panel`) |
| subscription server enabled on a non-loopback address | it publishes client configurations, which RouteVPN delivers itself | Panel Settings → Subscription off (or `--secure-panel`); it is **on, on all interfaces, by default** |
| LDAP sync with auto-delete | it may delete RouteVPN's clients | turn auto-delete off |
| Xray routing that could deliver tunnel traffic to 127.0.0.1 or ::1 | VPN clients would reach the panel and Xray's API | keep the default rule sending `geoip:private` to the blackhole outbound (or the direct outbound's `finalRules` block) before any rule that could match |
| the panel's socket is not owned by root | another program holds the port; the token is not sent | find it (`ss -ltnp`) and restart 3x-ui |
| `XUI_URL` not on loopback | — | the Agent's configuration check |

## Engines

An engine is one AmneziaWG inbound. It is left out (the others keep
working; the reason is in the heartbeat message and in `check`) when it is
disabled, its server key is invalid, its IPv4 subnet is not /8–/30 or has
host bits set, its IPv6 subnet is not /64–/120, it uses an external
interface, it uses an AmneziaWG 3.1 option (header protection, content
padding, timing ranges, random trailers, disable cookies — official
clients' support is not verified), its obfuscation parameters break the
Core's rules, or its subnets overlap another engine's.

## Clients

- The Agent owns clients whose e-mail is `rv-<peer UUID>` and nothing else.
  Clients created by hand are never read for usage, changed or deleted.
- Each client has the device's public key (never a private key: the panel
  field stays empty), the addresses the Core allocated, `enable=true`, no
  quota, no expiry and no IP limit; quotas and expiry are the Core's job.
- Every change is read back (`clients/get`): 3x-ui **silently** replaces an
  address outside the inbound's subnets, and `clients/update` is a full
  replacement (an omitted `enable` disables the client). A change that does
  not read back exactly is undone (a just-created client is deleted) and
  reported as failed.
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

  | Change | Tunnel without traffic |
  |---|---|
  | `clients/add` (one) | 15 s |
  | `clients/bulkCreate` (ten) | 16 s |
  | `clients/del` (one) | 15 s |
  | `clients/bulkDel` (ten) | 15 s |

  A bulk call costs one reset however many clients it carries. The Agent
  therefore applies the peer commands that arrive within `BATCH_WINDOW`
  with one bulk delete and one bulk create ([architecture.md](architecture.md#commands)),
  and the Core keeps a device's peer across disconnects (its ADR-0028). The
  Xray restart that 3x-ui does within 30 s of each change caused no
  further gap.

## Runtime facts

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
- Handshakes come from `server/amneziawglogs`.
- `x-ui setting -getApiToken -tokenName routevpn-agent -tokenScope admin`
  rotates the named token (older ones with that name stop working), so
  running the installer twice never piles up admin tokens.
- The default Xray template blocks private destinations; tunnel traffic to
  the public internet is unaffected.
