# Architecture

```
  RouteVPN Core ── node gateway (gRPC, mTLS, :9443)
        ▲  Register / Heartbeat / Renew / Connect stream
        │
  routevpn-agent (systemd, user routevpn-agent)
        │  HTTP + API token, 127.0.0.1 only
        ▼
  3x-ui v3.12.0 ── AmneziaWG inbounds ── customer devices
```

One static Go binary, no Docker, no inbound ports. The Agent only dials
out: to the Core's node gateway and to the panel on loopback.

## Packages

| Package | Does |
|---|---|
| `cmd/routevpn-agent` | `enroll`, `check`, `secure-panel`, `run`, `status`, `version` |
| `internal/config` | the `agent.conf` file |
| `internal/identity` | the node key (ECDSA P-256), CSR, certificate, TLS 1.3 config pinned to the Core's CA |
| `internal/gateway` | the gRPC client of the node gateway |
| `internal/xui` | the 3x-ui HTTP API client (no proxies, no redirects, bounded bodies) |
| `internal/engine` | the adapter: panel checks, engine discovery, ensure/remove/reconcile with read-back, handshakes, counters, engine settings (key and parameters) |
| `internal/sealing` | the sealing key and the HPKE transport of engine server keys (the Core's ADR-0035) |
| `internal/agent` | the loops and the command processor |
| `internal/store` | bbolt: applied peers, tombstones, usage epochs, applied engine settings |
| `internal/sysinfo` | CPU, memory, network from `/proc` |
| `api/proto` | a copy of the Core's `routevpn/agent/v1` protocol (`make proto-sync-check`) |

## What runs

| Loop | Interval | Does |
|---|---|---|
| heartbeat | the Core's (default 30 s) | health (OK / DEGRADED / DOWN), engines, system metrics (CPU, memory, network over all interfaces but loopback, uptime; load averages, swap and the root filesystem as `metrics.host`, left out when any of them cannot be read), host facts (`host_info`: os-release `PRETTY_NAME`, kernel release, architecture, CPU model and cores, the 3x-ui and Xray versions the panel reports), capabilities, the sealing public key, how long the previous heartbeat call took (`previous_round_trip`: the node's latency to the Core; not sent on the first call, after a failed one, or above 60 s) |
| stream | always open, reconnects with backoff | receives commands, sends results and events |
| monitor | 30 s | re-reads the panel; restores engine settings changed by hand; when Xray restarted, checks for drift, then reports `EngineRestarted` |
| handshake | `HANDSHAKE_INTERVAL` | `PeerHandshake` for handshakes that advanced; reads 3x-ui's AmneziaWG device failures for health |
| usage | `USAGE_INTERVAL` | `PeerUsage` with per-peer epochs and sequence numbers |
| drift | `DRIFT_INTERVAL` | `PeerDrift` when 3x-ui differs from what was applied |
| renew | at the Core's `renew_after` | new key and certificate, swapped in without a restart |
| housekeeping | 1 h | prunes tombstones older than 30 days |

The capabilities are `peers.v1`, `engines.v1` and `engine_settings.v1`,
whatever the panel's state: the Core drops non-default engines' peers from
a reconciliation for an Agent without `engines.v1`, and manages the
engines' keys and parameters only for an Agent with `engine_settings.v1`
([Engine settings](#engine-settings)). `run` always has a sealing key, so
it always sends all three.

Usage readings are taken under the same lock as commands (a reading from
before a client was re-created can never land in the new usage epoch), and
usage is reported before any command that may remove or re-create a client.
Command deadlines are compared with the Core's clock (the offset from each
heartbeat's `server_time`). After a certificate renewal the Agent reconnects,
so the new certificate is the one presented.

Health: **DOWN** when the panel is unreachable or refused (see
[3x-ui.md](3x-ui.md)), no engine is usable, or 3x-ui keeps failing to
bring up or update every engine's AmneziaWG device; **DEGRADED** when it
fails for some engines' devices, or when Xray is not running; otherwise
**OK**. The device check uses the panel's log lines, read by the
handshake loop ([3x-ui.md](3x-ui.md#runtime-facts)). Engines that are left out while another works
appear only in the message, so one bad extra inbound does not take the node
out of service.

## Commands

Commands are applied in order, and each result is cached by `command_id`
for 10 minutes, so a re-delivered command is answered without being applied
twice. A command past its deadline is refused (`UNAVAILABLE`) without being
applied.

**Batching.**
- Every change of a 3x-ui inbound's clients resets the sessions of all of
  them for about 15 s ([3x-ui.md](3x-ui.md)). So EnsurePeer and RevokePeer
  commands that arrive within `BATCH_WINDOW` (default 1 s) of the first are
  applied together. That is one panel `Inspect`, one bulk delete and one
  bulk create (`Engine.Apply`), and costs one reset instead of one per peer.
- A Reconcile, or a second command for a peer already in the batch, ends
  the batch; it is handled next, so the order is kept.
- Each command gets the result it would get alone. Tombstones and older
  generations are answered from the store, replays from the cache, and
  failures are reported per peer.
- A lone command is applied as before, with a single-client call verified
  by reading the client back.

- **EnsurePeer**: applies the peer if its generation is newer than both the
  applied one and the peer's tombstone; otherwise answers `OK` with the
  current applied generation and changes nothing. The Core marks a peer
  active only when the applied generation reaches its own.
- **RevokePeer**: removes the client, then raises the tombstone, so a late
  EnsurePeer of an older generation can never bring the peer back.
- **Reconcile**: makes the panel's managed clients equal the desired set
  (minus tombstoned peers) with bulk calls, verifies the result, and reports
  the applied list. A desired peer that fails is left as it is (never
  deleted because it failed); clients that are not desired are removed.

Errors map to `INVALID_ARGUMENT` (permanent: a bad request),
`FAILED_PRECONDITION` (the panel cannot take it now, e.g. an address outside
the inbound) and `UNAVAILABLE` (retry).

## Engine settings

The Core holds every engine's server private key and client parameters
(its ADR-0035): one set of AmneziaWG parameters for all nodes, changed on
its admin page. The Agent applies them and never generates a server key
or a parameter for an engine.

- **Sealing key.** `run` loads `STATE_DIR/sealing.key`, an X25519 key it
  generates on first start (0600). Every heartbeat carries its public half
  with the capability `engine_settings.v1`. Keys travel only sealed to it
  or to the Core: single-shot HPKE (RFC 9180; DHKEM(X25519, HKDF-SHA256),
  HKDF-SHA256, AES-256-GCM) with the info `routevpn engine key v1
  <core-to-agent|agent-to-core>` NUL node ID NUL engine ID, so a sealed key
  opens for one node, one engine and one direction (`internal/sealing`, the
  same as the Core's `internal/engines/crypto.go`).
- **ExportEngineKey.** The Core asks once for an engine's existing key, so
  that customer configurations keep working. The Agent reads the inbound's
  private key, checks that it belongs to the public key the engine
  reports, and answers with it sealed to the Core's key.
- **EnsureEngine.** The Core sends the key (sealed), the parameters and a
  generation. The Agent checks the parameters by the Core's rules, opens
  the key, and compares with the engine. Only if the key or a parameter
  differs does it write them: it reads the inbound
  (`/panel/api/inbounds/get/:id`), sets the server's `privateKey`,
  `publicKey` and every parameter field (an absent parameter is written
  blank, 0 or off, so the inbound holds exactly the set), sends the whole
  inbound back unchanged otherwise (`/panel/api/inbounds/update/:id`; 3x-ui
  keeps the stored clients) and reads it back. 3x-ui restarts the engine's
  device then, so every session of that engine reconnects once. The Agent
  keeps the command in `agent.db`, the key still sealed, and answers with
  the generation. A generation below the one applied last is answered with
  that one and changes nothing.
- **Restore.** The monitor loop compares every engine with the settings
  last applied and puts them back when they differ (an edit in the panel,
  a restored panel backup), without waiting for the Core. It reads the
  panel under the command lock, so it never undoes a command applied
  meanwhile. A failed restore is tried again after 5 minutes.
- **Errors.** A key sealed to another sealing key (lost `sealing.key`),
  node or engine, or an engine that is not usable now, is
  `FAILED_PRECONDITION`; parameters the Core's rules refuse are
  `INVALID_ARGUMENT`; 3x-ui refusing the settings is `FAILED_PRECONDITION`
  with its message. No key, sealed or not, is logged or put in a result
  message.
