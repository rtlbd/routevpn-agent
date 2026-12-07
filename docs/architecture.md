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
| `internal/engine` | the adapter: panel checks, engine discovery, ensure/remove/reconcile with read-back, handshakes, counters |
| `internal/agent` | the loops and the command processor |
| `internal/store` | bbolt: applied peers, tombstones, usage epochs |
| `internal/sysinfo` | CPU, memory, network from `/proc` |
| `api/proto` | a copy of the Core's `routevpn/agent/v1` protocol (`make proto-sync-check`) |

## What runs

| Loop | Interval | Does |
|---|---|---|
| heartbeat | the Core's (default 30 s) | health (OK / DEGRADED / DOWN), engines, system metrics, capability `peers.v1` |
| stream | always open, reconnects with backoff | receives commands, sends results and events |
| monitor | 30 s | re-reads the panel; when Xray restarted, checks for drift, then reports `EngineRestarted` |
| handshake | `HANDSHAKE_INTERVAL` | `PeerHandshake` for handshakes that advanced; reads 3x-ui's AmneziaWG device failures for health |
| usage | `USAGE_INTERVAL` | `PeerUsage` with per-peer epochs and sequence numbers |
| drift | `DRIFT_INTERVAL` | `PeerDrift` when 3x-ui differs from what was applied |
| renew | at the Core's `renew_after` | new key and certificate, swapped in without a restart |
| housekeeping | 1 h | prunes tombstones older than 30 days |

The capabilities are always `peers.v1` and `engines.v1`, whatever the
panel's state: the Core drops non-default engines' peers from a
reconciliation for an Agent without `engines.v1`.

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
