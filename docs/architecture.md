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
| `internal/store` | bbolt: applied peers, tombstones, usage epochs, applied engine settings; on awg the desired peers and the refusal and time marks |
| `internal/sysinfo` | CPU, memory, network from `/proc` |
| `api/proto` | a copy of the Core's `routevpn/agent/v1` protocol (`make proto-sync-check`) |

## What runs

| Loop | Interval | Does |
|---|---|---|
| heartbeat | the Core's (default 30 s) | health (OK / DEGRADED / DOWN), engines, system metrics (CPU, memory, network over all interfaces but loopback, uptime; load averages, swap and the root filesystem as `metrics.host`, left out when any of them cannot be read), host facts (`host_info`: os-release `PRETTY_NAME`, kernel release, architecture, CPU model and cores, the 3x-ui and Xray versions the panel reports, the engine backend `engine_backend` (`xui` or `awg`, always sent, also while the engine is down) and with `awg` the pinned amneziawg-go release `awg_version` from `AWG_VERSION_FILE`, empty when that file is missing or malformed), capabilities, the sealing public key, how long the previous heartbeat call took (`previous_round_trip`: the node's latency to the Core; not sent on the first call, after a failed one, or above 60 s) |
| stream | always open, reconnects with backoff | receives commands, sends results and events |
| monitor | 30 s | re-reads the panel; restores engine settings changed by hand; when Xray restarted, checks for drift, then reports `EngineRestarted` |
| handshake | `HANDSHAKE_INTERVAL` | `PeerHandshake` for handshakes that advanced, on awg with the address the peer connects from ([below](#peer-addresses)); reads 3x-ui's AmneziaWG device failures for health |
| usage | `USAGE_INTERVAL` | `PeerUsage` with per-peer epochs and sequence numbers |
| drift | `DRIFT_INTERVAL` | `PeerDrift` when 3x-ui differs from what was applied; on a sync node also a local reconcile now, also for an engine key no peer names (not in `PeerDrift`) |
| renew | at the Core's `renew_after` | new key and certificate, swapped in without a restart |
| housekeeping | 1 h | prunes tombstones older than 30 days |
| sync (awg only) | when a PeerSync is stored, at a failed peer's retry time, at most 10 s apart; status every 60 s; local reconcile every 15 min ± 90 s and on drift | applies stored revision sync work to the engine, reports `PeerApplyStatus` (REMOVE outcomes again every 60 s until pruned), sends `sync_status`, reconciles the engines with the stored desired set ([Revision sync](#revision-sync-peersyncv1)) |

The capabilities are `peers.v1`, `engines.v1` and `engine_settings.v1`,
whatever the panel's state: the Core drops non-default engines' peers from
a reconciliation for an Agent without `engines.v1`, and manages the
engines' keys and parameters only for an Agent with `engine_settings.v1`
([Engine settings](#engine-settings)). `run` always has a sealing key, so
it always sends all three. With `ENGINE_BACKEND=awg` it also sends
`peersync.v1` ([Revision sync](#revision-sync-peersyncv1)), and each
heartbeat carries the sync status in `sync` (display only); a 3x-ui Agent
never does.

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

### Peer addresses

On awg, `PeerHandshake.endpoint_ip` is the address the device connects
from, as the engine has it (the Core's ADR-0058): without the port, IPv4
or IPv6, empty when the engine reports none or one with a zone. The 3x-ui
engine always leaves it empty. It does not change what is reported when:
a device that moved to another network is reported with its next handshake
(about every two minutes while it is in use), not before. At most 1,000
handshakes go in one message, about 130 kB with an IPv6 address each (the
gateway's limit is 4 MiB). The address is never logged or stored
([security.md](security.md#what-never-happens)).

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

## Direct AmneziaWG engine

`ENGINE_BACKEND=awg` (phase 1 of Instant Connect; the Core's ADR-0048)
replaces 3x-ui with `amneziawg-go` processes the Agent drives over their
UAPI sockets (`internal/engine/awg`, wired in `cmd`). Everything in this
section applies only then; a 3x-ui node behaves, validates and stores
exactly as above. `internal/agent` reaches the engine through `Engine`
and the optional `LocalEngine` (`InstanceID`, `Configured`, `Wipe`); it
never imports the engine package.

The engine keeps no peer and no key across its own restart, so the Agent
keeps the Core's desired peers.

- **Desired peers.** Bucket `desired`, `peer_id` →
  `{gen, public_key, allowed_ips, engine_id, not_after, updated_at}`
  (`not_after` is set only by a PeerSync whose peer carries it). It is created on the first
  write, so a 3x-ui node's `agent.db` never has it. `agent.Directory`
  serves it to the engine, which knows peers only by public key; a record
  that cannot be decoded or parsed names no peer (treated as removed).
- **Write order.** EnsurePeer: fence, `PutDesired` (fsynced), engine,
  `SetApplied`, then `OK`; a failed engine change keeps the desired record
  and the peer goes to the retry loop. A new public key for a known peer
  removes the old key first, while the directory still names it.
  RevokePeer: fence, engine removal, then `RevokeDesired` (desired and
  applied deleted, tombstone raised, one transaction); a failed removal
  keeps the desired record. Reconcile: `PutDesiredSet` replaces the whole
  set and marks it complete (`meta awg.desired_complete=1`) before the
  engine is reconciled. Batched commands follow the same order.
- **Fencing.** An EnsurePeer not above the tombstone, or below the
  applied or the desired generation, changes nothing and is answered with
  the applied generation. A RevokePeer below the desired generation
  changes nothing and is answered `OK`, `removed=false`: an older
  revocation never deletes a newer peer (3x-ui keeps today's rule).
- **Start.** Before the first dial, under the command lock: the refusal
  mark and the Core time are loaded; every engine's socket is waited for
  (at most 30 s; a later one is restored when it appears). Per engine:
  its settings are put back (the stored ones; a running key with no
  record is recorded; an engine without any key gets one generated once,
  X25519 with fresh parameters, sealed to the Agent's own sealing key and
  recorded at generation 0 before it is applied; the Core may replace it
  with EnsureEngine). Then the peers, tombstoned ones left out: a new or
  empty store, or an unreadable record, first wipes the engine (it never
  adopts peers the store does not name); with a complete set the engine
  is reconciled to it; otherwise the desired peers are applied and
  nothing else is removed until the first Core Reconcile. Verified peers
  get their applied records; peers the engine (re)created get a new usage
  epoch.
- **Engine restart.** Every engine's `InstanceID` (the process behind the
  socket) is read every second; a new one runs the same restore. A
  restore that fails as a whole is retried with the backoff below. The
  monitor loop still reports `EngineRestarted` (the view's uptime comes
  from the engines' processes), so the Core also reconciles (not a
  revision sync node: see below). The instance ID of each engine restored
  is recorded in `meta` (`engine_instance/<engine>`).
- **Retry.** Peers whose engine change failed are applied again on their
  own, with exponential backoff and full jitter from 1 s to 5 min, at
  most 1000 a round; a peer revoked or replaced meanwhile leaves the set.
- **Refusal.** `UNAUTHENTICATED` from Heartbeat or Connect counts only
  when seen twice: the first one reconnects, and only a second one on the
  fresh connection at least 30 s later confirms it. (gRPC reports an
  unverified gateway as `UNAVAILABLE`, so the status came from the Core
  over a session verified against `CORE_CA_FILE`.) Then `refused_at` is
  written (fsynced) and every engine is wiped. While it stands nothing is
  restored or retried and no stream is opened; only an accepted heartbeat
  clears it, and the Core's reconciliation on the next stream brings the
  peers back. It survives a restart.
- **Time.** The highest Core time seen (`core_time_floor`) and the clock
  offset (`clock_offset`) are kept in `meta`; the offset is used from the
  start. Tombstones are pruned by the later of the node's clock plus the
  offset and the floor plus the time since it was seen (monotonic), so a
  clock reset at boot neither keeps them forever nor needs the Core.
- **Batching.** `BATCH_WINDOW` defaults to 0 on awg: a command is applied
  at once, together with the peer commands already queued behind it (at
  most 500), without waiting.

## Revision sync (`peersync.v1`)

Phase 2 of Instant Connect (the Core's ADR-0048 decisions 24–28, plan
§23; protocol: the Core's `docs/grpc/agent-protocol.md`, "Revision sync").
Only with `ENGINE_BACKEND=awg`: the Agent advertises `peersync.v1`, and
the Core then sends `PeerSync` instead of EnsurePeer, RevokePeer and
Reconcile. A 3x-ui Agent does not advertise it and answers any `PeerSync`
`INVALID_ARGUMENT` without reading the panel. Code: `internal/agent/sync.go`,
`internal/store/sync.go`.

**Two paths that never wait on each other.**
- *Receipt.* A `PeerSync` is handled on the stream's command goroutine
  before anything else: no deadline check, no engine `Inspect`, not
  batched, and without the command lock the engine work holds. It is
  checked and stored in one fsynced bbolt transaction, then answered with
  one `CommandResult` carrying a `SyncAck` (cached by `command_id` for 10
  minutes like every result). A slow or stuck engine never holds the
  cursor back.
- *Apply.* The sync loop (one goroutine, owned by `Run`, ended by its
  context) wakes after each stored `PeerSync`. Under the command lock it
  applies the pending peers: removals first (`Engine.Apply` with only
  removes, usage flushed before), then upserts (`Engine.Apply` with only
  ensures), at most 1000 peers a round, each engine call in the engine's
  batches with read-back. A peer is ok only from the read-back: an upsert
  when the engine holds it exactly at its generation, a remove when no
  engine holds its key. Each outcome is stored, then sent as
  `PeerApplyStatus` (at most 1000 results per event). A failed peer is
  retried on its own, full jitter 1 s to 5 min, without a new revision;
  each outcome is reported.

**Messages.**

| Mode | Stored | Answer |
|---|---|---|
| `DELTA` | when `from_revision` is the cursor: removes, then upserts, then the cursor `to_revision` | `OK` + `SyncAck{to_revision}`; `to_revision` at or below the cursor: `OK`, nothing changes; otherwise `FAILED_PRECONDITION` + `SyncAck{cursor}` |
| `SNAPSHOT_BEGIN` | staging for `snapshot_id` (another ID's staging is discarded) | `OK` + `SyncAck{cursor, snapshot_id, chunks_stored}`: the chunks already stored from 0 without a gap (a retry resumes there) |
| `SNAPSHOT_CHUNK` | the chunk under its index (a stored one is kept) | `OK` + `chunks_stored`; no staging: `FAILED_PRECONDITION`, `chunks_stored` 0 |
| `SNAPSHOT_END` | validate, then in one transaction replace the desired set, cursor and snapshot revision = `to_revision`, staging cleared | `OK` + `SyncAck{to_revision, snapshot_id, chunk_count}`, then `sync_status`; a missing chunk: `FAILED_PRECONDITION` + `chunks_stored`; invalid: see below |
| `REMOVE_ONLY` | removes and tombstones, at any cursor (none, regressed, during a snapshot transfer, after leaving); the cursor does not move; the removals are applied at once, also while a restore waits for the first contact (below) | `OK` + `SyncAck{cursor}`, never `FAILED_PRECONDITION` |

A replayed `SNAPSHOT_BEGIN`, chunk or `SNAPSHOT_END` of the snapshot
already committed is answered `OK` with all chunks stored. A `PeerSync`
for another node, a peer ID that is not a canonical UUID, a generation 0,
a peer listed twice, or more than 131,072 peers in one message is
`INVALID_ARGUMENT` and stores nothing. A store write that fails is
`INTERNAL` without a `SyncAck`.

**Generations and peers.**
- An upsert not above the peer's tombstone or desired generation is
  ignored; a remove below the desired generation is ignored.
- A remove deletes the desired record, raises the tombstone and leaves
  a pending remove that **keeps the desired record it replaced**
  (`removing`). `agent.Directory` falls back to it: `Peer` (asked only
  for removals) returns the kept record, and `Peers` still names the peer
  while its key is in the engine (so its last usage is read before the
  removal, and the engine never takes it for a foreign key). The applied
  record stays until the removal is read back. So a remove whose desired
  record is already gone, also after a restart, still takes the key out
  of the engine, and REMOVE is reported ok only then. A kept key that a
  desired peer now uses is never named for the removal.
- An upsert that fails `engine.ParsePeer` (or a new peer past 65,536)
  fails that peer only (`invalid_peer` / `too_many_peers`, not retried);
  the message is stored. Its old key, if any, is removed like a remove's.
- A peer whose key changed at a higher generation: the engine drops the
  old key with the new one (it learned it from a read), and a restore's
  reconciliation drops any left after a restart.
- `not_after`: set on a peer only by a `PeerSync` (the Core leaves it
  unset until Phase 3). When it passes in the Core's clock (node clock
  plus the heartbeat's offset), the sync loop removes the peer locally,
  also without the Core: a remove at its generation, reported as such.
  A renewal (the same key, addresses and engine at another generation,
  only `not_after` changed) never touches the engine: see
  [Fleet nodes](#fleet-nodes-fleet_addressv1).

**Snapshots.** Chunks are staged in `staging/<snapshot_id>/<index>` and
survive a stream break or a restart. `SNAPSHOT_END` validates: the BEGIN's
node, revision and chunk count, every chunk present and readable, no
peer twice, at most 65,536 valid upserts (and at most 131,072 entries
staged). Then it replaces the desired set: upserts at or below their
tombstone are skipped; a desired peer that is not in the snapshot is
removed and tombstoned at its desired generation; the snapshot's removes
are applied; the set is marked complete. An invalid snapshot is
discarded, the old desired set stays, the answer is `INVALID_ARGUMENT` +
`SyncAck{cursor, snapshot_id, 0}`, and `SyncRequest{SNAPSHOT_INVALID}`
follows it on the stream.

**Store.** `meta store_id` (a random UUID, created with the store, before
the first dial); bucket `sync` → `cursor` `{node_id, durable_revision,
snapshot_revision, snapshot_id, next_expiry, expiry_indexed, updated_at}`
(another node's cursor reads as none); bucket `peerstate`, `peer_id` →
`{gen, op upsert|remove, status pending|applied|failed, last_error,
retryable, attempts, reported, reported_at, removing, updated_at}`;
bucket `staging`; bucket `expiry`, the local expiry index (below). They
are created on the first write: a 3x-ui node's `agent.db` never has
them.

**Status and reports.**
- `Event.sync_status` is the first message of every stream (queued
  before any other), then sent after each snapshot commit and every 60 s:
  `durable_revision`, `snapshot_revision`, `failed_peers` and
  `pending_peers` (desired peers whose latest apply failed / not yet
  verified), `node_id`, `store_id`, `desired_digest`, `desired_count`.
- **Digest:** SHA-256 over `"<peer_id> <generation>\n"` per desired peer,
  sorted by peer ID (byte order of the lower-case UUID text), generation
  in decimal; the empty set hashes the empty string. The desired set is
  every stored desired record and every upsert held as failed because it
  failed the Agent's checks (the Core desires those too), except peers at
  or below their tombstone; removed peers are not in it. Golden vectors
  (`internal/store/sync_test.go`, computed independently):
  The digest and `desired_count` are cached in memory until a store write
  that can change them (below, [Fleet nodes](#fleet-nodes-fleet_addressv1)).
  `{00000000-0000-4000-8000-00000000000a: 1}` →
  `5dadf5d3eb4136a1502e067c4786f872b63b8c7fc212a611a22f4dfa60540475`;
  the four peers `a0000000-0000-4000-8000-000000000001` 1,
  `0a000000-0000-4000-8000-000000000002` 9223372036854775807,
  `00000000-0000-4000-8000-00000000000f` 7,
  `00000000-0000-4000-8000-0000000000f0` 42 →
  `c64311418c456fd860e1458f2218f30db6604170323f5be19d69bdcc5aff9e8f`.
- An unreadable sync record is skipped, and `SyncRequest{STORE_CORRUPT}`
  follows the status on the next stream.
- Outcomes are marked reported when queued. Every new stream marks every
  kept outcome unreported and sends them again (the Core applies them
  idempotently), so outcomes queued on a stream that broke are not lost.
  An applied outcome is kept 10 minutes after it was reported, then
  pruned; a failed one stays until it succeeds or is replaced.
- Kept outcomes are also sent again on the 60 s status tick, best
  effort: REMOVE outcomes on every tick while they are kept (reported
  within the last 10 minutes; the Core confirms a revocation only from
  one), UPSERT outcomes on the ticks about 1, 3 and 7 minutes after their
  report. At most 1000 results per event, REMOVEs first. The resend never
  waits on the event budget and leaves its reserve (below) to first
  reports; what does not fit waits for a later tick. A result is not
  lost for good without it: the first report is paced inside the
  gateway's budget, and a stream the gateway ends (it ends one when it
  cannot record a result) leads to the full resend on the next stream.
  Resending does not change when outcomes are pruned.
- **A REMOVE is never confirmed on a guess.** A removal whose key nobody
  knows (no desired or kept record, and the engine never saw it under
  that peer) removed nothing. It is ok only when the engines, as just
  read back, hold no key that no peer names; otherwise that key may be
  the peer's, so it stays unconfirmed (retryable, `engine_unconfirmed`)
  and asks for the local reconcile, which removes every such key, and is
  confirmed on its retry. A pending reconcile kick (drift, a join) is
  always served before the apply round, so after a join's snapshot the
  reconcile runs first.
- **Restore.** The start and engine-restart restore (above) and the local
  retry loop record their outcome for sync peers too: an upsert read back
  at its generation is applied; a desired peer that failed becomes a
  failed upsert, retried by the sync loop and reported. Nothing changes
  on a node that never synced (no cursor).
- **Restored or reverted `agent.db`** (accepted risk, narrowed). At a
  start with a sync cursor:
  - an engine that survived the Agent's restart (its current instance ID
    is the one recorded at its last restore, it is usable, and the
    engines hold at least one peer; a key no peer names counts for every
    surviving engine) is not restored at all: it already holds the right
    keys, and an old desired set must not overwrite them;
  - every other engine (restarted, or up only later) is restored only
    after the first sync contact: a `PeerSync` answered `OK` that leaves
    the stored set at the Core's revision (a `DELTA`, a replay included,
    or a `SNAPSHOT_END`). The Core's snapshot for a regressed cursor is
    therefore committed first. Without contact within 30 s the restore
    runs from the store as it is, so a Core outage stays survivable;
  - until then the sync loop adds nothing from the store and no local
    reconcile runs; stored removals are applied at once (revocation
    wins). The Core sends `REMOVE_ONLY` ahead of the snapshot for a
    regressed cursor: it is accepted, its removals and tombstones are
    applied during the wait, and it is **not** the first contact (it does
    not bring the stored set to the Core's revision). The restore that
    follows (contact or 30 s) leaves removed and tombstoned peers out, so
    a revoked key never comes back.
  Without a sync cursor (legacy awg) nothing changes; 3x-ui never does
  this. If the Core sends nothing on a stream whose cursor is current,
  the restore of a restarted engine waits the full 30 s.
- **Local reconcile.** The Core sends no periodic Reconcile to a sync
  node and ignores its `PeerDrift` (still sent). A snapshot committed onto
  no cursor (a join, or a join again after leaving) also starts one at
  once: the engines were driven by mailbox commands until then, and a
  peer the snapshot names exactly as stored gets no sync work. The sync loop therefore
  reconciles the engines itself with the complete stored desired set
  (`Engine.Reconcile`: probe peers are desired peers and stay; tombstoned
  and unreadable records are left out, so a revoked peer never comes
  back; every other key goes, also one no peer names): every 15 minutes
  ± 90 s, and at once when the drift check (every `DRIFT_INTERVAL`: 60 s by
  default on awg, 30 s at least) finds a difference. On a sync node a public key in the
  engine that no peer names counts as drift too (ADR-0048 decision 2), so
  a key added by hand goes within about one drift interval; it is not in
  `PeerDrift` (no peer ID) and the key itself is never logged. It needs a
  cursor and a complete desired set (a committed snapshot), runs under
  the command lock like every apply round, after the first sync contact
  (above), and never while a refusal stands. A snapshot is never
  committed while it runs: `SNAPSHOT_END` is then answered `UNAVAILABLE`
  with `chunks_stored` at once (not cached; the staging stays and the
  Core sends it again), so the ack still never waits for the engine.
  Deltas are stored and acknowledged meanwhile; their engine work follows
  under the same lock. A failed local reconcile is tried again after a
  minute.
- While a refusal stands (L2) the sync loop does nothing.
- **Leaving revision sync (mailbox fallback).** The Core sends mailbox
  `EnsurePeer`, `RevokePeer` and `Reconcile` only to a node that does not
  sync: it never joined, or it left (the gateway's rollout switch
  `NODE_SYNC_ENABLED` off, a refused join, no `sync_status` within 5 s),
  and after a leave it queues a full mailbox `Reconcile`. The first such
  command the processor accepts (single or batched; past its deadline
  check and precheck, under the command lock, before the engine is read
  and before its desired-set write) first applies every pending sync
  removal, due or not (removals only: nothing the older store wants added
  is applied), because their `peerstate` records hold the only reference
  to keys that must still leave the engine. If one whose key is known
  cannot be confirmed gone (the engine down or failing), the node does
  not leave; the sync loop keeps retrying the removal and the Core sends
  the command again. Meanwhile a `RevokePeer` (single or batched) is
  still carried out, as a sync removal at its generation: ignored below
  the desired generation (as on the mailbox path), otherwise the desired
  record goes, the tombstone rises to the generation and a pending
  `peerstate` REMOVE keeps the key; the removal is applied at once, the
  node stays synced, and the outcome is reported in `peer_apply` like any
  sync removal's (the Core drops it while the node is not a sync node).
  The answer is `OK` (with `removed`) only when the read-back holds the
  key nowhere; otherwise `UNAVAILABLE` (or the engine's failure), and the
  apply loop retries the removal. The tombstone keeps the local
  reconcile and any `PeerSync` upsert at or below that generation from
  putting the peer back. `EnsurePeer` and `Reconcile` are answered
  `UNAVAILABLE` with nothing applied: an add or a full set over a store
  that is still synced could be undone by it, and a `Reconcile` names no
  generation for the peers it drops, so it cannot be turned into fenced
  removals (tombstoning them at their stored generation could fence out
  a newer one the Core still wants; removing them without tombstones
  lets the local reconcile put them back). A removal whose key nobody
  knows holds no reference and does not block. Then it drops, in one fsynced transaction, the sync
  cursor, every `peerstate` record and the snapshot staging. The desired set, its completeness, tombstones, applied records
  and `store_id` stay: the mailbox path keeps working on them as on any
  awg node. From then on nothing from the older sync store is applied
  over a mailbox command: no local reconcile (periodic or kicked; it
  needs a cursor), no retried sync work, no local expiry, no drift rule
  for sync nodes (drift is `PeerDrift` to the Core again), and a restore
  no longer waits for a sync contact (a running wait is released at once;
  a restart finds no cursor). `sync_status` (revision 0, same
  `store_id`) follows the command's result. If the store write fails,
  the command is answered `UNAVAILABLE` and nothing is applied. Old keys of
  pending upserts (a key change not yet applied) are not removed before
  leaving (that would apply an upsert from the older store); they become
  keys no peer names, which the Core's mailbox `Reconcile` removes.
  Tombstones
  are kept on purpose: they are the mailbox path's own revocation fence
  too (a mailbox peer is provisioned above them; an older `EnsurePeer`
  must not bring a revoked peer back). A node that joins again gets a
  snapshot (its cursor is unknown or regressed). A mailbox command already
  in flight when the node joined and handled after the first `PeerSync`
  costs exactly that: the next `DELTA` fails its precondition with
  `SyncAck{0}` (or a `SNAPSHOT_END` in transfer finds no staging and the
  transfer starts again from `SNAPSHOT_BEGIN`), and the Core sends one
  snapshot, at most a minute later under its snapshot limit.
- **Event limits.** The gateway keeps per-node token buckets that
  survive the node's reconnects and drops events over them (counted):
  `peer_apply` counts results, 80,000 then 2,000 per second;
  `sync_status` 10 then one per 5 s; `sync_request` 5 then one per 10 s.
  The Agent paces `peer_apply` results with its own bucket at 80 % of
  that, 64,000 then 1,600 per second, which lives as long as the process
  (reconnects do not refill it) and starts empty (a restarted Agent cannot
  know what its last run used; a full first report of 65,536 outcomes
  then takes about 41 s). Reports never wait in the sync loop: a round
  sends what fits and the loop comes back when the next batch does. The
  periodic resend keeps 16,000 in reserve for first reports. In steady
  state the resend of a 65,536-peer set (UPSERTs three times in 10
  minutes) averages about 330 results per second; a set that is mostly
  REMOVEs is resent only as far as the budget allows.
  `TestFullResendStaysWithinTheGatewayLimit` runs a start, a reconnect
  and 10 minutes of ticks for 65,536 outcomes against a simulated
  gateway bucket (full at the start, never reset) and never overdraws
  it. `sync_status` goes out once per stream open, after a snapshot commit
  or a leave, and every 60 s; `sync_request` only after an invalid
  snapshot or with a corrupt store at stream open: both follow the Core's
  own messages, and drift and local reconciles send neither.
- **Answers.** The Agent never sends what the gateway treats as a
  contract violation: `FAILED_PRECONDITION` to a `DELTA` always carries
  a cursor other than its `from_revision` (it is sent only when they
  differ); `OK` to a `DELTA` always carries a cursor at or above its
  `to_revision` (a replay reports the higher stored cursor);
  `REMOVE_ONLY` is never `FAILED_PRECONDITION`; every `SyncAck`,
  `SyncStatus` and `PeerApplyStatus` carries the node's own ID.
- **Reconnects.** A stream that ends (the gateway ends one with
  `UNAVAILABLE` when it cannot record a result) is opened again after a
  backoff of about 1 s doubling to 1 minute, with jitter; only a stream
  that lived more than a minute starts the backoff over. The resend on
  every new stream goes through the same `peer_apply` bucket, so
  repeated reconnects never send more than it allows.

**Known limitations.**
- A remove whose peer's kept key a desired peer now uses is reported ok
  although the key stays in the engine (for that peer).
- A REMOVE whose key nobody knows waits for a local reconcile while the
  engine holds a key no peer names; before the first sync contact, or
  without a complete desired set, it stays unconfirmed until then.
- A key pending sync removal that the engine can never remove keeps the
  node from leaving revision sync: mailbox `EnsurePeer` and `Reconcile`
  are refused `UNAVAILABLE` (logged at warn) until it is gone. Mailbox
  `RevokePeer` is still carried out as a sync removal; but while an awg
  engine cannot be read (not down), every removal stays unconfirmed (the
  key could be on that engine), so the `RevokePeer` is answered
  `UNAVAILABLE` although the key already left the readable engines; it
  is confirmed (in `peer_apply`, and on the Core's next try) once the
  engine can be read.
- A desired peer skipped because of a tombstone at or above its
  generation is not in the digest, so the Core's digest check differs
  until the Core sends it at a higher generation.
- A peer expired locally leaves the digest before the Core removes it.
- A delta stored while a local reconcile runs is not in the set that
  reconcile read: a peer it removes may be put back for the moment the
  reconcile lasts, if the engine had lost it, and is removed by the apply
  round that follows.
- A restored `agent.db` with no sync contact within 30 s is restored as
  it is (the accepted risk); an engine that survived is judged by its
  recorded instance, which a reverted `agent.db` also reverts.
- After leaving revision sync, a key that only a pending sync removal
  still named, and a peer's `not_after`, are no longer acted on locally:
  the Core's full mailbox `Reconcile` after the leave (and its periodic
  ones) removes such keys, and the Core enforces expiry on the mailbox.
  A mailbox `RevokePeer` for such a peer finds its key only if the
  engine saw it since the Agent started.

## Fleet nodes (`fleet_address.v1`)

Phase 3 of Instant Connect (the Core's ADR-0048 and its Phase 3 plan):
on a fleet node every eligible device has one installation whose address
comes from the fleet range and is the same on every fleet node. The Core
gives such installations only to nodes that advertise
`fleet_address.v1`. No protocol field is new: renewals and expiry use
`Peer.not_after`, which the Agent already stores and enforces.

**Capability.** `fleet_address.v1` is advertised (in every heartbeat,
after `peersync.v1`) only when all hold:
- `ENGINE_BACKEND=awg` with revision sync (`peersync.v1`; a 3x-ui Agent
  never advertises either);
- exactly one engine in `AWG_ENGINES`, and its ID is `default`: the Core
  installs fleet peers and the node's probe peer on the engine named
  `default`, so a lone engine with another ID would take neither;
- that engine's `IPV4_SUBNET` is exactly `10.200.0.0/16` (the fleet range,
  `config.AWGFleetIPv4`), so every fleet address fits it;
- that engine has no `IPV6_SUBNET`: fleet installations are IPv4-only
  until IPv6 is verified on the nodes (ADR-0048 decision 33), and a
  dual-stack engine needs a /128 on every peer.

It goes out in every heartbeat, not only at the start: `RegisterNode`
carries only `peers.v1`, and the Core keeps a capability only while
heartbeats bring it (`TestFleetAddressInEveryHeartbeat`: the first
heartbeat, those after a failed call, and those sent while the engine is
down or unreadable all carry it).

It is computed once at start from the configuration (`fleetNode`,
`internal/agent/agent.go`) and, like every capability, never follows the
engine's state: an engine that is down, unreadable or restarting does not
withdraw it. It changes only when the Agent restarts with another
configuration or another binary (an upgrade or a downgrade). The Agent
therefore applies no hysteresis of its own; the Core applies the
10-minute hysteresis before it acts on a capability that disappeared
(for example a downgrade that is rolled back). Code and tests:
`internal/agent/agent.go`, `internal/agent/fleet_test.go`
(`TestFleetAddressCapability`, `TestFleetAddressCapabilityIsFixed`),
`internal/agent/fleet_core_test.go`.

**Renewals never touch the engine.** The Core renews a fleet
installation by sending it again at a higher generation with the new
`not_after` (the subscription's new end). An upsert whose public key,
addresses and engine equal the stored desired record, of a peer the
engine holds as applied at that record's generation (its applied record
is at that generation, and its peer state, if any is kept, is that
upsert, applied, with no older key left to drop), is a **renewal**. It is
stored in the same transaction as the delta (or snapshot) that carried
it: the desired record gets the new generation and `not_after`, the
expiry index moves, the applied record gets the new generation, and the
peer state becomes an applied upsert at the new generation, unreported.
There is no engine work at all: no `Inspect`, no `Apply`, no removal and
re-creation (so no session reset on the node), no usage flush and no new
usage epoch (the counters run on). The apply loop is woken only to report
the outcome: `PeerApplyStatus` UPSERT ok at the new generation, like any
applied upsert. Anything else (a new key or address, another engine, a
peer whose earlier generation is still pending or failed, an invalid
upsert) is engine work as before. `TestRenewalDoesNotTouchTheEngine`
(delta) and `TestRenewalBySnapshotDoesNotTouchTheEngine` (snapshot onto a
cursor) wrap the engine and count every call: a renewal makes none
(without the rule it made two: `Inspect` and `Apply`). A renewal never
brings back a removed peer: the tombstone check comes first, so a
renewal at or below a removal's generation is ignored like any upsert. The real engine is not involved in
those unit tests. The end-to-end fleet scenario (A6) is `E2E_FLEET=1` in
`test/e2e/two_nodes.py` ([testing.md](testing.md#e2e_engineawg2), step
10): two real Agents on fleet nodes against the real Core, a device
installed on both with one address, a region switch, a renewal that
reaches both nodes (generation + 1 and applied on both; the new
`not_after` checked in the Core's database, not in the Agent's store) while
the key and its address stay in both real engines at every read (about
every 0.1 s), revocations within 15 s on both engines, and an opt-out
(`node_drained`) on one node only. It does not prove that a client's
session survives a renewal: that leg has no AmneziaWG client, so no
handshake or traffic is observed across it, and it does not reach a
peer's `not_after` (local expiry is covered by unit tests only).

**Priority removes ahead of deltas.** The Core sends a priority remove
that lies beyond the next delta as `REMOVE_ONLY` first. It is accepted at
any cursor (it never moves the cursor), applied at once, and raises the
tombstones; the deltas for the lower revisions that follow still carry
the older upserts of those peers (a new installation, or a renewal of an
applied one), which the tombstones fence off, so the peer is never
installed or put back; the delta that holds the remove repeats it, and
the cursor advances delta by delta as usual
(`TestRemoveOnlyAheadOfDeltasForLowerRevisions`: cursor 3, `REMOVE_ONLY`,
then the deltas 3..4 and 4..5, ending at 5 with neither peer desired or
in the engine). The repeated remove of a peer whose removal was already
confirmed is applied again (no key is known any more, so it reads the
engine and is confirmed when no key is unnamed) and reported again; the
Core applies it idempotently.

**Leaving revision sync removes fleet peers through the mailbox.** After
the node leaves revision sync (the first mailbox peer command: the Core's
switch off, a refused join, or an Agent without `peersync.v1`), a mailbox
`Reconcile` replaces the whole desired set and `Engine.Reconcile` removes
every key on the engines in the view that its desired set does not name,
peers installed by revision sync (fleet peers, renewed or not) and keys
no peer names included; the probe peer stays because the Core lists it
(`TestMailboxReconcileAfterLeavingRemovesSyncPeers`, both when the
`Reconcile` is the command that leaves and when an `EnsurePeer` left
first; the engine side is `internal/engine/awg` `TestReconcile`). Nothing
from the older sync store puts them back: no cursor, no sync work, no
local reconcile and no local expiry run afterwards. An older Agent
binary (a downgrade below `peersync.v1`) never reads the sync buckets
and runs the same mailbox `Reconcile` path on the shared desired set; it
was not run against this store in a test here.

**The probe address.** `10.200.255.254` (the last usable address of the
fleet range, the Core's `ipam.ProbeAddress`) belongs to the node's probe
peer. The Agent cannot tell a probe peer from a device's peer: the
protocol does not mark it (it is an ordinary `Peer` at generation 1). What
holds is that the engine never lets two peers share an address (a
desired peer whose address another held key has is refused
`FAILED_PRECONDITION`, and inside one set the second is refused;
`internal/engine/awg` `TestValidationAddresses`), so a device's peer at
that address is refused wherever the probe peer is installed first, and
the Core's IPAM never hands it out. The Agent has no rule of its own
that refuses a device's peer at the probe address.

**Local expiry index.** Bucket `expiry` maps `<not_after><peer_id>`
(8 bytes big-endian Unix nanoseconds, then the peer ID) to nothing, for
every desired record with a `not_after`. Every write of a desired record
keeps it (sync upserts, removes, renewals, mailbox `EnsurePeer`,
`RevokePeer`, `Reconcile`, and the deletion of unreadable records); an
entry is acted on only when the desired record still has that
`not_after`, so a stale one is just deleted. The cursor's
`expiry_indexed` says it is complete: a cursor from before the index (or
from deltas alone) builds it once, at its first due expiry or at the next
snapshot commit, which also builds it when there was no cursor of this
node (a join). Leaving revision sync drops it. Local expiry
(`ExpireDesired`) reads only the cursor until `next_expiry` is due, then
only the due part of the index: at most 4,096 peers
(`store.MaxExpiryPerCall`) in one transaction, with `next_expiry` left
due while more remain, so a mass expiry never holds the store's write
lock (which the receipt path also needs) for long. After a renewal the
cursor's `next_expiry` may still be the old, earlier time: the call then
finds nothing due in the index and moves `next_expiry` on (one small
transaction).

**Status digest cache.** `SyncStatus` (the first message of every stream,
every 60 s, every heartbeat, after a snapshot commit) caches the digest,
`desired_count` and whether a desired record was unreadable, keyed by a
count of store writes that can change them. Every write in
`internal/store` goes through one of three helpers: `update` invalidates
(deltas, `REMOVE_ONLY`, snapshot commits, renewals, `LeaveSync`, the
cursor reset, mailbox desired writes and revocations, tombstones,
restores); `updateIfChanged` invalidates only when the write deleted or
removed something (`PruneSyncStates` on the 60 s tick, `PruneTombstones`,
`ExpireDesired`); `updateKeepsDigest` never does, and only for writes
that cannot change the digest's inputs (desired records, tombstones, and
the existence, op and generation of peer states): usage, applied records,
outcomes, reported marks, meta, engine settings, snapshot staging. The
count is bumped after the commit, so a status that read older data is
never cached under the newer count. `failed_peers` and `pending_peers`
are still counted from the peer states on every status (applied states
are skipped without reading their desired record).
`TestEveryWriteInvalidatesOrIsListed` parses the package and fails when a
write uses bbolt directly or a helper other than the one its list says;
`TestDigestCacheFollowsEveryWrite` checks the cached status against a full
recomputation after every write path.

Measured at 65,000 desired peers (`go test -run '^$' -bench Fleet
-benchtime 10x -benchmem ./internal/store/`; a shared 4-core 2.3 GHz
Xeon VM, Go 1.27.5, the temporary directory on tmpfs; "before" is the
same benchmark adapted to the code before this change, on the same
tmpfs; "after" is two runs of the final code, whose allocation counts
were identical while the times varied with the host's load):

| | Before | After |
|---|---|---|
| status, desired set unchanged since the last one | 143 ms (whenever anything in the store had changed) | 0.010 to 0.014 ms (cached) |
| status after a change of the desired set | 161 ms | 184 to 187 ms (recomputed once) |
| status during a backfill (65,000 pending states) | 242 ms | 189 to 267 ms (states still counted) |
| local expiry due, nothing expired (renewed) | 92 ms, a full scan under the write lock | 0.24 to 0.26 ms |
| local expiry of one peer | 87 ms | 0.18 to 0.39 ms |
| local expiry of all 65,000 at one instant | 607 ms in one transaction | 707 to 944 ms in 16 transactions, the longest 60 to 89 ms |
| building the expiry index (once) | none | 132 to 166 ms |
| one commit that changes nothing (bbolt's floor) | 0.11 ms | 0.10 to 0.12 ms |

On a disk the commits cost more (fsync): the same run against the VM's
disk measured 0.4 to 0.5 ms for an expiry with nothing or one peer due,
96 ms for the longest mass-expiry transaction, and 0.3 to 0.6 ms for an
empty commit. A store with 65,000 desired peers was 118 MB.

**Limitations.**
- `pending_peers` and `failed_peers` read every kept peer state on each
  status: during a 65,000-peer backfill that is 0.2 to 0.3 s a status.
- The digest is recomputed (about 0.19 s at 65,000) after each write
  that changes the desired set, at most once per status read.
- A renewal of a peer whose earlier generation is not yet applied goes
  through the engine like any upsert (the awg engine then finds it
  exact and sends no `set`, but reads the engine).

