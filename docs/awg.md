# Direct AmneziaWG engine (`ENGINE_BACKEND=awg`)

Phase 1 of Instant Connect (the Core's ADR-0048 and
`docs/roadmap/instant-connect-final-plan.md`). The Agent drives userspace
`amneziawg-go` processes directly over their UAPI sockets, without 3x-ui.
Code: `internal/engine/awg`. The default backend stays `xui`; nothing here
changes a 3x-ui node.

This page lists the engine facts the code relies on, each with the pinned
engine's `file:line` and how it was established, the UAPI subset the Agent
writes, and the security rules (IDs from the Phase 1 contract). It is not a
claim of production readiness: the §15.2 gate (no session disturbance under
peer changes) is measured by `make test-awg`, not here.

## Pinned engine

| | |
|---|---|
| Source | `amneziawg-go` tag `v3.1.20261116`, commit `08fe3d33bbb116be09a6183d02609311b8b0c9e8` |
| `--version` | prints `0.0.20250522` (`version.go:3`), not the tag: never used; the version comes from `amneziawg-go.version` beside the binary (`AWG_VERSION_FILE`), whose tag without the `v` every heartbeat reports as `host_info.awg_version` |
| Run as | `amneziawg-go -f rvawgN`, `WG_PROCESS_FOREGROUND=1`, user `routevpn-awg`, ambient `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` (a listen port below 1024, such as UDP 443) |
| Log level | `LOG_LEVEL` unset or unknown is `error` (`main.go:100-110`, despite the comment saying info) |

A newer engine is refused until it has been verified the same way
(CLAUDE.md §5, "proven, not assumed").

## Engine facts

"Source" = read in the pinned source; "fake" = reproduced by the unit
tests' fake UAPI server (`fakeuapi_test.go`, structured like
`device/uapi.go`); "real" = observed on the pinned build by
`integration_test.go` (`-tags awg`) in a container.

| # | Fact | Engine | Established |
|---|---|---|---|
| F1 | Text protocol: `set=1\n` lines `\n`; `get=1\n\n`; reply ends `errno=N\n\n`, N negative (`-EINVAL`, `-EPROTO`, `-EIO`, `-EADDRINUSE`, `-55`) | `device/uapi.go:733-786`, `ipc/uapi_unix.go:19-25` | source, real |
| F2 | `set` applies line by line, no rollback, stops at the first error | `device/uapi.go:249-291` | source, fake, real |
| F3 | After an errno the handler loops: the bytes left after the `bufio.Scanner`'s read-ahead (about 4 KiB) are read as the next "operation", which is logged raw at error level, then the connection closes. A short payload is swallowed by the read-ahead and nothing is logged | `device/uapi.go:249`, `743-770` | source, fake |
| F4 | A peer is created at its `public_key` line, before its `allowed_ip` lines; `NewPeer` refuses beyond `MaxPeers = 1<<16` ("too many peers") | `device/uapi.go:574-605`, `device/constants.go:40`, `device/peer.go:75-78` | source, fake |
| F5 | Device lines must precede the first `public_key`; an unknown key is `EINVAL` | `device/uapi.go:270-291`, `543-544`, `714-715` | source, fake |
| F6 | `get` dumps every peer, always including `preshared_key`; values are printed only when not zero; peers in Go map order | `device/uapi.go:103-221` | source, fake, real |
| F7 | Re-inserting an allowed IP held by another peer silently moves it; removing an address only removes the peer's own | `device/allowedips.go:116-122`, `274-277` | source, fake, real |
| F8 | The server's own public key is a dummy peer: its lines are ignored | `device/uapi.go:585-592` | source, fake, real |
| F9 | `update_only=true` on a peer the same set just created removes it again (no creation) | `device/uapi.go:612-625` | source, fake |
| F10 | `replace_allowed_ips=true` removes every address first (a no-route window on a live peer) | `device/uapi.go:673-685` | source |
| F11 | Obfuscation lines are staged and merged at the blank line; a failing merge (headers overlap, S<12 with a header protection key, jmin>jmax) leaves an earlier part stored | `device/uapi.go:830-896` | source, fake |
| F12 | `iN=` with no `<tag>` stores a nil chain: it clears the signature | `device/obf.go:52-101`, `device/uapi.go:435-468` | source, fake, **real** |
| F13 | `header_protection_key` of zeros, and a range parameter of `0`, are "off" and not printed | `device/uapi.go:165-187`, `858-865` | source, real |
| F14 | Headers default to 1..4 on a new device | `device/device.go:344-351` | source, real |
| F15 | A new private key drops a peer with the new public key and expires every session | `device/device.go:270-330` | source |
| F16 | The socket: dir `/var/run/amneziawg` made 0755 if missing, socket created under umask 077, a stale socket removed at start; or an inherited listener via `WG_UAPI_FD` | `ipc/uapi_unix.go:28-62`, `main.go:157-171` | source, real |
| F17 | The engine exits when its socket is deleted **or gets any inotify `IN_ATTRIB` event** (a chmod, chown or utime): nothing may touch the socket after start | `ipc/uapi_linux.go:79-110` | source, real (a chmod after start made the engine exit) |
| F18 | The engine creates the TUN itself and sets its MTU (`SIOCSIFMTU`): `CAP_NET_ADMIN` and a usable `/dev/net/tun` | `main.go:117`, `tun/tun_linux.go:231`, `626` | source, real |
| F19 | On a host without IPv6, the bind opens UDP/IPv4 and then the failed `udp6` listen overwrites the port with 0: `get` reports no `listen_port` although the engine listens | `conn/bind_std.go:159-165`, `198`; `device/device.go:544` | source, **real** |
| F20 | `listen_port` rebinds the UDP socket even when unchanged | `device/uapi.go:316-331`, `device/device.go:525-562` | source |
| F21 | Engine error messages can carry values (`allowed_ip` parse errors print the address) | `device/uapi.go:696-699`, `240` | real |
| F22 | `get` prints a peer's `endpoint` as `ip:port` (`[ipv6]:port`) once the engine knows one, set or learned from the peer's packets, and no line before | `device/uapi.go:198-202`, `conn/bind_std.go:118-120` | source, fake |

**Fleet nodes** (ADR-0048 Phase 3). A node with exactly one engine,
called `default`, whose IPv4 subnet is the whole fleet range
`10.200.0.0/16` and which has no IPv6 subnet, advertises
`fleet_address.v1` (with revision sync); the Core then gives it fleet
installations, whose addresses are the same on every fleet node. A
renewal of such an installation (only the generation and `not_after`
change) is stored without any engine call, so it never resets a session
or restarts a peer's counters
([architecture.md](architecture.md#fleet-nodes-fleet_addressv1)). The
probe address `10.200.255.254` is kept free for the Core's probe peer
only by the engine's address uniqueness and the Core's IPAM: the Agent
cannot tell a probe peer from a device's (same section). One /16
holds 65,533 peers (65,532 devices and the Core's probe; the network
address, `.0.1` and the broadcast address are never handed out), fewer
than `MaxPeers`; the adapter's scale test
has not yet been run at that size (it stops at 30,000,
[testing.md](testing.md)).

A userspace engine keeps its peers in memory only: an engine that is not
running holds no peer, and a restarted engine (a new instance) starts empty with no
key (the Agent restores it, `internal/agent`). An engine that kept running
while the Agent restarted keeps its peers; on a revision sync node the
Agent then does not restore it from `agent.db` at all
([architecture.md](architecture.md#revision-sync-peersyncv1), "Restored or
reverted `agent.db`"). A node that left revision sync (a mailbox peer
command dropped its cursor) restores at once, as one that never synced.

## UAPI subset written (U7)

The encoder (`encode.go`) refuses everything else before a byte is sent.

| Section | Keys | Values |
|---|---|---|
| device | `private_key` (only via the typed writer, always the first line), `header_protection_key`, `listen_port`, `jc` `jmin` `jmax` `s1`..`s4` `h1`..`h4`, `i1`..`i5`, `content_padding_addition`, `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`, `random_trailers`, `disable_cookies` | formatted from typed values ([32]byte as hex, integers, `engine.CheckParams`-canonical parameters) |
| device | `replace_peers=true` | **only** from `Wipe` (`TestReplacePeersOnlyInWipe` checks every set every other operation sends) |
| peer | `public_key`, `remove=true`, `update_only=true`, `replace_allowed_ips=true`, `allowed_ip` (a single /32 or /128, canonical, optionally `-`), `preshared_key=` 64 zeros, `persistent_keepalive_interval=0` | as listed, nothing else |

Never `endpoint`, `fwmark`, `protocol_version`. A final guard rejects `\n`,
`\r`, NUL in any value, `=` or control characters in a key, a device line
after a peer, and a peer key before any `public_key`. Peer IDs never reach
the engine (UAPI has no names; the Agent's store maps IDs to keys through
`Directory`).

## Socket and identity (U1, U2, U4)

- Directory `/run/amneziawg` (`AWG_SOCKET_DIR`): `lstat` must show a real
  directory, owner the engine user, group the UAPI group, mode exactly
  `2750`. Socket `<dir>/<iface>.sock`: a socket, same owner and group, mode
  exactly `0660`. Anything else is `ErrPrecondition` and nothing is sent; a
  missing directory or socket, or no listener, is `ErrUnavailable` (the
  engine is down).
- The engine's launcher (deploy) binds the socket as the engine user with
  mode 0660 and execs the engine with `WG_UAPI_FD`, so the socket is never
  changed after the engine starts (F17). The Agent only ever `lstat`s the
  socket and its directory: it never chmods, chowns or touches them.
- After `connect`, `SO_PEERCRED` (read with `syscall.GetsockoptUcred`
  through the connection's raw descriptor, standard library only): the uid
  must equal the resolved engine uid and is never 0. Otherwise the
  connection is closed with nothing sent, `ErrPrecondition`, and the engine
  is a Problem. The instance is the `SO_PEERCRED` PID with the socket's inode and bind time (`InstanceID`; no `get`): the launcher binds a new socket at every start, so a restart shows even where the PID reads 0 (an Agent in another PID namespace) or is reused.
- `New` refuses an engine uid or UAPI gid of 0.

## Operations

| Method | What it does |
|---|---|
| `Inspect` | per engine: socket checks + `get` (cached at most `StateTTL`, reused only for the same instance). The public key is derived from `private_key`, whose bytes are wiped at once. Parameters are mapped back (`header_protection_key` hex → base64, defaults left out: H*n* = *n*, S3/S4 = 0, ContentPaddingAddition = 0; switch 1 → `on`) and checked with `engine.CheckParams`. Down, refused, keyless, wrong port, bad parameters, or overlapping a host network → `Problems`, not `Engines`; never an error for one engine. `XrayRunning` = every engine reachable and keyed; `XrayUptime` counts from when the newest current instance was first seen, so a restarted engine triggers `EngineRestarted`. `InboundID` synthetic, `Tag` = interface, versions empty |
| `Apply` / `Ensure` | validate, plan, batches, read-back (below). Removals look on every configured engine |
| `Reconcile` | the same over the view's engines only; every key there that is not a desired peer's on its engine is removed, foreign keys included, except keys of desired peers that failed |
| `Remove` | the key from `Directory.Peer` at call time (plus the key last seen for the ID), removed from every engine and read back. With revision sync the Agent's `Directory.Peer` returns the record a pending remove kept when the desired record is already gone ([architecture.md](architecture.md#revision-sync-peersyncv1)) |
| `Clients` | peers of the engines usable at the last Inspect, named via `Directory.Peers`; `Extras` when a preshared key, a keepalive, or addresses other than the desired ones; owner `""` for a key no desired peer has |
| `Handshakes` | from `get`; `Online` when the last handshake is under 180 s old; `EndpointIP`, the address the peer connects from (G2); no device events (nil) |
| `SetEngine` | one device-only set (U9), then a fresh `get` that must show the key's public half and exactly these parameters; nothing written when the engine already runs them; `listen_port` written only when it differs (F20). Accepts the static `Info` from `Configured` (only `ID` is used) |
| `PrivateKey` | a `get` keeping only the private key, checked against the known public key; the caller clears it |
| `Wipe` | the only `replace_peers=true`, then read back zero peers; idempotent; an engine that is down holds nothing (no error) |
| `InstanceID` | dial + checks; `SO_PEERCRED` PID, socket inode and bind time; errors when the socket is absent |
| `Configured` | static `Info` (no key, no parameters) in configuration order |

### Validation before any write (U10, U11, U12)

Per peer, reported in `Outcome.Failed`:

- a 32-byte, non-zero key that is not the engine's own (F8) — `ErrInvalid`;
- keys unique in the desired set, and not the key `Directory` gives
  another peer that stays — `ErrInvalid`;
- addresses unique in the desired set, and not held on the engine by a key
  that is not being removed in the same call (F7) — `ErrPrecondition`;
- `engine.CheckPlacement`, exactly one IPv4 /32 in the engine subnet, plus
  exactly one IPv6 /128 when, and only when, the engine has an IPv6 subnet
  — `ErrPrecondition`;
- at most `MaxPeers` per engine, desired and as held — `ErrPrecondition`.

### Plan

Removals first (all engines), then creates and updates:

- create: `public_key`, `replace_allowed_ips=true`, `allowed_ip`...;
- update of a live peer: `public_key`, `update_only=true` (F9), new
  addresses before `allowed_ip=-old` (no `replace_allowed_ips`, F10), plus
  `preshared_key=0…0` / `persistent_keepalive_interval=0` when someone set
  them;
- an engine move is a removal on the old engine and a create on the new one
  (the peer is in `Recreated`); a re-keyed peer's old key, when still held,
  is removed with it.

A create that needs a removal (a move, an address freed by a removed key)
is sent only after that removal's batch was answered `errno=0`; otherwise
it waits for the next round.

### Batches and read-back (U8, U13)

- One operation per connection, never pipelined; the connection is closed
  after every operation; every operation has a deadline (`Timeout`, or the
  context's, whichever is first; cancellation interrupts it).
- Batches of at most `BatchSize` peers and 1 MiB.
- After all batches, one fresh `get` per touched engine. Per-peer results
  come from that read-back only, never from an errno: a removal is done when
  the key is gone; a create or update when the key is there with exactly the
  desired addresses, no preshared key and no keepalive.
- An uncertain batch (errno, broken pipe, EOF, timeout) does not stop the
  others. Up to two retry rounds follow, each re-planned from the read-back,
  with uncertain batches bisected down to single peers. A peer created in
  this call that is held with the wrong addresses is removed and created
  again; one still wrong at the end is removed (best effort) and failed.
- A dial failure marks the engine's remaining peers `ErrUnavailable`.
- `Recreated` lists every peer a create was sent for (its counters
  restarted), applied or not.
- A removal that cannot be verified (the key is still there, or an engine
  that is not down cannot be read) is a failure: in `Outcome.Failed` under
  the peer ID for `Apply`/`Remove`, an error for `Reconcile`. Revocation is
  never reported done on a guess.

### Host overlap

`hostcheck.go` reads `/proc/net/route`, `/proc/net/fib_trie`,
`/proc/net/ipv6_route` and `/proc/net/if_inet6` (the Agent has no
`AF_NETLINK`): an engine subnet that overlaps a host address or a non-default
route on an interface other than `rvawg*` keeps the engine out. The check
fails closed when `/proc/net/route` or `fib_trie` cannot be read; the IPv6
files are optional. Because of F19, a reported `listen_port` of 0 is taken
as the configured port only when `/proc/net/udp{,6}` shows a socket of the
engine user bound to it.

## Security rules

| ID | Rule | Where |
|---|---|---|
| U1 | The peer of the socket must be the engine user, never root | `socket.go` `checkCred`, `TestPeerCredRefused`, `TestLinuxSys` |
| U2, U4 | Directory 2750 and socket 0660, owner and group checked with `lstat` before connecting; the Agent never modifies them | `socket.go`, `TestSocketChecks`, `TestSocketMissingAndWrongMode` |
| U7 | Allowlisted keys and values only; `replace_peers` only in `Wipe` | `encode.go`, `TestEncoderGuard`, `TestEncodeOpsGolden`, `TestPlanShape`, `TestReplacePeersOnlyInWipe` |
| U8 | One operation per connection, deadlines, close after any reply | `uapi.go`, `socket.go`, `TestBatchSize`, `TestStalledEngineTimesOut` |
| U9 | Secrets alone: `private_key` first and `header_protection_key` second in a device-only set, buffers wiped. Both sit inside the engine's read-ahead and before any line that can fail at run time (`listen_port`, F3), so F3 can never log them | `settings.go`, `TestSetEngine`, `TestSetEnginePortInUseLeaksNothing` |
| U10-U12 | Validation before any write | `apply.go` `validate`, `TestValidation*`, `TestMaxPeers` |
| U13 | Read-back, retries with bisection, no result from errnos | `apply.go`, `TestUncertainBatchBisection`, `TestPartialCreateIsRemovedAndRecreated`, `TestKillMidSet`, `TestEngineRefusesTooManyPeers`, `TestRemoveUnverifiable` |
| G1 | Secret types never print, log or marshal | `secret.go`, `TestSecretRedacted` |
| G2 | Streaming parser: line ≤ 4 KiB, ≤ `MaxPeers`+1 peers, ≤ 64 MiB; keeps only what is needed (`endpoint` → its address, the port dropped at once, IPv4-mapped as IPv4; `preshared_key` → a flag; `private_key` → public key, wiped); an `endpoint` that is malformed or has a zone means no address and never fails the parse; errors carry a line number and a known key name only | `parse.go`, `TestParseGet*`, `FuzzParseGet` |
| ADR-0058 | A peer's address is only for the Core (`PeerHandshake.endpoint_ip`, the Core's ADR-0058): its type never prints, logs or marshals it, and it is never stored | `../endpoint.go`, `TestEndpointIPRedacted`, `TestParseGetEndpoint`; `internal/agent`, `TestHandshakeLoopEndpointIP` |
| G4 | Logs: counts, engine ID, interface, errno, durations, peer IDs only; no keys or addresses | `apply.go`, `settings.go` |

The Agent has no metrics endpoint; there are none for this engine.

## Known limitations

- **Session disturbance not measured here.** Whether peer changes leave
  other sessions alone on the pinned build is the §15.2 gate (`make
  test-awg`, tests 2, 3, 9).
- A peer whose key changes is handled when the old key is removed first
  (the Agent's key-change path calls `Remove` while the Directory still has
  the old key) or when this process saw the old key; otherwise the old key
  blocks the new one's address (`ErrPrecondition`) until a Reconcile
  removes it (on a revision sync node, the Agent's own local reconcile,
  every 15 minutes and on drift: [architecture.md](architecture.md#revision-sync-peersyncv1)).
  On a sync node a key that no peer names is drift itself: the drift check
  (`DRIFT_INTERVAL`: 60 s by default on awg, 30 s at least) starts that local reconcile at once.
  A node that left revision sync (its first mailbox `EnsurePeer`,
  `RevokePeer` or `Reconcile` drops the sync cursor) runs no local
  reconcile: the Core's mailbox `Reconcile` removes such keys, as on any
  awg node that never synced.
- Two peers swapping addresses in one call: the second fails
  (`ErrPrecondition`, the address is still held) and succeeds on retry.
- A removal re-sent for a key the engine no longer holds briefly creates
  and removes it (F4); on an engine at `MaxPeers` that re-send fails and is
  retried.
- Parameters at their defaults are reported left out (F6, F14): the Core
  must send canonical parameters without defaults (H*n* = *n*, S3/S4 = 0,
  ContentPaddingAddition = 0), or `engine.Runs` reports a difference that
  `SetEngine` then finds equal and does not write.
- F21: on an `allowed_ip` the engine cannot parse it logs the address
  (never sent by the Agent: addresses are typed and canonical).

## Testing

- `go test -race ./internal/engine/awg/` — unit tests against the fake UAPI
  server (real Unix sockets; modes, owners and `SO_PEERCRED` faked).
  `TestMaxPeers` fills an engine with 65,536 peers (skipped with `-short`).
- `go test -run '^$' -fuzz FuzzParseGet -fuzztime=30s ./internal/engine/awg/`
- `AWG_TEST_SOCKET=/run/amneziawg/rvawg0.sock AWG_TEST_ENGINE_UID=<uid>
  go test -tags awg -run Integration ./internal/engine/awg/` against a real
  engine (wipes its peers at the start and the end; never on UDP 51820).
  `make test-awg` runs it in a container (`docs/testing.md`).
