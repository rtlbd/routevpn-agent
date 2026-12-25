# Testing

| Command | What | Needs |
|---|---|---|
| `make test` | unit tests with the race detector | Go |
| `make test-xui` | the adapter against the official 3x-ui v3.12.0 release (`internal/engine/xui_integration_test.go`) | Docker; downloads 3x-ui and checks its sha256 (or `XUI_DIR=` an extracted release) |
| `make test-e2e` | the whole Agent with the real Core, 3x-ui and real AmneziaWG clients, the official Linux client among them (`test/e2e/run.py`) | Docker and the right to use it (no root, no `sudo`: [below](#end-to-end-test)), Go, Python 3 with `cryptography`, a running Core stack; Git and network access to build the official client (`test/awg/image.sh`) |
| `make test-awg` | the Phase 1 gate on the pinned amneziawg-go: the engine's UAPI semantics, peer changes under traffic, partial failure, crash, scale and the node's network baseline, in containers (`test/awg/run.sh`, [below](#amneziawg-engine-gate)); and `internal/engine/awg`'s integration tests against the real engine when that package is in the tree | Docker (containers with `NET_ADMIN` and `/dev/net/tun`), Go, Git and network access to fetch the engine's source; the Debian archive for the image (or `ENGINE_BASE_IMAGE=`) |
| `make engine-repro vuln-engine` | amneziawg-go for amd64 and arm64 built twice (another path, an empty build cache) and compared, checked against `deploy/engine.lock`, then `govulncheck -mode=binary` on both | Go, Git, network access |
| `E2E_ENGINE=awg make test-e2e` | the end-to-end test on an AmneziaWG node ([below](#e2e_engineawg)) | as `make test-e2e`, plus what `make test-awg` needs |
| `E2E_ENGINE=awg2 make test-e2e` | two AmneziaWG nodes on the Core's revision sync: the 15 s revocation objective, a 1,000-device burst, probe peers through an Agent restart, a restored and a deleted `agent.db`; with `E2E_FLEET=1`, two fleet nodes as well: a device installed on both, a region switch, a renewal and revocations on both engines (`test/e2e/two_nodes.py`, [below](#e2e_engineawg2)) | as `E2E_ENGINE=awg`; the Core stack started with `NODE_SYNC_ENABLED=true` and `NODE_PROBE_URL` (and `VPN_FLEET_MODE=all` for `E2E_FLEET=1`); a Core and an Agent with revision sync |
| `make vet staticcheck golangci-lint vuln fmt-check tidy-check proto-check shellcheck` | static checks (CI runs them all) | Go, Docker for shellcheck |
| `go test -run '^$' -bench Fleet -benchtime 10x -benchmem ./internal/store/` | the sync store at a fleet node's 65,000 desired peers: status with and without the digest cache, local expiry (one, none due, all at once), the expiry index build, one bare commit (`internal/store/scale_test.go`; results in [architecture.md](architecture.md#fleet-nodes-fleet_addressv1)). Not run by `make test` or CI | Go; about 0.5 GB free in the temporary directory (`TMPDIR`; one 65,000-peer store is about 120 MB) |
| `make proto-sync-check CORE_DIR=../routevpn-core` | the protocol copy equals the Core's | a Core checkout |
| `make dist release-image TAG=vX.Y.Z` | the release-files image for a Core (`deploy/release-image.Dockerfile`), both platforms: exactly the release files and `VERSION`, each matching `SHA256SUMS` (CI builds and checks it; the release workflow also pushes it) | Docker |

`make test-xui` includes `TestRealPanelCreateInbound`: `create-inbound`'s
inbound on the real panel, a second run that changes nothing, and its
refusals; and `TestRealPanelEngineSettings`: the Core's key and parameters
written to a real inbound ([3x-ui.md](3x-ui.md#engine-settings)). The
sealing transport is checked against the Core's code by a vector the Core
sealed (`internal/sealing`). `install.sh` itself is only linted (`make shellcheck`) in CI: its
`--install-xui`, `--secure-panel`, `--inbound` and `--open-firewall` steps
need a server with systemd. Try changes to them on a throwaway Ubuntu or
Debian VM with the command from [install.md](install.md#one-command-setup-from-the-core),
and run it twice: the second run must change nothing.

## AmneziaWG engine gate

`make test-awg` (`test/awg/run.sh`) tests the direct AmneziaWG engine of
Phase 1 (the Core's ADR-0048 §15.2) on the real, pinned amneziawg-go
(`test/awg/pins.sh`: v3.1.20261116, commit 08fe3d33). Nothing touches the
host's network: every engine runs in a container (`--cap-add NET_ADMIN
--device /dev/net/tun`, its own network namespace), on UDP 41820 (`rvawg1`
of the integration tests on UDP 443), with interfaces `rvawg0`, `rvawg1`
and `rvcli0`; the host's `wg*`/`awg*`
interfaces, UDP 51820, `/etc/wireguard`, `/etc/amnezia` and the host's
nftables and sysctls are never used.

```sh
make test-awg                                   # the gate, 10,000 peers in test 8
AWG_GATE_SCALE=65536 AWG_TEST_RUN=TestGate/test8 make test-awg   # test 8 in full
```

What it does:
1. `test/awg/engine-image.sh` builds the node image `routevpn-agent-awg-engine-test:<tag>-<arch>` on
   `debian:13-slim`. The engine is built by `test/awg/build-engine.sh`
   exactly as the release builds it: the tag is cloned and its commit
   asserted, `go mod verify`, the pinned toolchain (`GOTOOLCHAIN=go1.27.5`),
   `CGO_ENABLED=0 -trimpath -buildvcs=false`. It goes to
   `/usr/local/libexec/routevpn/amneziawg-go`. The image has a node's users
   (`routevpn-awg`; `routevpn-agent` in `routevpn-uapi`), nftables,
   iproute2, perl-base and systemd's tools. The `deploy/` files (helper,
   units, tmpfiles) are copied in at run time from the checkout.
2. A server container runs `rvawg0` as `routevpn-awg@rvawg0.service`
   would. `test/awg/supervise.sh` stands in for systemd, which does not
   run as PID 1 there: `helper check` as root, `helper exec` as
   `routevpn-awg` with only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`
   (the unit's two; `deploy/units_test.go` keeps them equal), `helper
   ifup`, and `Restart=on-failure` after 2 s. Two client containers run an engine each
   (A at 10.200.0.2, B at 10.200.0.3) and share their sockets with the
   server container.
3. When `deploy/routevpn-awg@.service` is in the tree it runs
   `systemd-analyze verify` and `systemd-analyze security --offline` on the
   units.
4. It builds the gate (`go test -c -tags awg ./test/awg`, package
   `awggate`, standard library only) and runs it as root in the server
   container over raw UAPI. Results go to `.e2e-work/awg-gate-results.json`,
   and every measurement is also logged as a `MEASURED` line.
5. When `internal/engine/awg` is in the tree, it runs that package's
   integration tests (`-tags awg`). They run as `routevpn-agent` against a
   second engine `rvawg1` (`AWG_TEST_SOCKET`, `AWG_TEST_SOCKET_DIR`,
   `AWG_TEST_ENGINE_UID`, `AWG_TEST_UAPI_GID`). That engine listens on
   UDP 443 (`AWG_TEST_PORT`) in a container started with
   `--sysctl net.ipv4.ip_unprivileged_port_start=1024`, Debian's value
   (Docker otherwise sets 0), so `SetEngine` succeeds only if the engine
   holds `CAP_NET_BIND_SERVICE`. It also adds the gate's
   adapter variant (`-tags awg,awgadapter`): tests 2, 3, 4 and 8 go through
   `awg.New` as well as through raw UAPI. Without the package both are
   reported as SKIP.
6. When the helper is in the tree it runs test 7 (`test/awg/baseline.sh`).
7. It searches the logs of all containers for every private key and preshared key
   the run used, in hex and in base64, whole or in part (any run of 16 or
   more digits). After a failed set the engine logs the rest of the
   payload from wherever its read-ahead stopped, so a key can appear cut
   in the middle. The gate records every `public_key=` value it sends
   (`AWG_GATE_SENT`). Each hex run on an "invalid UAPI operation" line of
   the gate's own engines must be one of those values or the canary, or
   the run fails as unexplained. The integration tests' engine (`int`)
   uses keys the gate does not know: its fragments are listed, not
   classified.

| Test (§15.2) | What it checks |
|---|---|
| 10 (calibration) | how the engine counts bytes: `tx_bytes`/`rx_bytes` per data packet, per handshake, with junk packets (`jc`) and padding (`s1`..`s4`). The test records these numbers for the Core's usage accounting and asserts only that they are consistent |
| 3 | an `Ensure` (raw, then the adapter) lets a new client handshake at once. The test records the time from the end of the call to the handshake |
| 4 | after a `Remove` returns, the removed peer's traffic stops. The test records the last echo before the call returned |
| 2 | 200 pps of sequence-numbered UDP through tunnel A while 10 peers, then 1,000 (batches of 256, and one 1,000-peer set) are added, updated (address moved) and removed. No packet is lost compared with a baseline window, and A's handshake is unchanged on both ends. Each phase stays under 110 s, before the 120 s rekey |
| 9 | a 1,000-peer set with a bad entry at #500 (invalid `allowed_ip`, invalid key, unknown key): the errno, what `get` shows afterwards, and whether a retry converges. A device-level set that fails part-way: which lines took effect. `kill -9` of the engine during a 20,000-peer set: what the client sees, that the restarted engine is empty, and how long the restore takes |
| 8 (smoke, full) | the engine filled to `AWG_GATE_SCALE` peers in total (default 10,000). The test records fill rate, RSS, CPU and the `get` size and time. A 1,000-peer change at that size loses nothing on A, and B handshakes during it. At 65,536 the engine refuses peer 65,537. The adapter variant runs only up to 30,000 peers: one /16 holds 65,533 peers, which is fewer than MaxPeers |
| 7 (container part) | the baseline table is loaded. The socket is `0660 routevpn-awg:routevpn-uapi`, the Agent's user can use it and another user cannot. The private, CGNAT, link-local and special ranges and TCP 25 are dropped. A public destination is reached and source-NATed. A cannot reach B. Services of the node (22, 2053) cannot be reached from the tunnel. Injection from the uplink is dropped. N6: the engine does not start without the table and starts again once it is back |

Variables: `AWG_GATE_SCALE` (default 10000), `AWG_GATE_BATCH` (peers per
set, default 256), `AWG_TEST_RUN` (the `go test -run` pattern, default
`TestGate`), `AWG_KEEP=1` (keep the containers, network and volumes),
`ENGINE_BASE_IMAGE`, `ENGINE_IMAGE_ARCH`, and `AWG_GO_SRC` (build from a
local clone; it must be clean and at the pinned commit).
`ENGINE_BASE_IMAGE` is meant for a host that cannot reach the Debian
archive. It names an image that already has nft, ip, setpriv, ps and perl.
The image tag gets `-otherbase`, and `run.sh` prints the container's
os-release and warns: such a result is not a Debian 13 result. The
container shares the host's kernel, so `uname -r` is the host's. The
systemd-only parts (boot order, `nftables.service`, the real
`systemd-analyze security` score) need a VM: see the
[Debian 13 test node](#debian-13-test-node).

Engine facts the gate found, all on the pinned v3.1.20261116 (the Agent's
`internal/engine/awg` and `deploy/` rely on them):
- **A chmod or chown of the UAPI socket stops the engine.** It watches its
  socket with inotify `IN_ATTRIB|IN_DELETE` and reads the event with a
  zero-length buffer (`ipc/uapi_linux.go:80-111`). It then exits with
  status 0, so `Restart=on-failure` does not restart it. The helper's
  `exec` therefore binds the socket itself, 0660 `routevpn-awg:routevpn-uapi`,
  and hands it over as `WG_UAPI_FD=3`. Nothing may change the socket's
  attributes afterwards.
- **`get` omits `listen_port` when IPv6 is off at boot (`ipv6.disable=1`).**
  The engine still listens on UDP: `StdNetBind.Open` overwrites the port
  with 0 when the udp6 socket fails (`conn/bind_std.go:159-173`).
  `/proc/net/udp` shows the port.
- **`/dev/net/tun` must be 0666** for the unprivileged engine ("Failed to
  create TUN device: permission denied"). Debian has it so. Some Docker
  hosts pass it as 0600, so the tests run `chmod` on it inside the
  container.
- **A set is applied line by line, with no rollback.** On the first bad
  line the engine answers `errno=-22` (EINVAL), reads the rest of the
  payload as further operations and closes the connection. The client sees
  EOF or ECONNRESET, depending on how much it had already read. Peers before
  the bad entry are in place; peers after it are not. A peer whose
  `allowed_ip` was bad exists without addresses.
- **On a failed set, the engine logs each remaining line raw at ERROR**
  ("invalid UAPI operation: ..."). Any secret in the same payload after the
  bad line (for example `header_protection_key=`) is logged. Secrets must
  therefore travel alone, in small sets of their own.
- **Device lines are split.** `private_key`, `listen_port`, `fwmark` and
  `i1`..`i5` take effect at once. `jc`, `jmin`, `jmax`, `s1`..`s4` and
  `h1`..`h4` are merged only at the end of a set, so a failed set drops them
  (`device/uapi.go`).
- **After `kill -9` the engine restarts empty:** no key, no port, no peers.
  The Agent restores it.

## End-to-end test

Start the Core's Compose stack in a `routevpn-core` checkout (its
development PKI in `secrets/pki`), then:

```sh
CORE_DIR=../routevpn-core COMPOSE_PROJECT_NAME=routevpn make test-e2e
```

Set `E2E_API`/`E2E_MAILPIT` (or `HTTP_PORT`/`MAILPIT_UI_PORT`) if the stack
uses other host ports. It builds the Agent and its container image (the
release `Dockerfile`), starts a 3x-ui node (with the Agent from that image
in its network namespace, unprivileged, its configuration read-only and its
state in a volume, as in [install.md](install.md#docker)), a second 3x-ui as the
customer's AmneziaWG client and an HTTP server behind the tunnel, and
checks, with nothing mocked:

1. `routevpn-agent check` and enrolment with a token from the admin API; a
   second enrolment is refused;
2. the node becomes healthy and the Core holds the reported engine; the
   Core takes the engine's server key over (the Core's ADR-0035): without
   saved settings the Agent exports the node's own key (`adopted`), with
   settings (a stack an earlier run used) the Core generates one and the
   Agent puts it into 3x-ui with the settings (`generated`); either way
   the engine is `in_sync` and reports the test's parameters;
3. a verified customer with a subscription connects a device; the Agent
   creates exactly that client;
4. handshake and data through the tunnel (a 2 MiB download), the session
   and the usage in the Core, with the right directions;
5. the official AmneziaWG Linux client on a second device: the
   configuration file the Core issues, with only the device's private key
   added, brought up with `awg-quick` (amneziawg-go, as on a system
   without the kernel module); its addresses and DNS servers, a handshake,
   a 2 MiB download to an address only the node reaches, and no traffic
   within 10 s of the connection's revocation, still none 20 s after it
   (the running interface drops a deleted client a moment after 3x-ui's
   API answers: [3x-ui.md](3x-ui.md#runtime-facts));
6. a client deleted by hand is reported as drift and restored;
7. a 3x-ui service restart is detected, the Core runs an
   `engine_restarted` reconciliation, the tunnel recovers, and usage is not
   counted twice; an operator's own client survives every reconciliation;
8. an Agent restart keeps its state;
9. two connects, and then two revocations, made together reach 3x-ui as one
   change each (`BATCH_WINDOW`), and the first device's tunnel recovers
   after the change's session reset;
10. revoking the connection (as an administrator) removes the client and the
   tunnel stops passing traffic (within 10 s, still closed after 20 s);
11. engine settings: a device registered without a public key (the Core
    keeps its key, the Core's ADR-0034) gets its complete configuration
    from the Core and moves data through the official client; an
    administrator previews new settings (the affected connection and
    customer counted), a save with a wrong count is refused (409), the save
    is the next generation; the Agent applies it (`in_sync` at that
    generation, the same server key, the new values in 3x-ui and in its
    report); saving the same values again changes nothing; the old
    configuration stops passing traffic; the customer is e-mailed; the
    configuration issued again (same device key, new values) moves 2 MiB;
    after an Agent restart the engine is still in sync;
12. the Agent's log holds no token or key (the device and server private
    keys included), no error and no AmneziaWG device failure.

**Without root.** The caller needs Docker and the right to use it, not root
and not `sudo`: the test runs as an ordinary user (a GitHub-hosted runner's
`runner`, a developer in the `docker` group) and as root (a CI runner that
itself runs in a container) alike. The Agent still runs unprivileged, as
under systemd: as a user of its own (uid 64917 in the test, which nothing
else uses) without capabilities, and only that user can read its
configuration and state (directories of mode 0700 that belong to it).
Giving directories to another user, changing them after that and removing
them take root, so the test does these three things as root in a container
that has its work directory mounted (`as_root` in `run.py`, with the curl
image the test uses anyway): the change of owner, the removal of the
enrolment token after the enrolment, and the removal of both directories at
the end, also when the test fails and with `E2E_KEEP=1` (which keeps the
containers, not the work directory). The work directory is `.e2e-work/` in
the checkout, not `/tmp`: Docker resolves bind mounts on its own host, and
a CI runner that runs in a container shares only its workspace with that
host (at the same path). A run that is killed before it can clean up leaves
the two directories there; remove them as root, or with
`docker run --rm -u 0 -v "$PWD/.e2e-work:/w" --entrypoint sh curlimages/curl:8.17.0 -c 'rm -rf /w/run.*'`.

### E2E_ENGINE=awg

```sh
CORE_DIR=../routevpn-core E2E_ENGINE=awg make test-e2e
```

The same Core stack, with the node switched to the direct AmneziaWG engine
(`main_awg` in `run.py`).

The node container comes from `test/awg/engine-image.sh` with `deploy/`'s
helper and tmpfiles copied in. It has the uplink `UPLINK4` on the far
network `11.251.<third octet of E2E_NET>.0/24`. That range is public
because the baseline drops private destinations; the network is internal
in Docker. The engine `rvawg0` uses UDP 41820 in the container,
`IPV4_SUBNET=10.200.70.0/24` and no IPv6. The test's `rv-supervise` stands
in for systemd.

The node's IP pool (`10.200.70.0/24`) is set only after the node's first
heartbeat has reported the awg engine backend (`system.engine_backend` in
the admin node view): the Core accepts a pool that overlaps its fleet range
`10.200.0.0/16` only for a node whose heartbeat reports `awg` (before, the
`PUT` is `422 validation_failed` on `cidr`). The Agent needs no pool to
report, to become healthy or to take the Core's engine settings.

The Agent runs in the node's network namespace from this checkout's binary
(`AGENT_BIN`), with `ENGINE_BACKEND=awg` and `AWG_ENGINES=default=rvawg0`.
It runs as `routevpn-agent` in `routevpn-uapi`, with no capability and with
the configuration and the sockets mounted read-only. The configuration,
the state and the sockets are shared volumes (`<prefix>-etc`, `-state`,
`-sock`), laid out as `install.sh --engine awg` lays them out.

The test reads the engine through UAPI with a small perl client (perl-base
is in the image). It checks:
1. check, enrolment and a refused second enrolment;
2. the first heartbeat reports `engine_backend` `awg` and the Core then
   accepts the IP pool; the node becomes healthy and the Core holds the
   engine as reported;
3. the engine runs the Core's generated key and settings (`in_sync`);
4. a device's peer is in the engine exactly when the Core says `active`;
5. the official client on the configuration as issued: address, DNS, a
   handshake, a 2 MiB download, the session and usage in the Core, and the
   client's address on the session (ADR-0058; a Core without the column
   `vpn_sessions.first_ip` skips this one, and the test says so);
6. a second device with a Core-held key connects and is revoked while the
   first device's session stays the same: the handshake is unchanged on
   both ends and the counters are not reset (3x-ui resets every session
   instead);
7. a peer removed by hand is reported as drift and restored;
8. `kill -9` of the engine: the Agent restores key, settings and peer, and
   the Core runs an `engine_restarted` reconciliation;
9. an Agent restart leaves the engine process and its peers alone;
10. revocation removes the peer and the tunnel stops;
11. a settings change reaches the engine (same key, new parameters): the old
    configuration stops, the customer is e-mailed, the new one moves 2 MiB;
12. no token or private key (base64 or hex) appears in the Agent's or the
    engine's logs, the client's address is not in the Agent's, and the
    Agent logged no ERROR.

An Agent with revision sync advertises `peersync.v1` on awg, but the node
joins revision sync only when the Core's gateway has its rollout switch
`NODE_SYNC_ENABLED` on (off by default, and in the Core's `.env`). The test
goes by what the node does, not what it offers: with a `vpn_node_sync` row
within 15 s of enabling the node, it expects drift repair and the engine's
restore without the Core's `periodic`, `peer_drift` and `engine_restarted`
reconciliations, which the Core skips for sync nodes; otherwise it expects
them, as before, and it checks at the end that the node stayed on its
path. CI runs this mode with the switch off, so it covers the mailbox path
with an Agent that offers `peersync.v1`; `E2E_ENGINE=awg2` covers revision
sync.

The engine starts without settings, so this mode always saves the test's
settings first and expects `generated`. The Core adopting an awg node's own
key is not covered.

**This mode passes only after integration.** The engine must be built into
the Agent, with `internal/engine/awg` wired in
`cmd/routevpn-agent/awg.go`. Until then the Agent refuses
`ENGINE_BACKEND=awg` at start, and the test fails at "the node to become
healthy".

**The official client** (`test/awg/image.sh`) is built from the upstream
sources at pinned commits (`test/awg/pins.sh`): amneziawg-go v3.1.20261116
(built by `test/awg/build-engine.sh`, the same binary as the node's engine)
and amneziawg-tools v3.1.20260812 (`awg`, `awg-quick`), the pair upstream's
own amneziawg-go image builds. `AWG_IMAGE=` uses an image built before. Two things in its
container differ from a desktop:
- `resolvconf` is a stand-in that records the DNS servers `awg-quick`
  hands it (a container has no resolver to configure); the test checks
  them;
- on a kernel booted without IPv6 (`ipv6.disable=1`), the test removes the
  configuration's IPv6 address and `::/0` route first, as a customer on
  such a system would have to, and reports it as a check. Elsewhere the
  file is used exactly as issued.

The official Amnezia apps (Android, iOS, Windows, macOS) are not tested
here.

### E2E_ENGINE=awg2

The Phase 2 gate of the Core's ADR-0048 (its plan §15.3): two awg nodes in
two regions against one Core, on the revision sync path
(`test/e2e/two_nodes.py`). In a routevpn-core checkout whose node gateway
has revision sync, start the stack with the rollout switch on and a probe
URL, then run the test here:

```sh
# routevpn-core (a running stack: the same variables, then
# docker compose up -d nodegw worker api)
NODE_SYNC_ENABLED=true NODE_PROBE_URL=http://probe.invalid/healthz VPN_FLEET_MODE=all docker compose up -d --build --wait
# here (E2E_FLEET=1: the fleet leg, step 10)
CORE_DIR=../routevpn-core E2E_ENGINE=awg2 E2E_FLEET=1 make test-e2e
```

`NODE_SYNC_ENABLED` is the Core's revision sync rollout switch, read by its
node gateway; Compose takes it from the environment before the Core's
`.env`, which has `false`, so it has to be exported. The test reads the
running `nodegw` container's environment first and stops, saying so,
unless the switch is on.

The Core's worker makes a node's permanent probe peer (the Core's ADR-0039)
only with `NODE_PROBE_URL` (or `PUBLIC_URL`) set; without it the test stops
and says so. Nothing has to answer the URL: the worker cannot reach the
test's nodes, so the probe fails at its handshake, after the peer is
installed. The other legs need the stack without it (their engines must
hold exactly the test's peers).

The nodes are `<prefix>-a-node` and `<prefix>-b-node` (`<E2E_NET>.10` and
`.11`), each laid out as in the awg mode, with its Agent
(`<prefix>-{a,b}-agent`) and volumes (`<prefix>-{a,b}-{etc,state,sock}`);
the engines use `10.200.72.0/22` and `10.200.76.0/22`. Both lie in the
Core's fleet range, so each pool is set after the node's first heartbeat
has reported the awg backend, as in the awg mode. With `E2E_FLEET=1` there
are two more nodes, `<prefix>-c-node` and `<prefix>-d-node` (`.12` and
`.13`, two more regions, `<prefix>-{c,d}-*` containers and volumes), whose
one engine `default` is the whole fleet range `10.200.0.0/16`: the Agent
advertises `fleet_address.v1` there, and the Core gives them no IP pool.
They are started and enrolled with nodes a and b, so that the Core's
10-minute sync hold (`FleetSyncHold`) mostly passes while a and b are
tested. The test reads the engines through UAPI and the Core's database
(`docker compose exec postgres`). It checks:
1. every node reports `peersync.v1` (and the Core records `engine_backend`
   `awg`; with `E2E_FLEET=1`, exactly nodes c and d report
   `fleet_address.v1`, are `not_enabled` for the fleet until the test opts
   them in with `PUT /admin/nodes/{id}/fleet`, and are then fleet-eligible)
   and joins revision sync: a `vpn_node_sync` row each, with the
   Agent's `store_id`; after every phase `durable_revision` catches up with
   `desired_revision` and nothing is left to seal;
2. each node's probe peer is installed and in its engine (on nodes c and
   d with the fleet probe address `10.200.255.254/32`);
3. one customer with a device on each node is suspended through the admin
   API: both keys are gone from both engines at most 15 s after the API's
   answer, every `vpn_peers.revoked_at` is at most 15 s after the
   suspension's commit (the revocation job's `requested_at`, ADR-0048 owner
   decision 8), each removal is a sealed priority-1 remove in
   `vpn_node_changes`, and the probe peers stay;
4. the burst: `E2E_BURST_DEVICES` (default 1000) devices, alternately on
   node a and node b, all `active` and in the right engine only;
5. both Agents restart (node a's `agent.db` is copied while its Agent is
   stopped): each resumes from its cursor (no new snapshot, the same
   `store_id`) with its peers and probe peer in place;
6. every burst account is suspended at once: every account's keys are gone
   from both engines at most 15 s after its own suspension's answer, the
   same SQL objective for every peer, and afterwards each engine holds its
   probe peer and nothing else;
7. node a's `agent.db` is replaced by the old copy: the Core sends a
   `cursor_regressed` snapshot (the same `store_id`, an older cursor); after
   it the engine holds only the probe peer, and no revoked key is in the
   engine later than 15 s after the Agent started (how long the old
   store's peers were back is printed);
8. node b's `agent.db` is deleted: a new `store_id` and a full snapshot;
   no revoked key appears in the engine at any read, and the probe peer is
   back;
9. engine drift on a sync node, which the Core no longer reconciles: a key
   added to node a's engine by hand is removed (ADR-0048 decision 2: no key
   outside the desired set stays in the engine), and node b's probe peer
   removed by hand comes back, each within 120 s;
10. with `E2E_FLEET=1` only (CI sets it; the Core's api and worker need
   `VPN_FLEET_MODE=all`, which the test checks first, and no fleet-eligible
   node yet: after a failed fleet run, recreate the Core stack with
   `docker compose down -v`), the fleet (the Core's ADR-0048 Phase 3):
   - nodes c and d become usable for clients: enabled, healthy,
     fleet-eligible, a first snapshot, and 10 minutes in revision sync
     without a break (waited for, at most 12 minutes; never backdated; the
     wait goes to `awg2-results.json` under `fleet`); the profile of a new
     device is `404` before its first connect;
   - a connect in node c's region is `201` with a fleet address; within
     120 s the device is `active` on both nodes, applied at its generation,
     and both engines hold its key with exactly that `/32`;
   - a connect in node d's region is `200` with node d's installation and
     the same address, and one in node c's region `200` with the first;
     the device then has exactly two fleet rows and no session row, and
     its `device_addresses` row is unchanged; `GET
     /devices/{id}/network` lists both servers with their endpoints and
     engine keys;
   - two more devices (one of another account): three addresses, and each
     engine holds the probe peer and the three keys, nothing else;
   - `POST /admin/subscriptions/{id}/extend`: within 120 s every
     installation of the account is at generation + 1, applied, with
     `not_after` the new end, as a sealed upsert; both keys are in both
     engines with their address at every read meanwhile; the profile's
     `expires_at` is the new end; the other account is not renewed;
   - a device deleted by its owner and an account suspended: each key gone
     from both engines at most 15 s after the API's answer, the same SQL
     objective and sealed priority-1 removes as in step 3, reasons
     `device_revoked` and `account_suspended`;
   - node d opted out: the remaining key leaves node d's engine within
     180 s (the worker's `vpn_fleet_reconcile` runs every minute), the row
     is `revoked` with `node_drained` (a priority-0 remove), node c's
     installation is untouched, node d is `not_enabled` with no live
     installation, and the profile lists node c only;
11. no `ensure_peer`, `revoke_peer` or `reconcile` command went through the
   mailbox for any node after it joined, so the test cannot pass on the
   legacy path; no server private key in the logs, no ERROR line. With
   `E2E_FLEET=1`, nodes c and d are then stopped, disabled and
   decommissioned, so that step 12 concerns nodes a and b only (it turns
   revision sync off, which would revoke fleet installations and restart
   the hold);
12. with `E2E_SYNC_ROLLBACK=1` only (CI sets it), the rollback switch: the
   Core's `nodegw` is recreated (`docker compose up -d --no-deps --no-build
   nodegw`, the image it ran) with `NODE_SYNC_ENABLED=false`; both nodes
   leave revision sync (no `vpn_node_sync` row; the gateway logs "node left
   revision sync"), a `reconcile` command completes through the mailbox and
   the probe peers stay; a new device on node a comes as an `ensure_peer`
   command, and its admin revocation as a `revoke_peer` command removes the
   key from the engine (the time is recorded); then each engine holds its
   probe peer and nothing else, neither node joins again, and the Agents
   logged no ERROR; with nothing changing, no `snapshot_superseded`
   reconciliation is queued for either node within 25 s. Afterwards
   `nodegw` is recreated with its former value. This adds about two
   minutes; the times (the leave, the first mailbox Reconcile, the
   revocation) go to `awg2-results.json` under `rollback`, those of step 9
   under `drift`, those of step 10 under `fleet`, `fleet_device_deleted`
   and `fleet_account_suspended`.

The fleet leg does not prove a client's handshake on a fleet node: there
is no AmneziaWG client in this mode, so "a renewal never resets a
session" is shown only as the key and address staying in the engine at
every read (about every 0.1 s per engine), not as an unbroken tunnel.

The Core's limits are kept, not lifted: an account may register 10
devices an hour (`devices.register.user`) and a plan or subscription
allows at most 100 (a CHECK), so the burst uses accounts of 10 devices,
created through the admin API with a password and a free plan (no
registration e-mail; `auth.register.ip` allows 10 an hour), and suspends
those accounts in parallel. Every request goes through Nginx at most
`E2E_API_RATE` (default 15) a second, the suspensions at Nginx's own rate;
a 429 (Nginx or the Core's limiter, such as `auth.login.ip`'s 20 sign-ins a
minute) is retried after its `Retry-After`. The measurements go to
`.e2e-work/awg2-results.json`.

**This mode passes only after integration**: the Core's gateway with
revision sync (ADR-0048 task 2.4) and the Agent's sync client (task 2.5).
Before that it fails at "node a to report peersync.v1".

## Debian 13 test node

Some things a container cannot show: systemd as PID 1, the boot order,
Debian's `nftables.service`, the unit's real sandbox and a node's kernel.
Check them before a release on a **throwaway Debian 13 VM**, never on a
production node or on a host that runs WireGuard. Install it as
[install.md](install.md) describes (`install.sh --engine awg`), from the
release or from `make dist`. Record each result in the release's test
notes, with the date.

1. **The system.** `uname -r`, `. /etc/os-release && echo "$PRETTY_NAME"`,
   `systemctl --version | head -1`, `nft --version`, and
   `cat /usr/local/libexec/routevpn/amneziawg-go.version`. Also run
   `sha256sum /usr/local/libexec/routevpn/amneziawg-go`; it must equal
   `deploy/engine.lock`.
2. **The units.** Run
   `systemd-analyze verify /etc/systemd/system/routevpn-awg@.service /etc/systemd/system/routevpn-netbase.service`;
   it must print nothing about the routevpn units. Then run
   `systemd-analyze security routevpn-awg@rvawg0.service` and record the
   "Overall exposure level". In a container (systemd 255, `--offline`,
   Ubuntu 24.04 userland) it was 1.8 OK, and 1.9 OK with
   `CAP_NET_BIND_SERVICE` added (systemd 255, `--offline`, on the unit
   file); Debian 13's systemd may score it differently.
3. **Test 8 in full.** On the VM, with Docker, run
   `AWG_GATE_SCALE=65536 AWG_TEST_RUN=TestGate/test8 make test-awg` from a
   checkout. Record the fill time, RSS at 65,536 peers, CPU, the 1,000-peer
   change (no loss on A, B's handshake) and the refusal of peer 65,537.
   Record the VM's CPU count and memory with it. The node's own engine is
   not used.
4. **Test 7 on the node.** Use two client devices on the node's
   configuration (the official client):
   - `nft list table inet routevpn_awg` is loaded and
     `routevpn-awg-helper netbase check` passes.
   - `stat -c '%U:%G %a' /run/amneziawg/rvawg0.sock` is
     `routevpn-awg:routevpn-uapi 660`, and `ps -o user= -C amneziawg-go`
     is `routevpn-awg`.
   - From a client: 10.0.0.1, 172.16.0.1, 192.168.1.1, 100.64.0.1 and
     169.254.169.254 are unreachable, and TCP 25 to any host fails. A
     public site works, and it sees the node's public address.
   - The client cannot reach the other client's tunnel address.
   - `ssh` and the panel port to the node's tunnel address (10.200.x.1)
     and to its public address, through the tunnel, fail. Directly they
     work.
   - From another host on the uplink, a packet to a tunnel address is
     dropped: there is no route, and `pre_raw` drops it.
   - `journalctl -u 'routevpn-awg@*' -u routevpn-netbase -u routevpn-agent`
     holds no private key. Search for the device's and the server's keys,
     in base64 and in hex.
5. **The boot order.** `systemctl reboot`. Afterwards,
   `journalctl -b -o short-monotonic -u nftables -u routevpn-netbase -u 'routevpn-awg@*' -u routevpn-agent`
   must show `nftables`, then `routevpn-netbase` (the table), then the
   engine (`helper check`, `exec`, `ifup`). The interface must not exist
   before the table: compare the time of `netbase up` with the engine's
   start, and run `systemd-analyze critical-chain routevpn-awg@rvawg0.service`.
   The Agent then restores the peers, and the client handshakes again
   without any change on its side.
6. **`systemctl reload nftables`.** Debian's `/etc/nftables.conf` begins
   with `flush ruleset`, and `routevpn-netbase` reloads the table at once
   (`ReloadPropagatedFrom`). Afterwards the table is back
   (`nft list table inet routevpn_awg`, `netbase check`), the engine's PID
   is unchanged (`systemctl show -p MainPID routevpn-awg@rvawg0`), and
   the clients' sessions continue. Note any traffic lost in the short gap,
   and the gap itself.
7. **`systemctl restart nftables`.** `PartOf` restarts `routevpn-netbase`,
   and through `Requires=` every engine restarts. Check that the engine's
   PID changed, the table is back, the Agent restored every peer (Core:
   `in_sync`, `engine_restarted`), and the clients reconnect. Then run
   `systemctl stop nftables`: the engines stop with the baseline and no
   `rvawg*` interface remains (N6). `systemctl start nftables` must then
   bring the table back. The engines come back only by
   `systemctl start routevpn-awg@rvawg0`, or at the next boot.
8. **Test 10 (calibration).** The gate records test 10's numbers in
   `.e2e-work/awg-gate-results.json` (`test10 ...`): bytes counted per
   data packet, per handshake, and with junk and padding. Run it on the VM
   (`AWG_TEST_RUN=TestGate/test10 make test-awg`). Copy the numbers into
   the Core's ADR-0048 calibration table, with the engine's version, the
   parameters used (jc=4, jmin=40, jmax=70, s1=20, s2=30, and s4=32 for the
   padding variant) and `uname -r`.

## CI

`.github/workflows/ci.yml` runs the static checks, the unit tests, govulncheck
and `make test-xui` on every pull request and push to `main`. The lint job
also runs `deploy/check-engine-lock.sh` and `systemd-analyze verify` on all
three units (filtering the line that the helper is "not executable", since
it is not installed on the runner). The vuln job runs
`make engine-repro vuln-engine`. The job "AmneziaWG engine (pinned)" runs
`make engine-repro` and `make test-awg` (the engine image on `debian:13-slim`), and prints
the measurements. Like
routevpn-core, the jobs run on GitHub-hosted runners by default
(`runs-on: ${{ fromJSON(vars.RUNS_ON || '["ubuntu-latest"]') }}`, since
2026-12-13); set the repository variable `RUNS_ON` (a JSON array) to use other
runners. The release workflow (`release.yml`) uses `RELEASE_RUNS_ON`, then
`RUNS_ON`, and by default `["ubuntu-latest"]`: a fresh VM per release.

Do not point these variables at a self-hosted pool that also runs
pull-request jobs. Such a pool keeps Docker images, build cache and a tool
cache between jobs, so a pull request could poison what a release builds with,
and in a public repository anyone can open a pull request. This repository
and routevpn-core must be made public together: each one's end-to-end
workflow uses an action from the other, and a public repository cannot use
an action from a private one.
Runners need Docker, make, bash, curl, tar and sha256sum; Go is installed by
`actions/setup-go`. The systemd unit check needs `systemd-analyze` and is
skipped with a warning without it.

`.github/workflows/e2e.yml` runs `make test-e2e` against the Core on every
pull request and push to `main`: it takes routevpn-core's files, builds and
starts its Compose stack with throwaway secrets and its own host ports, and
runs the test, once for each engine (matrix `engine: [xui, awg, awg2]`: the
checks "End-to-end with the Core (xui)", "(awg)" and "(awg2)", one after
the other, with their own `E2E_PREFIX`, `E2E_NET` (10.250.0, .1, .2) and
Compose project; required checks in branch protection must name them). The
awg leg passes only after integration ([above](#e2e_engineawg)). The awg2
leg's stack gets `NODE_SYNC_ENABLED=true`, `NODE_PROBE_URL`,
`VPN_FLEET_MODE=all`, `E2E_SYNC_ROLLBACK=1` and `E2E_FLEET=1`
([above](#e2e_engineawg2)), and it prints `awg2-results.json`; the other
legs get `NODE_SYNC_ENABLED=false` and `VPN_FLEET_MODE=off`. It takes the Core from routevpn-core's `main`
(`core-source@main`), so it can pass only once the node gateway's revision
sync is merged there, and the Agent's sync client here. It installs Python and `cryptography` for the test's driver
(`actions/setup-python`, pip), and everything runs as the runner's ordinary
user: the test needs no root and no `sudo` ([above](#end-to-end-test)). Runs
are serialised (`concurrency: agent-e2e`).
routevpn-core's `agent-e2e.yml` runs the same test from the Core's side,
against this repository.

`.github/workflows/release.yml` runs on a `vX.Y.Z` tag on `main`. It tests,
builds the binaries and amneziawg-go (`make dist`). It then builds the
engine a second time and compares it (`make engine-repro`, then
`sha256sum -c SHA256SUMS`), checks `deploy/engine.lock`, and runs
`make vuln-engine`. The release files (`make print-release-files`: the
Agent and the engine for both architectures, `install.sh`, the Agent's
unit and the four AmneziaWG files from `deploy/`) must equal the
`SHA256SUMS` list and the attestation's subjects. It then builds the linux/amd64 and linux/arm64 images from
the binaries, scans the images with Trivy (fixable HIGH/CRITICAL fail the release),
pushes `ghcr.io/rtlbd/routevpn-agent:vX.Y.Z` (one tag for both
architectures) and publishes the GitHub release. If a release for the tag
already exists (one published by hand in GitHub's UI, which also creates
the tag), it adds the files to it and puts the install and image notes
above its own. To release an existing tag again with the workflow on `main`
(after a failed run), use Actions → release → Run workflow with the tag.
Attestations run only with the repository variable `ATTESTATIONS=true`
([install.md](install.md)).

Neither job uses a key or a token: each repository has a small composite
action (`.github/actions/agent-source` here, `.github/actions/core-source`
in routevpn-core) that copies its files into the caller's workspace, and
GitHub downloads the repository to run it. Both repositories are public
(checked 2026-12-13), and a public repository's actions need no setting. If
both are made private again, that needs, once, in **each** of the two
repositories:

> Settings → Actions → General → Access → "Accessible from repositories
> owned by rtlbd"

Without it the job fails at the step that uses the other repository's
action ("Unable to resolve action" / "repository not found").
