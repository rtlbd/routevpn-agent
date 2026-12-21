# CLAUDE.md — RouteVPN Agent

How to work in this repository. Detailed docs live in `docs/` (listed in
`README.md`); this file points to them and does not replace them.

## 1. Project overview

The RouteVPN Agent is the node side of RouteVPN; the control plane is
`rtlbd/routevpn-core`. One static Go binary under systemd, run as the
unprivileged `routevpn-agent` user, with no inbound ports: it only dials
out, to the Core's node gateway (gRPC, TLS 1.3, mTLS after enrolment) and
to the 3x-ui panel on loopback. Today it drives AmneziaWG through
**3x-ui v3.12.0 only**: it creates and removes the clients the Core
decides on, applies the Core's engine settings, reports health,
handshakes, usage and drift, and keeps its own state in bbolt
(`STATE_DIR/agent.db`). CLI: `enroll`, `check`, `secure-panel`,
`create-inbound`, `run`, `status`, `version`. Built, verified and limits:
`docs/phase-9-report.md` (not a claim of production readiness).

## 2. Technology stack (verified from go.mod, Makefile, buf.gen.yaml, CI)

- Go 1.27 (`go 1.27.0`, `toolchain go1.27.5`); static builds
  (`CGO_ENABLED=0`) for linux/amd64 and linux/arm64.
- Direct dependencies: grpc, protobuf, `go.etcd.io/bbolt`,
  `golang.org/x/term`. Logging: `log/slog`, text to stderr.
- Pinned in the Makefile, run with `go run`: buf (local protoc plugins),
  staticcheck, golangci-lint v2 (`.golangci.yml`), govulncheck.
- Tests: Docker (real 3x-ui, official AmneziaWG client); e2e also needs
  Python 3 with `cryptography` and a running Core stack.
- CI: GitHub Actions on `ubuntu-latest` unless the `RUNS_ON` variable
  (`RELEASE_RUNS_ON` for releases) says otherwise.

## 3. Architecture and repository layout

`docs/architecture.md` is authoritative: loops, commands, batching,
health, engine settings.

```
cmd/routevpn-agent/  CLI and composition
internal/agent/      loops (heartbeat, stream, monitor, handshake, usage,
                     drift, renew, housekeeping) and the command processor
internal/config/     agent.conf (KEY=value; unknown or repeated keys fail)
internal/identity/   node key (ECDSA P-256), CSR, certificate, TLS 1.3
internal/gateway/    gRPC client of the Core's node gateway
internal/xui/        3x-ui HTTP API client (no proxy, no redirect, bounded)
internal/engine/     engine-neutral types and checks; 3x-ui adapter (XUI)
internal/sealing/    sealing key, HPKE transport of engine server keys
internal/store/      bbolt: applied peers, tombstones, usage, engine settings
internal/sysinfo/    CPU, memory, network, host facts from /proc
api/proto/           copy of the Core's routevpn/agent/v1 contract
api/gen/go/          generated Go code (committed)
deploy/              install.sh, systemd unit, release-image Dockerfile
scripts/             check-proto-sync.sh
test/xui/ test/e2e/ test/awg/   real 3x-ui, end-to-end, official client
docs/                install configuration 3x-ui architecture security testing
```

## 4. Core contract (`api/proto`)

- `api/proto/routevpn/agent/v1/agent.proto` is a copy of the Core's file
  and must stay identical apart from `go_package` (`buf.yaml`). The Core
  owns it: change it there, copy it here, then
  `make proto-sync-check CORE_DIR=../routevpn-core`.
- Additive only within v1; field numbers are never reused (proto header;
  `buf breaking` with `FILE` rules). Semantics: the Core's
  `docs/grpc/agent-protocol.md`.
- `api/gen/go` is generated ("DO NOT EDIT"): `make proto` (buf lint and
  generate); `make proto-check` (CI) fails when it is stale.

## 5. Engine rules

- `agent.Engine` (`internal/agent/commands.go`): `Inspect`, `Ensure`,
  `Remove`, `Reconcile`, `Apply`, `Clients`, `Handshakes`, `SetEngine`,
  `PrivateKey`. Two engines implement it: `engine.XUI`
  (`internal/engine/xuiengine.go`) and the direct AmneziaWG engine
  (`internal/engine/awg`), chosen by `ENGINE_BACKEND`.
- Every change of a 3x-ui inbound's clients resets **all** its sessions
  for about 15 s (`docs/3x-ui.md#clients`, measured table). That is why
  `BATCH_WINDOW` exists: peer commands in the window cost one `Inspect`,
  one bulk delete and one bulk create (`docs/architecture.md#commands`).
- The Agent owns only clients named `rv-<peer UUID>`; every change is read
  back; `engine.ParsePeer` stops malformed peers (one bad key freezes an
  inbound, ADR-0006). No customer private key ever reaches the node.
- Errors: `ErrInvalid`, `ErrPrecondition`, `ErrUnavailable` map to
  `INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `UNAVAILABLE` (`engine.go`).
- **Proven, not assumed.** Engine behaviour is relied on only once it was
  observed on the real software: `docs/3x-ui.md` lists what was observed on
  the official v3.12.0 release, exercised by `make test-xui` and
  `make test-e2e`; another version "is refused until it has been verified
  the same way". Release notes are not proof (v3.12.0's say a client change
  no longer cuts the others; on AmneziaWG it still does). *Recommended:*
  record a new fact in `docs/3x-ui.md` with how it was measured.

## 6. State and fencing (`internal/store`, `docs/architecture.md`)

- The store is the fence. One locked bbolt file: a second Agent on it
  fails. Lost `agent.db` is rebuilt by the next reconciliation.
- EnsurePeer: a generation not above the peer's tombstone, or below the
  applied one, changes nothing and is answered `OK` with the applied
  generation. RevokePeer removes the client, then raises the tombstone;
  `Store.Revoke` never lowers one; tombstones are pruned after 30 days.
  Reconcile skips tombstoned peers, never deletes a desired peer that failed.
- Persist before acknowledging: a result is `OK` only after the store
  write succeeded; a failed write is reported as a failure
  (`commands.go`, `batch.go`, `engines.go`).
- Commands apply in order; results are cached by `command_id` for 10 min
  (no double apply); a command past its deadline is refused `UNAVAILABLE`.
- Usage: per-peer epoch and sequence; a new epoch when a client is created
  again or a counter goes down; readings under the command lock; usage is
  flushed before any command that may remove or re-create a client.
- EnsureEngine: a settings generation below the applied one changes
  nothing; the applied settings are kept with the key still sealed, and
  the monitor loop restores them when the panel differs.

## 7. Security (`docs/security.md`)

- `deploy/routevpn-agent.service`: `User=routevpn-agent`, empty
  `CapabilityBoundingSet=` and `AmbientCapabilities=`, `NoNewPrivileges`,
  `ProtectSystem=strict` with only `/var/lib/routevpn-agent` writable,
  `SystemCallFilter=@system-service` minus `@privileged`, AF_INET/AF_INET6/AF_UNIX only. CI
  runs `systemd-analyze verify` on it.
- No secret is logged or put in a result message: not the panel token,
  the enrolment token, the sealing key or a server key, sealed or not
  (`make test-e2e` checks the whole log).
- Enrolment token from a file or hidden prompt, never the command line;
  the node key never leaves the node; only `CORE_CA_FILE` is trusted.
- Engine server keys travel only HPKE-sealed, to `STATE_DIR/sealing.key`
  (X25519, 0600) or the Core's export key. The Agent never generates a
  server key or parameter for an engine the Core manages.
- The panel must be on loopback, its socket owned by root before the
  token is sent; unsafe panels are refused (`docs/3x-ui.md` table).
- `install.sh` runs as root, checks files against `SHA256SUMS`, and the
  same command run again changes nothing. CI only shellchecks it: try a
  change on a throwaway Debian 13 VM (the production OS, ADR-0048 in the
  Core), twice (`docs/testing.md`).

## 8. Testing requirements (`docs/testing.md`)

**Report a test result only after running it and seeing the output.**
Report skipped tests as skipped. `make test` does not build the
`xui`-tagged tests (only `make test-xui` runs them); CI's unit-file check
is skipped without `systemd-analyze`.

| Scope | Command |
|---|---|
| Unit (race) | `make test` |
| Real 3x-ui v3.12.0 (Docker) | `make test-xui` |
| End-to-end with a Core | `CORE_DIR=../routevpn-core COMPOSE_PROJECT_NAME=routevpn make test-e2e` |
| Static | `make vet staticcheck golangci-lint vuln fmt-check tidy-check proto-check shellcheck` |
| Protocol copy | `make proto-sync-check CORE_DIR=../routevpn-core` |
| Release image | `make dist release-image TAG=vX.Y.Z` |

CI on every pull request and push to `main`: `ci.yml` (Lint, govulncheck,
Unit tests (race detector), Integration tests (real 3x-ui v3.12.0),
Release-files image) and `e2e.yml` (End-to-end with the Core, against
routevpn-core's stack, serialised). `release.yml` runs on `vX.Y.Z` tags
on `main`.

## 9. Change workflow

No CONTRIBUTING file or PR template exists here. Work on a branch and
merge to `main` by pull request (the history's pattern); releases are
`vX.Y.Z` tags on `main`. *Recommendation:* change docs with the code they
describe, and a new `agent.conf` key in `docs/configuration.md`.

## 10. Planned work (not implemented)

Instant Connect is designed in the Core repository: the plan in
`docs/roadmap/instant-connect-final-plan.md` and the decisions in
`docs/architecture/architecture-decisions/0048-instant-connect-fleet-wide-peers.md`.
Phase 1, a direct AmneziaWG engine here (userspace `amneziawg-go`, UAPI,
no `replace_peers`), is a **hard gate**: it must prove on the pinned build
that peer changes do not disturb other sessions before anything depends on
it. Phase 1 is implemented (`internal/engine/awg`, `ENGINE_BACKEND=awg`).
Phase 2 revision sync (`peersync.v1`, awg only: `internal/agent/sync.go`,
`internal/store/sync.go`, `docs/architecture.md`) and the Phase 3 fleet
node (`fleet_address.v1`: `fleetNode` in `internal/agent/agent.go`,
`docs/architecture.md#fleet-nodes-fleet_addressv1`; end to end:
`E2E_FLEET=1` in `docs/testing.md`) are implemented; later phases are not.
