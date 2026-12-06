# Phase 9 report: the RouteVPN Agent

The Agent connects a 3x-ui v3.10.0 node to the RouteVPN Core: one static Go
binary under systemd, installed with one command, that enrols with a
one-time token, manages AmneziaWG clients through the panel's API on
loopback, and reports health, handshakes, traffic and drift over the Core's
mTLS gRPC protocol (a copy of the Core's `routevpn/agent/v1`).

This report lists what was built and what was verified, and only results of
runs that were executed. It is not a statement of production readiness.

## Built

- **Agent** (`cmd/`, `internal/`): enrolment (key generated on the node,
  CSR, pinned CA, TLS 1.3), heartbeat, command stream (EnsurePeer,
  RevokePeer, Reconcile with generations, tombstones, replay cache and
  deadlines on the Core's clock), handshake, usage (per-peer epochs,
  serialised with commands, flushed before removals, resent after a
  reconnect), drift, restart detection, certificate renewal with reconnect,
  system metrics. See [architecture.md](architecture.md).
- **3x-ui adapter**: refuses unsafe panels (version, listen addresses,
  public subscription server, LDAP auto-delete, Xray routing that could let
  VPN clients reach loopback); sends the API token only to a socket owned
  by root; never touches clients it did not create; reads every change back.
  See [3x-ui.md](3x-ui.md).
- **Installer and service**: `deploy/install.sh` (verify, user and
  directories, panel token, optional `--secure-panel`, check, enrol, start;
  re-run upgrades; `--uninstall`) and a hardened `routevpn-agent.service`.
  See [install.md](install.md).
- **CI and release**: lint, vulnerability scan, race tests and real-3x-ui
  integration tests; a tag workflow that builds amd64/arm64, attests build
  provenance of every file (SHA256SUMS included) and publishes a release.

## Verified (executed in this phase)

| What | Result |
|---|---|
| Unit tests, race detector, 3 runs | all 9 packages pass |
| The same tests as a non-root user (uid 1001) | pass |
| Coverage | agent 93.5%, config 99.3%, engine 98.6%, gateway 86.1%, identity 91.5%, store 91.8%, sysinfo 99.0%, xui 92.2%, cmd 42.7% (`main` runs in a child process) |
| gofmt, vet (with the `xui` tag), staticcheck, golangci-lint, govulncheck, go mod tidy, generated code, protocol copy vs the Core's, shellcheck, actionlint, systemd-analyze | all clean |
| `make test-xui`: the adapter against the official 3x-ui v3.10.0 release | pass; 60 peers reconcile in ~60 ms; 2 000 peers created in ~2 s, no-op in ~0.2 s, removed in ~0.4 s |
| `make test-e2e`: real Core, real 3x-ui node, real AmneziaWG client (a second 3x-ui) | 27/27 checks: enrolment, engine report, provisioning, 2 MiB through the tunnel, session and usage in the Core (directions right), drift repaired via the Agent's report, 3x-ui service restart (Core `engine_restarted` reconciliation, tunnel recovers, usage not counted twice), Agent restart, revocation, no secret and no error in the log |
| Installer on Ubuntu 24.04 with systemd and the real Core | unsafe panels refused (listen address, subscription server, default `admin/admin`); `--secure-panel` takes a fresh 3x-ui to an enrolled, healthy node in one command; an HTTPS panel with `webDomain` installs with `--panel-server-name`; re-run keeps config, token and identity; crash restart; uninstall/reinstall keeps the identity; refused: tampered binary, a token on the command line, three `SHA256SUMS` tampering variants, options that would be ignored; SIGINT at the token prompt aborts; `systemd-analyze security`: 1.4 "OK" |
| An unprivileged program on the panel's port | receives 0 bytes; `check` names the user holding the port |
| Mutation testing: 32 mutants of the safety-critical paths | all caught (2 needed new tests, written in this phase) |
| Obfuscation parameter rules vs the Core's | all Core test vectors agree; 3 000 000 random inputs, 0 disagreements |

## Independent reviews

A correctness review and a security review were run on the code. Every
finding was fixed and has a test or an executed check:

- **Correctness**: `engines.v1` followed the panel's state, so after a 3x-ui
  restart the Core could reconcile without it and the Agent would remove
  every non-default engine's peers (high); renewals repeated about once a
  minute (the old certificate's `renew_after`; no reconnect); a stale usage
  reading could land in a new epoch (double counting); deadlines used the
  node's clock; traffic since the last report was lost on removals; two
  reconcile edge cases (a kept client's key, created clients that do not
  read back); installer gaps (HTTPS panels, ignored options, partial
  installs).
- **Security**: the panel token could go to any program holding the panel's
  port; `SHA256SUMS` lines could be bypassed and files swapped after the
  check; VPN clients' access to loopback was not checked; default panel
  credentials were only a warning; Ctrl-C did not abort after the prompt;
  panel and Core text reached the terminal unfiltered; e2e secrets were
  readable by `nobody`.

The unit-test work also found and fixed: lost usage resends, a bogus rate
after a failed `/proc` read, IPv6 `CORE_ADDR` handling, a missed duplicate
key holder, a drift report that never stopped, heartbeats the Core
rejected (control characters), and a token accepted as an argument.

## Not verified, and limits

- The GitHub workflows have not run on GitHub yet (they were linted and
  their commands run locally); the release workflow needs a tag on `main`.
- The arm64 binary is built but was not run (no arm64 machine).
- The installer was tested on Ubuntu 24.04 only (Debian's mirrors were not
  reachable from the test environment); the HTTPS panel test used a private
  CA (`--panel-ca-file`), not a public certificate.
- Only 3x-ui v3.10.0 is supported; 3x-ui must run as root (the socket
  owner check).
- A failed AmneziaWG interface is not detected as unhealthy: 3x-ui reports
  no per-inbound state, and its interface runs only while the inbound has
  an enabled client. *(2026-12-06: the Agent now supports 3x-ui v3.12.0
  only and detects the failures 3x-ui logs; one case, a port already taken
  when the first client is added, still goes unseen. See
  [3x-ui.md](3x-ui.md#runtime-facts).)*
- Not measured: whether bulk calls cause fewer session resets than single
  calls.
