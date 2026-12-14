# Testing

| Command | What | Needs |
|---|---|---|
| `make test` | unit tests with the race detector | Go |
| `make test-xui` | the adapter against the official 3x-ui v3.12.0 release (`internal/engine/xui_integration_test.go`) | Docker; downloads 3x-ui and checks its sha256 (or `XUI_DIR=` an extracted release) |
| `make test-e2e` | the whole Agent with the real Core, 3x-ui and real AmneziaWG clients, the official Linux client among them (`test/e2e/run.py`) | Docker and the right to use it (no root, no `sudo`: [below](#end-to-end-test)), Go, Python 3 with `cryptography`, a running Core stack; Git and network access to build the official client (`test/awg/image.sh`) |
| `make vet staticcheck golangci-lint vuln fmt-check tidy-check proto-check shellcheck` | static checks (CI runs them all) | Go, Docker for shellcheck |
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

**The official client** (`test/awg/image.sh`) is built from the upstream
sources at pinned commits: amneziawg-go v3.1.20261116 and amneziawg-tools
v3.1.20260812 (`awg`, `awg-quick`), the pair upstream's own amneziawg-go
image builds. `AWG_IMAGE=` uses an image built before. Two things in its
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

## CI

`.github/workflows/ci.yml` runs the static checks, the unit tests, govulncheck
and `make test-xui` on every pull request and push to `main`. Like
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
runs the test. It installs Python and `cryptography` for the test's driver
(`actions/setup-python`, pip), and everything runs as the runner's ordinary
user: the test needs no root and no `sudo` ([above](#end-to-end-test)). Runs
are serialised (`concurrency: agent-e2e`).
routevpn-core's `agent-e2e.yml` runs the same test from the Core's side,
against this repository.

`.github/workflows/release.yml` runs on a `vX.Y.Z` tag on `main`. It tests,
builds the binaries, builds the linux/amd64 and linux/arm64 images from
them, scans the images with Trivy (fixable HIGH/CRITICAL fail the release),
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
