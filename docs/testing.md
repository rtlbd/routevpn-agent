# Testing

| Command | What | Needs |
|---|---|---|
| `make test` | unit tests with the race detector | Go |
| `make test-xui` | the adapter against the official 3x-ui v3.10.0 release (`internal/engine/xui_integration_test.go`) | Docker; downloads 3x-ui and checks its sha256 (or `XUI_DIR=` an extracted release) |
| `make test-e2e` | the whole Agent with the real Core, 3x-ui and a real AmneziaWG client (`test/e2e/run.py`) | Docker, Python 3 with `cryptography`, a running Core stack |
| `make vet staticcheck golangci-lint vuln fmt-check tidy-check proto-check shellcheck` | static checks (CI runs them all) | Go, Docker for shellcheck |
| `make proto-sync-check CORE_DIR=../routevpn-core` | the protocol copy equals the Core's | a Core checkout |

## End-to-end test

Start the Core's Compose stack in a `routevpn-core` checkout (its
development PKI in `secrets/pki`), then:

```sh
CORE_DIR=../routevpn-core COMPOSE_PROJECT_NAME=routevpn make test-e2e
```

Set `E2E_API`/`E2E_MAILPIT` (or `HTTP_PORT`/`MAILPIT_UI_PORT`) if the stack
uses other host ports. It builds the Agent, starts a 3x-ui node (with the
Agent in its network namespace, unprivileged), a second 3x-ui as the
customer's AmneziaWG client and an HTTP server behind the tunnel, and
checks, with nothing mocked:

1. `routevpn-agent check` and enrolment with a token from the admin API; a
   second enrolment is refused;
2. the node becomes healthy and the Core holds the reported engine;
3. a verified customer with a subscription connects a device; the Agent
   creates exactly that client;
4. handshake and data through the tunnel (a 2 MiB download), the session
   and the usage in the Core, with the right directions;
5. a client deleted by hand is reported as drift and restored;
6. a 3x-ui service restart is detected, the Core runs an
   `engine_restarted` reconciliation, the tunnel recovers, and usage is not
   counted twice; an operator's own client survives every reconciliation;
7. an Agent restart keeps its state;
8. disconnecting removes the client and the tunnel stops passing traffic;
9. the Agent's log holds no token or key and no error.

## CI

`.github/workflows/ci.yml` runs the static checks, the unit tests, govulncheck
and `make test-xui` on every pull request and push to `main`. Like
routevpn-core, the jobs run on self-hosted runners labelled `docker-runner`
by default (`runs-on: ${{ fromJSON(vars.RUNS_ON || '["self-hosted","docker-runner"]') }}`);
set the repository variable `RUNS_ON` (a JSON array) to use other runners.
Runners need Docker, make, bash, curl, tar and sha256sum; Go is installed by
`actions/setup-go`. The systemd unit check needs `systemd-analyze` and is
skipped with a warning without it.

`.github/workflows/e2e.yml` runs `make test-e2e` against the Core on every
pull request and push to `main`: it checks out routevpn-core (`main`, or the
repository variables `CORE_REPOSITORY` and `CORE_REF`), builds and starts its
Compose stack with throwaway secrets and its own host ports, and runs the
test. Runs are serialised (`concurrency: agent-e2e`). routevpn-core's
`agent-e2e.yml` runs the same test from the Core's side, against the Agent's
`main`.

The Core is a private repository, so this job needs read access to it, once:

1. `ssh-keygen -t ed25519 -N '' -C routevpn-agent-e2e -f core-deploy`
2. routevpn-core → Settings → Deploy keys → Add deploy key: paste
   `core-deploy.pub`, leave "Allow write access" off.
3. routevpn-agent → Settings → Secrets and variables → Actions → New
   repository secret `CORE_DEPLOY_KEY`: paste `core-deploy`. Delete both
   files afterwards.

If the runners cannot reach github.com over SSH, use the secret
`CORE_READ_TOKEN` instead: a fine-grained token with Contents: read on
routevpn-core only. Without either secret the job fails and says what is
missing. Releases (`release.yml`) run on a fresh
GitHub-hosted VM (`RELEASE_RUNS_ON`, default `["ubuntu-latest"]`), never on
runners that also run pull-request jobs.
