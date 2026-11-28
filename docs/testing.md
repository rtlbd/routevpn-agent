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
