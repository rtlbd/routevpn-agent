# RouteVPN Agent

The node agent of [RouteVPN](https://github.com/rtlbd/routevpn-core): it
connects a server running **3x-ui v3.12.0** with AmneziaWG to the RouteVPN
Core. The Core decides which customer devices may connect; the Agent creates
and removes their clients in 3x-ui, reports health, handshakes and traffic,
and repairs drift. One static binary, systemd, no Docker, no open ports.

## Quick start

The simplest way: create the node in the Core's admin panel and paste the
command it gives on a fresh Ubuntu or Debian server. It installs 3x-ui
v3.12.0 (pinned and checksummed), creates the AmneziaWG inbound, opens its
UDP port in the host firewall, and enrols and starts the Agent
([docs/install.md](docs/install.md#one-command-setup-from-the-core)).

By hand: on the Core, create the node, set its IP pools and issue an
enrolment token ([docs/install.md](docs/install.md#1-on-the-core-the-operator)).

On the node (3x-ui v3.12.0 with an AmneziaWG inbound), from a release
directory:

```sh
sudo ./install.sh --core core.example.com:9443 --ca-file root.crt --secure-panel
```

Paste the enrolment token when asked. Then:

```sh
sudo -u routevpn-agent routevpn-agent status
journalctl -u routevpn-agent -f
```

The Agent refuses to touch a panel that is not safe and says why
(`routevpn-agent check`). On a server without 3x-ui, add `--install-xui
--inbound PORT:CIDR --open-firewall` (and `--token-file FILE`).

Commands: `enroll`, `check`, `secure-panel`, `create-inbound`, `run`,
`status`, `version` (`routevpn-agent help`).

Each release is also a container image, `ghcr.io/rtlbd/routevpn-agent:vX.Y.Z`
(linux/amd64, linux/arm64); running it: [docs/install.md](docs/install.md#docker).

## Docs

- [install.md](docs/install.md) — install, upgrade, uninstall, re-enrol
- [configuration.md](docs/configuration.md) — `agent.conf` and files
- [3x-ui.md](docs/3x-ui.md) — what is checked and what 3x-ui behaviour is relied on
- [architecture.md](docs/architecture.md) — loops, commands, health
- [security.md](docs/security.md) — trust, secrets, hardening, residual risks
- [testing.md](docs/testing.md) — unit, real-3x-ui and end-to-end tests
- [phase-9-report.md](docs/phase-9-report.md) — what was built and verified, and the limits

## Development

```sh
make help        # targets
make test        # unit tests (race)
make test-xui    # against a real 3x-ui v3.12.0 (Docker)
make test-e2e    # with a running Core (docs/testing.md)
```
