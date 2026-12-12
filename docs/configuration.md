# Configuration

One file, `/etc/routevpn-agent/agent.conf` (written by the installer), with
`KEY=value` lines. `#` starts a comment. Unknown or repeated keys are errors,
so a typo cannot be silently ignored. Every command takes
`--config FILE` to use another file.

| Key | Default | Meaning |
|---|---|---|
| `CORE_ADDR` | required | The Core's node gateway, `host[:port]` (port 9443 by default; IPv6 as `[addr]:port`). |
| `CORE_SERVER_NAME` | host of `CORE_ADDR` | The name the gateway's certificate must carry. |
| `CORE_CA_FILE` | `/etc/routevpn-agent/core-ca.pem` | The Core's root CA. Only it is trusted for the gateway. |
| `XUI_URL` | required | The 3x-ui panel with its base path, e.g. `http://127.0.0.1:2053/abcd`. Must be a loopback address. |
| `XUI_SERVER_NAME` | (empty) | The panel's domain, for a panel with HTTPS or a domain set in 3x-ui: sent as the Host header and checked against its certificate. The connection still goes to `XUI_URL`'s loopback address. |
| `XUI_CA_FILE` | system roots | The CA of an HTTPS panel's certificate, if it is not from a public CA. |
| `XUI_TOKEN_FILE` | `/etc/routevpn-agent/xui-token` | The 3x-ui API token (admin scope). Refused if group- or world-readable. |
| `ENGINES` | (empty) | `id=port,...`: which AmneziaWG inbounds are engines. Empty: the only AmneziaWG inbound is engine `default`. IDs: `^[a-z0-9][a-z0-9_-]{0,31}$`. `install.sh --inbound PORT:CIDR` writes `default=PORT`. |
| `STATE_DIR` | `/var/lib/routevpn-agent` | The node identity (`identity.pem`, `node.json`), the sealing key (`sealing.key`) and the local state (`agent.db`). Absolute path. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `HANDSHAKE_INTERVAL` | `15s` | How often handshakes are reported and 3x-ui's AmneziaWG device failures are read (5s–10m). |
| `USAGE_INTERVAL` | `60s` | How often traffic counters are reported (10s–1h). |
| `DRIFT_INTERVAL` | `5m` | How often 3x-ui is compared with the applied state (30s–24h). |
| `BATCH_WINDOW` | `1s` | How long peer commands are gathered and then applied to 3x-ui in one change (0–5s; `0` applies each at once). Every client change on a 3x-ui inbound resets the sessions of all its clients for about 15 s, once per change ([3x-ui.md](3x-ui.md)). |
| `XUI_TIMEOUT` | `10s` | Timeout of one panel API call (1s–2m). |

`routevpn-agent check` validates the file, the panel and the connection to
the Core without changing anything.

## Files

| Path | Mode | Holds |
|---|---|---|
| `/etc/routevpn-agent/agent.conf` | 0640 root:routevpn-agent | this configuration |
| `/etc/routevpn-agent/xui-token` | 0600 routevpn-agent | the 3x-ui API token |
| `/etc/routevpn-agent/core-ca.pem` | 0644 | the Core's root CA (public) |
| `/var/lib/routevpn-agent/identity.pem` | 0600 | the node's private key and certificate |
| `/var/lib/routevpn-agent/node.json` | 0600 | node ID, Core address, enrolment time |
| `/var/lib/routevpn-agent/sealing.key` | 0600 | the sealing key (X25519): the Core seals engine server keys to it ([architecture.md](architecture.md#engine-settings)) |
| `/var/lib/routevpn-agent/agent.db` | 0600 | applied peers, tombstones, usage epochs, the engine settings last applied (server key still sealed) |
| `/root/routevpn-xui-credentials` | 0600 root | the 3x-ui admin login, when `install.sh --install-xui` set it |

Back up `identity.pem` and `node.json` if you want to restore a node without
re-enrolling; `agent.db` is rebuilt by the next reconciliation. A lost
`sealing.key` is replaced at the next start: the Core then seals to the new
key (the engine settings kept in `agent.db` can no longer be opened, which
only matters while the Core is unreachable). Never copy `sealing.key` to
another node.
